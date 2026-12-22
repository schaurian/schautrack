package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

// These tests hammer real endpoints from goroutines against real Postgres.
// Every one of them passed sequentially before its fix; each pins a
// check-then-write that only breaks when two requests interleave.

// hammer runs n calls of fn at once, released together, and returns the codes.
func hammer(n int, fn func(i int) int) []int {
	codes := make([]int, n)
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		ready.Add(1)
		done.Add(1)
		go func(i int) {
			defer done.Done()
			ready.Done()
			<-start
			codes[i] = fn(i)
		}(i)
	}
	ready.Wait()
	close(start)
	done.Wait()
	return codes
}

func countCodes(codes []int) map[int]int {
	m := map[int]int{}
	for _, c := range codes {
		m[c]++
	}
	return m
}

// sessionRequestWithID is sessionRequest plus a chi {id} URL param.
func (e *v1Env) sessionRequestWithID(method, path, body string, userID, id int) *http.Request {
	e.t.Helper()
	r := e.sessionRequest(method, path, strings.NewReader(body), userID)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", strconv.Itoa(id))
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
}

// DATA-18: a double-tap on a todo's checkbox sends two toggles at once. Both
// used to find nothing to delete, both inserted, and the loser hit the unique
// index on (todo_id, completion_date): about half the toggles answered 500.
// Serialised, each pair checks then unchecks, so the todo ends where it began.
func TestTodoDoubleToggleIsSerialised(t *testing.T) {
	e := newV1Env(t)
	h := &TodosHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	var todoID int
	if err := e.Pool.QueryRow(e.Ctx,
		`INSERT INTO todos (user_id, name) VALUES ($1, 'Stretch') RETURNING id`, e.UserID).Scan(&todoID); err != nil {
		t.Fatal(err)
	}

	for round := 0; round < 25; round++ {
		reqs := []*http.Request{
			e.sessionRequestWithID(http.MethodPost, "/api/todos/x/toggle", `{"date":"2026-08-05"}`, e.UserID, todoID),
			e.sessionRequestWithID(http.MethodPost, "/api/todos/x/toggle", `{"date":"2026-08-05"}`, e.UserID, todoID),
		}
		bodies := make([]string, 2)
		codes := hammer(2, func(i int) int {
			rec := httptest.NewRecorder()
			h.Toggle(rec, reqs[i])
			bodies[i] = rec.Body.String()
			return rec.Code
		})
		if codes[0] != http.StatusOK || codes[1] != http.StatusOK {
			t.Fatalf("round %d: toggles answered %v (%v), want 200 for both", round, codes, bodies)
		}
		var done int
		if err := e.Pool.QueryRow(e.Ctx,
			`SELECT COUNT(*)::int FROM todo_completions WHERE todo_id = $1`, todoID).Scan(&done); err != nil {
			t.Fatal(err)
		}
		if done != 0 {
			t.Fatalf("round %d: two toggles left %d completions, want 0 (checked, then unchecked)", round, done)
		}
		if strings.Contains(bodies[0], `"completed":true`) == strings.Contains(bodies[1], `"completed":true`) {
			t.Fatalf("round %d: both toggles reported the same state: %v", round, bodies)
		}
	}
}

// DATA-19, todos: the cap is a count followed by an insert. Parallel creates
// all read a count under the cap and all inserted (32 todos against 20). Mixed
// SPA and v1 creates, since both paths must share the one lock.
func TestTodoCapHoldsUnderConcurrentCreates(t *testing.T) {
	e := newV1Env(t)
	h := &TodosHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	token := e.token(service.ScopeTodosWrite)

	const n = 40
	reqs := make([]*http.Request, n)
	for i := 0; i < n; i += 2 {
		reqs[i] = e.sessionRequest(http.MethodPost, "/api/todos",
			strings.NewReader(fmt.Sprintf(`{"name":"spa %d","schedule":{"type":"daily"}}`, i)), e.UserID)
		reqs[i].Header.Set("Content-Type", "application/json")
	}
	codes := hammer(n, func(i int) int {
		if i%2 == 0 {
			rec := httptest.NewRecorder()
			h.Create(rec, reqs[i])
			return rec.Code
		}
		return e.post("/api/v1/todos", token, fmt.Sprintf(`{"name":"v1 %d","schedule":{"type":"daily"}}`, i)).Code
	})

	var stored int
	if err := e.Pool.QueryRow(e.Ctx,
		`SELECT COUNT(*)::int FROM todos WHERE user_id = $1 AND archived = FALSE`, e.UserID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	got := countCodes(codes)
	created := got[http.StatusOK] + got[http.StatusCreated]
	if stored != service.MaxTodos || created != service.MaxTodos {
		t.Fatalf("%d concurrent creates: %d stored, %d answered created (codes %v); want exactly the cap, %d",
			n, stored, created, got, service.MaxTodos)
	}
	if got[http.StatusInternalServerError] > 0 {
		t.Fatalf("a create over the cap answered 500: %v", got)
	}
}

// DATA-19, saved foods: three insert paths (SPA create, v1 create, save an
// entry as a food) share MaxSavedFoods. Fired together at 190 stored foods,
// exactly 10 may land (219 did before the fix).
func TestSavedFoodCapHoldsUnderConcurrentCreates(t *testing.T) {
	e := newV1Env(t)
	if _, err := e.Pool.Exec(e.Ctx,
		`INSERT INTO saved_foods (user_id, name) SELECT $1, 'seed ' || g FROM generate_series(1, $2::int) g`,
		e.UserID, MaxSavedFoods-10); err != nil {
		t.Fatal(err)
	}
	h := &SavedFoodsHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	token := e.token(service.ScopeFoodsWrite, service.ScopeEntriesRead)

	const n = 30
	reqs := make([]*http.Request, n)
	entryIDs := make([]int, n)
	for i := 0; i < n; i++ {
		switch i % 3 {
		case 0:
			reqs[i] = e.sessionRequest(http.MethodPost, "/api/saved-foods",
				strings.NewReader(fmt.Sprintf(`{"name":"spa %d","amount":100}`, i)), e.UserID)
			reqs[i].Header.Set("Content-Type", "application/json")
		case 2:
			entryIDs[i] = e.namedEntry(e.UserID, fmt.Sprintf("entry %d", i), 250)
		}
	}
	codes := hammer(n, func(i int) int {
		switch i % 3 {
		case 0:
			rec := httptest.NewRecorder()
			h.Create(rec, reqs[i])
			return rec.Code
		case 1:
			return e.post("/api/v1/saved-foods", token, fmt.Sprintf(`{"name":"v1 %d","calories":100}`, i)).Code
		default:
			return e.post(fmt.Sprintf("/api/v1/entries/%d/save-as-food", entryIDs[i]), token, "").Code
		}
	})

	stored := e.savedFoodCount(e.UserID)
	got := countCodes(codes)
	created := got[http.StatusOK] + got[http.StatusCreated]
	if stored != MaxSavedFoods || created != 10 {
		t.Fatalf("%d concurrent creates at %d foods: %d stored, %d answered created (codes %v); want %d stored and 10 created",
			n, MaxSavedFoods-10, stored, created, got, MaxSavedFoods)
	}
	if got[http.StatusInternalServerError] > 0 {
		t.Fatalf("a create over the cap answered 500: %v", got)
	}
}

// DATA-21: two goal saves at once both found no active goal to abandon, both
// inserted, and the second failed on weight_goals_one_active_idx with a 500.
func TestConcurrentGoalSavesKeepOneActiveGoal(t *testing.T) {
	e := newV1Env(t)
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET height_cm = 180, birth_year = 1990, sex = 'male',
		activity_level = 'moderate', weight_unit = 'kg' WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.UpsertWeightEntry(e.Ctx, e.Pool, e.UserID, "2026-08-01", 90, service.KeepBodyFat); err != nil {
		t.Fatal(err)
	}
	h, by, sex, act, tz := 180.0, 1990, "male", "moderate", "UTC"
	user := &model.User{ID: e.UserID, Email: e.Email, WeightUnit: "kg", HeightCm: &h, BirthYear: &by,
		Sex: &sex, ActivityLevel: &act, Timezone: &tz}
	ph := &PlanHandler{Pool: e.Pool}

	for round := 0; round < 15; round++ {
		reqs := make([]*http.Request, 4)
		for i := range reqs {
			r := httptest.NewRequest(http.MethodPut, "/api/plan/goal",
				strings.NewReader(fmt.Sprintf(`{"target_weight":%d,"pace_mode":"rate","rate_per_week":0.5}`, 80+i)))
			r.Header.Set("Content-Type", "application/json")
			reqs[i] = r.WithContext(middleware.WithTestUser(e.Ctx, user))
		}
		codes := hammer(len(reqs), func(i int) int {
			rec := httptest.NewRecorder()
			ph.UpsertGoal(rec, reqs[i])
			return rec.Code
		})
		for i, c := range codes {
			if c != http.StatusOK {
				t.Fatalf("round %d: goal save %d answered %d (codes %v), want 200", round, i, c, codes)
			}
		}
		var active int
		if err := e.Pool.QueryRow(e.Ctx,
			`SELECT COUNT(*)::int FROM weight_goals WHERE user_id = $1 AND status = 'active'`, e.UserID).Scan(&active); err != nil {
			t.Fatal(err)
		}
		if active != 1 {
			t.Fatalf("round %d: %d active goals, want 1", round, active)
		}
	}
}

// DATA-11: the decline checked "pending" outside any transaction and then
// deleted by id alone, so an accept that committed in between was deleted —
// and the decline still answered success. Deterministic: the accept holds the
// row lock until the decline's DELETE is seen waiting on it.
func TestDeclineCannotDeleteAConcurrentlyAcceptedLink(t *testing.T) {
	e := newV1Env(t)
	requester, _ := e.seedUser("-requester")
	var reqID int
	if err := e.Pool.QueryRow(e.Ctx, `INSERT INTO account_links (requester_id, target_id, status)
		VALUES ($1, $2, 'pending') RETURNING id`, requester, e.UserID).Scan(&reqID); err != nil {
		t.Fatal(err)
	}

	accept, err := e.Pool.Begin(e.Ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer accept.Rollback(e.Ctx)
	if _, err := accept.Exec(e.Ctx,
		`UPDATE account_links SET status = 'accepted' WHERE id = $1 AND status = 'pending'`, reqID); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := service.RespondLink(e.Ctx, e.Pool, e.UserID, reqID, false)
		done <- err
	}()

	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := e.Pool.QueryRow(e.Ctx, `SELECT COUNT(*)::int FROM pg_stat_activity
			WHERE wait_event_type = 'Lock' AND query LIKE 'DELETE FROM account_links%'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("the decline finished (%v) without waiting on the accept's row lock", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the decline's DELETE never queued behind the accept")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := accept.Commit(e.Ctx); err != nil {
		t.Fatal(err)
	}

	err = <-done
	var status string
	if qerr := e.Pool.QueryRow(e.Ctx, `SELECT status FROM account_links WHERE id = $1`, reqID).Scan(&status); qerr != nil {
		t.Fatalf("the accepted link %d is gone after a racing decline (decline answered %v)", reqID, err)
	}
	if status != "accepted" {
		t.Fatalf("link status = %q, want accepted", status)
	}
	if !errors.Is(err, service.ErrLinkNotFound) {
		t.Fatalf("decline of a link accepted meanwhile answered %v, want ErrLinkNotFound", err)
	}
}
