package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

// A todo must never be reported as missed on days before it existed. The bug
// this pins: a daily todo created today came back with missed_since 30 days
// back, so the dashboard showed a "30d" badge on a brand-new todo. The creation
// day is read on the owner's calendar, so these tests put the owner in Berlin
// and the row's created_at at 23:30 UTC — already the next day in Berlin.
//
// Both day views are covered: the session one the web dashboard uses, and the
// v1 one the Android app reads (TodoDayItem.missedSince).
//
// Skipped unless TEST_DATABASE_URL is set, like the rest of the v1 harness.

const (
	missedTestCreatedAt = "2026-08-04 23:30:00+00" // 2026-08-05 01:30 in Berlin
	missedTestCreatedOn = "2026-08-05"
	missedTestView      = "2026-08-08"
)

// seedMissedTodo creates a daily todo for e's user through the v1 API and
// returns its id. The user gets todos enabled and the Berlin zone.
func seedMissedTodo(t *testing.T, e *v1Env, token string) int {
	t.Helper()
	if _, err := e.Pool.Exec(e.Ctx,
		`UPDATE users SET todos_enabled = true, timezone = 'Europe/Berlin' WHERE id = $1`, e.UserID); err != nil {
		t.Fatalf("enabling todos: %v", err)
	}
	rec := e.post("/api/v1/todos", token, `{"name":"Stretch","schedule":{"type":"daily"}}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /todos: status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	var todo v1Todo
	decodeJSON(t, rec, &todo)
	return todo.ID
}

func setTodoCreatedAt(t *testing.T, e *v1Env, id int, ts string) {
	t.Helper()
	// created_on goes too: the stored creation day would otherwise win over
	// the back-dated created_at (todoCreatedOn), as it does for a todo
	// created before the column existed.
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE todos SET created_at = $2::timestamptz, created_on = NULL WHERE id = $1`, id, ts); err != nil {
		t.Fatalf("back-dating todo: %v", err)
	}
}

func TestV1TodoDayMissedSinceStartsAtCreation(t *testing.T) {
	e := newV1Env(t)
	token := e.token(service.ScopeTodosWrite)
	id := seedMissedTodo(t, e, token)

	missedOn := func(date string) *string {
		t.Helper()
		rec := e.get("/api/v1/todos/day/"+date, token)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /todos/day/%s: status = %d (body: %s)", date, rec.Code, rec.Body.String())
		}
		var list v1List[v1TodoDay]
		decodeJSON(t, rec, &list)
		for _, it := range list.Data {
			if it.ID == id {
				return it.MissedSince
			}
		}
		t.Fatalf("todo %d missing from /todos/day/%s: %s", id, date, rec.Body.String())
		return nil
	}

	// Freshly created (created_at = NOW()): nothing missed today or before.
	today := service.FormatDateInTz(time.Now(), "Europe/Berlin")
	if ms := missedOn(today); ms != nil {
		t.Errorf("todo created today: missed_since = %q, want null", *ms)
	}
	// The day before creation does not list the todo at all (it did not
	// exist yet); TestDayTodosStartOnTheCreationDay covers that.

	setTodoCreatedAt(t, e, id, missedTestCreatedAt)
	if ms := missedOn(missedTestCreatedOn); ms != nil {
		t.Errorf("viewing the creation day: missed_since = %q, want null", *ms)
	}
	// Unbounded this was 30 days back (2026-07-09); on the UTC calendar 08-04.
	if ms := missedOn(missedTestView); ms == nil || *ms != missedTestCreatedOn {
		t.Errorf("three days after creation: missed_since = %v, want %q", deref(ms), missedTestCreatedOn)
	}
}

func TestDayTodosMissedSinceStartsAtCreation(t *testing.T) {
	e := newV1Env(t)
	id := seedMissedTodo(t, e, e.token(service.ScopeTodosWrite))
	berlin := "Europe/Berlin"
	owner := &model.User{ID: e.UserID, Email: e.Email, Timezone: &berlin}
	h := &TodosHandler{Pool: e.Pool}

	missedOn := func(date string) (string, bool) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/todos/day?date="+date, nil)
		req = req.WithContext(middleware.WithTestUser(e.Ctx, owner))
		rec := httptest.NewRecorder()
		h.DayTodos(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/todos/day?date=%s: status = %d (body: %s)", date, rec.Code, rec.Body.String())
		}
		var body struct {
			Todos []map[string]any `json:"todos"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decoding: %v", err)
		}
		for _, it := range body.Todos {
			if n, _ := it["id"].(float64); int(n) == id {
				ms, ok := it["missed_since"].(string)
				return ms, ok
			}
		}
		t.Fatalf("todo %d missing from day %s: %s", id, date, rec.Body.String())
		return "", false
	}

	today := service.FormatDateInTz(time.Now(), berlin)
	if ms, ok := missedOn(today); ok {
		t.Errorf("todo created today: missed_since = %q, want absent", ms)
	}

	setTodoCreatedAt(t, e, id, missedTestCreatedAt)
	if ms, ok := missedOn(missedTestView); !ok || ms != missedTestCreatedOn {
		t.Errorf("three days after creation: missed_since = %q (present %v), want %q", ms, ok, missedTestCreatedOn)
	}
}

func deref(s *string) string {
	if s == nil {
		return "<null>"
	}
	return *s
}

// The session todo toggle was DELETE-then-INSERT on two autocommit statements.
// Two toggles of the same todo and day that overlap (a double tap, two
// devices) both deleted nothing, both inserted, and the loser hit
// todo_completions_unique_idx and answered 500 "Failed to toggle todo".
func TestConcurrentTodoTogglesDoNotFail(t *testing.T) {
	e := newV1Env(t)
	var todoID int
	if err := e.Pool.QueryRow(e.Ctx, `INSERT INTO todos (user_id, name, schedule, sort_order)
		VALUES ($1, 'double tap', '{"type":"daily"}'::jsonb, 0) RETURNING id`, e.UserID).Scan(&todoID); err != nil {
		t.Fatal(err)
	}
	h := &TodosHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	router := chi.NewRouter()
	router.Post("/api/todos/{id}/toggle", h.Toggle)

	toggle := func(date string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/todos/"+strconv.Itoa(todoID)+"/toggle",
			strings.NewReader(`{"date":"`+date+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(middleware.WithTestUser(e.Ctx, &model.User{ID: e.UserID}))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Logf("toggle %s: %d %s", date, rec.Code, rec.Body.String())
		}
		return rec.Code
	}

	// Control: one toggle at a time works (on, then off).
	if a, b := toggle("2025-06-01"), toggle("2025-06-01"); a != http.StatusOK || b != http.StatusOK {
		t.Fatalf("sequential toggles: %d, %d; want 200, 200", a, b)
	}

	failures := 0
	for i := 0; i < 40; i++ {
		date := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, i).Format("2006-01-02")
		codes := make(chan int, 2)
		start := make(chan struct{})
		for j := 0; j < 2; j++ {
			go func() { <-start; codes <- toggle(date) }()
		}
		close(start)
		for j := 0; j < 2; j++ {
			if c := <-codes; c != http.StatusOK {
				failures++
			}
		}
	}
	if failures > 0 {
		t.Errorf("%d toggles of 40 overlapping pairs failed", failures)
	}

	// Two toggles are an on and an off, whichever order they ran in.
	var left int
	if err := e.Pool.QueryRow(e.Ctx, `SELECT COUNT(*)::int FROM todo_completions WHERE todo_id = $1`, todoID).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Errorf("%d completions remain after 40 pairs of toggles; each pair should cancel out", left)
	}
}
