package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

// Skipped unless TEST_DATABASE_URL is set, like the rest of the v1 harness.

// A linked friend's weight carried no unit, so the web labelled a friend's
// 165 (lb) with the viewer's "kg". GET /weight/day now names the owner's unit.
func TestWeightDayNamesTheOwnersUnit(t *testing.T) {
	e := newV1Env(t)
	friendID, _ := e.seedUser("-friend")
	e.link(friendID, e.UserID, allShares(), allShares())
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET weight_unit = CASE WHEN id = $1 THEN 'kg' ELSE 'lb' END WHERE id IN ($1, $2)`,
		e.UserID, friendID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.UpsertWeightEntry(e.Ctx, e.Pool, friendID, "2026-08-05", 165, service.KeepBodyFat); err != nil {
		t.Fatal(err)
	}

	h := &WeightHandler{Pool: e.Pool}
	r := chi.NewRouter()
	r.With(middleware.RequireLinkAuth(e.Pool, service.ShareWeight)).Get("/weight/day", h.WeightDay)

	unitOf := func(query string) string {
		t.Helper()
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, e.sessionRequest(http.MethodGet, "/weight/day?date=2026-08-05"+query, nil, e.UserID))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /weight/day%s: %d %s", query, rec.Code, rec.Body.String())
		}
		var body struct {
			WeightUnit string `json:"weightUnit"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.WeightUnit
	}

	if got := unitOf(fmt.Sprintf("&user=%d", friendID)); got != "lb" {
		t.Errorf("friend's day: weightUnit = %q, want the friend's lb", got)
	}
	if got := unitOf(""); got != "kg" {
		t.Errorf("own day: weightUnit = %q, want the viewer's kg", got)
	}
}

// seedTodo inserts a daily todo with the given created_at (a timestamptz
// literal, or "" for a NULL created_at, which older rows have).
func seedTodo(t *testing.T, e *v1Env, name, createdAt string) int {
	t.Helper()
	var created any
	if createdAt != "" {
		created = createdAt
	}
	var id int
	if err := e.Pool.QueryRow(e.Ctx, `INSERT INTO todos (user_id, name, schedule, sort_order, created_at)
		VALUES ($1, $2, '{"type":"daily"}'::jsonb, 0, $3::timestamptz) RETURNING id`, e.UserID, name, created).Scan(&id); err != nil {
		t.Fatalf("seeding todo %s: %v", name, err)
	}
	return id
}

// Todos used to appear, unchecked, on every scheduled day before they were
// created. Both day views now start a todo on its creation day (owner's
// calendar), keep one with no created_at everywhere, and keep a day that
// already has a completion (back-dated or imported) visible.
func TestDayTodosStartOnTheCreationDay(t *testing.T) {
	e := newV1Env(t)
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET todos_enabled = true, timezone = 'UTC' WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	created := seedTodo(t, e, "Created on the 5th", "2026-08-05 12:00:00+00")
	legacy := seedTodo(t, e, "No created_at", "")
	backDated := seedTodo(t, e, "Done before it existed", "2026-08-05 12:00:00+00")
	if _, err := e.Pool.Exec(e.Ctx, `INSERT INTO todo_completions (todo_id, user_id, completion_date) VALUES ($1, $2, '2026-08-01')`,
		backDated, e.UserID); err != nil {
		t.Fatal(err)
	}

	token := e.token(service.ScopeTodosRead)
	v1Day := func(date string) map[int]bool {
		t.Helper()
		rec := e.get("/api/v1/todos/day/"+date, token)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/todos/day/%s: %d %s", date, rec.Code, rec.Body.String())
		}
		var list v1List[v1TodoDay]
		decodeJSON(t, rec, &list)
		ids := map[int]bool{}
		for _, it := range list.Data {
			ids[it.ID] = true
		}
		return ids
	}
	h := &TodosHandler{Pool: e.Pool}
	sessionDay := func(date string) map[int]bool {
		t.Helper()
		rec := httptest.NewRecorder()
		h.DayTodos(rec, e.sessionRequest(http.MethodGet, "/api/todos/day?date="+date, nil, e.UserID))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/todos/day?date=%s: %d %s", date, rec.Code, rec.Body.String())
		}
		var body struct {
			Todos []struct {
				ID int `json:"id"`
			} `json:"todos"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		ids := map[int]bool{}
		for _, it := range body.Todos {
			ids[it.ID] = true
		}
		return ids
	}

	for name, day := range map[string]func(string) map[int]bool{"v1": v1Day, "session": sessionDay} {
		cases := []struct {
			date string
			want map[int]bool
		}{
			{"2026-08-04", map[int]bool{created: false, legacy: true, backDated: false}},
			{"2026-08-01", map[int]bool{created: false, legacy: true, backDated: true}},
			{"2026-08-05", map[int]bool{created: true, legacy: true, backDated: true}},
			{"2026-08-09", map[int]bool{created: true, legacy: true, backDated: true}},
		}
		for _, c := range cases {
			got := day(c.date)
			for id, want := range c.want {
				if got[id] != want {
					t.Errorf("%s %s: todo %d listed = %v, want %v", name, c.date, id, got[id], want)
				}
			}
		}
	}
}

// The creation day is read on the owner's calendar: 23:30 UTC on the 4th is
// already the 5th in Berlin, so a Berlin owner's todo is not on the 4th (on
// the UTC calendar it would be) and is on the 5th.
func TestDayTodosReadTheCreationDayOnTheOwnersCalendar(t *testing.T) {
	e := newV1Env(t)
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET todos_enabled = true, timezone = 'Europe/Berlin' WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	id := seedTodo(t, e, "Late-evening todo", missedTestCreatedAt)
	berlin := "Europe/Berlin"
	owner := &model.User{ID: e.UserID, Email: e.Email, Timezone: &berlin}
	marker := fmt.Sprintf(`"id":%d`, id)
	token := e.token(service.ScopeTodosRead)

	for date, want := range map[string]bool{"2026-08-04": false, missedTestCreatedOn: true} {
		rec := e.get("/api/v1/todos/day/"+date, token)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), marker) != want {
			t.Errorf("v1 %s: todo %d listed = %v, want %v (%d %s)", date, id, !want, want, rec.Code, rec.Body.String())
		}

		req := httptest.NewRequest(http.MethodGet, "/api/todos/day?date="+date, nil)
		req = req.WithContext(middleware.WithTestUser(e.Ctx, owner))
		srec := httptest.NewRecorder()
		(&TodosHandler{Pool: e.Pool}).DayTodos(srec, req)
		if srec.Code != http.StatusOK || strings.Contains(srec.Body.String(), marker) != want {
			t.Errorf("session %s: todo %d listed = %v, want %v (%d %s)", date, id, !want, want, srec.Code, srec.Body.String())
		}
	}
}

// GET /plan flips a reached goal to achieved. A goal retired meanwhile (a new
// goal saved, or the old one abandoned, on another device) must stay retired.
func TestMarkGoalAchievedLeavesARetiredGoalAlone(t *testing.T) {
	e := newV1Env(t)
	var id int
	if err := e.Pool.QueryRow(e.Ctx, `INSERT INTO weight_goals (user_id, start_weight, start_date, target_weight, pace_mode, rate_kg_per_week, status)
		VALUES ($1, 90, '2026-08-01', 80, 'rate', 0.5, 'abandoned') RETURNING id`, e.UserID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	statusOf := func() string {
		t.Helper()
		var s string
		if err := e.Pool.QueryRow(e.Ctx, `SELECT status FROM weight_goals WHERE id = $1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}

	if err := service.MarkGoalAchieved(e.Ctx, e.Pool, id); err != nil {
		t.Fatal(err)
	}
	if got := statusOf(); got != "abandoned" {
		t.Errorf("abandoned goal after MarkGoalAchieved: status = %q, want abandoned", got)
	}

	// Control: an active goal is still marked.
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE weight_goals SET status = 'active' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if err := service.MarkGoalAchieved(e.Ctx, e.Pool, id); err != nil {
		t.Fatal(err)
	}
	if got := statusOf(); got != "achieved" {
		t.Errorf("active goal after MarkGoalAchieved: status = %q, want achieved", got)
	}
}

// apply-budget rewrites the calorie goal but announced only entry-change, and
// the app reloads its account (with the goals) only on settings-change, so
// other devices kept the old goal until a resync.
func TestApplyBudgetAnnouncesASettingsChange(t *testing.T) {
	e := newV1Env(t)
	u := planUser(t, e)
	if _, err := service.UpsertWeightEntry(e.Ctx, e.Pool, e.UserID, time.Now().UTC().Format("2006-01-02"), 90, service.KeepBodyFat); err != nil {
		t.Fatal(err)
	}
	if rec := planCall(e, u, http.MethodPut, "/plan/goal", `{"target_weight":80,"pace_mode":"rate","rate_per_week":0.5}`, (*PlanHandler).UpsertGoal); rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}

	broker := sse.NewBroker(e.Pool)
	listenCtx, stopListen := context.WithCancel(e.Ctx)
	defer stopListen()
	go broker.Listen(listenCtx, os.Getenv("TEST_DATABASE_URL"))
	stream := broker.Subscribe(e.UserID)
	defer broker.Unsubscribe(e.UserID, stream)

	// Wait for the listener: retry a marker until it comes back.
	ready := false
	for deadline := time.Now().Add(10 * time.Second); !ready && time.Now().Before(deadline); {
		broker.SendEvent(e.UserID, "ready-marker", map[string]any{})
		select {
		case msg := <-stream:
			ready = strings.Contains(string(msg), "event: ready-marker")
		case <-time.After(200 * time.Millisecond):
		}
	}
	if !ready {
		t.Fatal("broker listener never came up")
	}

	req := httptest.NewRequest(http.MethodPost, "/plan/goal/apply-budget", nil)
	req = req.WithContext(middleware.WithTestUser(req.Context(), u))
	rec := httptest.NewRecorder()
	(&PlanHandler{Pool: e.Pool, Broker: broker}).ApplyBudget(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("apply-budget: %d %s", rec.Code, rec.Body.String())
	}

	timeout := time.After(5 * time.Second)
	for {
		select {
		case msg := <-stream:
			if strings.Contains(string(msg), "event: settings-change") {
				return
			}
		case <-timeout:
			t.Fatal("no settings-change after apply-budget changed the calorie goal")
		}
	}
}

// Review v2.11.4 #7: a todo stays on the day it was created on the owner's
// calendar after the owner moves east, and a linked viewer in a zone behind
// the owner's sees it on their own date of that moment.
func TestDayTodosKeepTheCreationDayAcrossTimezones(t *testing.T) {
	e := newV1Env(t)
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET todos_enabled = true, timezone = 'America/Los_Angeles' WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	marker := func(id int) string { return fmt.Sprintf(`"id":%d`, id) }

	t.Run("the owner moves east", func(t *testing.T) {
		// Created through the API while the owner is in Los Angeles, then
		// pinned to 23:00 on the 4th there (06:00 UTC on the 5th): the stored
		// creation day is the 4th.
		token := e.token(service.ScopeTodosWrite)
		rec := e.post("/api/v1/todos", token, `{"name":"Late in LA","schedule":{"type":"daily"}}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST /todos: %d %s", rec.Code, rec.Body.String())
		}
		var todo v1Todo
		decodeJSON(t, rec, &todo)
		var stored string
		if err := e.Pool.QueryRow(e.Ctx, `SELECT created_on::text FROM todos WHERE id = $1`, todo.ID).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if want := service.FormatDateInTz(time.Now(), "America/Los_Angeles"); stored != want {
			t.Fatalf("stored created_on = %s, want today in Los Angeles (%s)", stored, want)
		}
		if _, err := e.Pool.Exec(e.Ctx, `UPDATE todos SET created_at = '2026-08-05 06:00:00+00', created_on = '2026-08-04' WHERE id = $1`, todo.ID); err != nil {
			t.Fatal(err)
		}
		// The owner moves to Tokyo, where that moment is the 5th.
		if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET timezone = 'Asia/Tokyo' WHERE id = $1`, e.UserID); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			e.Pool.Exec(e.Ctx, `UPDATE users SET timezone = 'America/Los_Angeles' WHERE id = $1`, e.UserID)
			e.Pool.Exec(e.Ctx, `DELETE FROM todos WHERE id = $1`, todo.ID)
		})
		tokyo := "Asia/Tokyo"
		owner := &model.User{ID: e.UserID, Email: e.Email, Timezone: &tokyo}
		readToken := e.token(service.ScopeTodosRead)
		for date, want := range map[string]bool{"2026-08-03": false, "2026-08-04": true, "2026-08-05": true} {
			rec := e.get("/api/v1/todos/day/"+date, readToken)
			if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), marker(todo.ID)) != want {
				t.Errorf("v1 %s: listed = %v, want %v (%d %s)", date, !want, want, rec.Code, rec.Body.String())
			}
			req := httptest.NewRequest(http.MethodGet, "/api/todos/day?date="+date, nil)
			req = req.WithContext(middleware.WithTestUser(e.Ctx, owner))
			srec := httptest.NewRecorder()
			(&TodosHandler{Pool: e.Pool}).DayTodos(srec, req)
			if srec.Code != http.StatusOK || strings.Contains(srec.Body.String(), marker(todo.ID)) != want {
				t.Errorf("session %s: listed = %v, want %v (%d %s)", date, !want, want, srec.Code, srec.Body.String())
			}
		}
	})

	t.Run("a linked viewer behind the owner", func(t *testing.T) {
		// The owner is in Berlin and creates a todo at 00:30 on the 5th
		// there: 22:30 UTC on the 4th. A UTC viewer's date of that moment is
		// the 4th; the owner's calendar alone would hide it there.
		if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET timezone = 'Europe/Berlin' WHERE id = $1`, e.UserID); err != nil {
			t.Fatal(err)
		}
		id := seedTodo(t, e, "Berlin past midnight", "2026-08-04 22:30:00+00")
		if _, err := e.Pool.Exec(e.Ctx, `UPDATE todos SET created_on = '2026-08-05' WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
		berlin := "Europe/Berlin"
		owner := &model.User{ID: e.UserID, Email: e.Email, Timezone: &berlin}
		utc := "UTC"
		viewer := &model.User{ID: e.UserID + 1_000_000, Email: "viewer@todo-tz.test", Timezone: &utc}

		day := func(as *model.User, date string) bool {
			t.Helper()
			req := httptest.NewRequest(http.MethodGet, "/api/todos/day?date="+date, nil)
			ctx := middleware.WithTestUser(e.Ctx, as)
			if as != owner {
				ctx = middleware.WithTestTargetUser(ctx, owner)
			}
			rec := httptest.NewRecorder()
			(&TodosHandler{Pool: e.Pool}).DayTodos(rec, req.WithContext(ctx))
			if rec.Code != http.StatusOK {
				t.Fatalf("day %s: %d %s", date, rec.Code, rec.Body.String())
			}
			return strings.Contains(rec.Body.String(), marker(id))
		}
		if !day(viewer, "2026-08-04") {
			t.Error("the UTC viewer does not see the todo on their date of its creation (the 4th)")
		}
		if day(viewer, "2026-08-03") {
			t.Error("the UTC viewer sees the todo on the 3rd, before it existed on any calendar")
		}
		if day(owner, "2026-08-04") {
			t.Error("the Berlin owner sees the todo on the 4th, before its creation day on their calendar")
		}
		if !day(owner, "2026-08-05") {
			t.Error("the Berlin owner does not see the todo on its creation day")
		}
	})
}
