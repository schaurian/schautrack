package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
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
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE todos SET created_at = $2::timestamptz WHERE id = $1`, id, ts); err != nil {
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
	if ms := missedOn(service.SubtractDaysUTC(today, 1)); ms != nil {
		t.Errorf("day before creation: missed_since = %q, want null", *ms)
	}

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
