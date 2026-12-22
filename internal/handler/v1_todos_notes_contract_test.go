package handler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

// Contract fixes from the API v1 sweep (API-3, 12, 13, 31, 32, 35). Skipped
// unless TEST_DATABASE_URL is set, like the rest of the v1 harness.

// TestV1WeekdayTodoMatchesTheSpec (API-3): the spec documented `daily|weekly`
// with days 0..6, the server (and the web and the app) speak `weekdays` with
// ISO days 1..7. A weekday todo created through the real server must validate
// against the published Todo schema, in the create response and in the list.
func TestV1WeekdayTodoMatchesTheSpec(t *testing.T) {
	e := newV1Env(t)
	token := e.token(service.ScopeTodosWrite)

	rec := e.post("/api/v1/todos", token, `{"name":"Long run","schedule":{"type":"weekdays","days":[7,1,3,3]}}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST weekdays todo: status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	requireSchema(t, rec, "Todo")
	if !strings.Contains(rec.Body.String(), `"days":[7,1,3]`) {
		t.Errorf("days = %s, want [7,1,3] (Sunday kept, duplicate dropped)", rec.Body.String())
	}
	requireSchema(t, e.get("/api/v1/todos", token), "TodoList")
}

// TestV1WeekdayScheduleRefusesInvalidDays (API-32): an element that is not an
// ISO weekday is a 422 naming schedule.days, not silently dropped — `[0, 1]`
// (Sunday in the old 0-based docs) used to become Monday only.
func TestV1WeekdayScheduleRefusesInvalidDays(t *testing.T) {
	e := newV1Env(t)
	token := e.token(service.ScopeTodosWrite)

	for _, days := range []string{`[0,1]`, `[1,9]`, `[1,"x"]`, `[1,1.7]`, `[1,null]`} {
		body := fmt.Sprintf(`{"name":"Walk","schedule":{"type":"weekdays","days":%s}}`, days)
		p := requireProblem(t, e.post("/api/v1/todos", token, body), http.StatusUnprocessableEntity)
		if len(p.InvalidParams) == 0 || p.InvalidParams[0].Name != "schedule.days" {
			t.Errorf("POST days %s: invalid_params = %+v, want schedule.days", days, p.InvalidParams)
		}
	}

	rec := e.post("/api/v1/todos", token, `{"name":"Walk","schedule":{"type":"daily"}}`)
	var todo v1Todo
	decodeJSON(t, rec, &todo)
	p := requireProblem(t, e.patch(fmt.Sprintf("/api/v1/todos/%d", todo.ID), token,
		`{"schedule":{"type":"weekdays","days":[1,8]}}`), http.StatusUnprocessableEntity)
	if len(p.InvalidParams) == 0 || p.InvalidParams[0].Name != "schedule.days" {
		t.Errorf("PATCH: invalid_params = %+v, want schedule.days", p.InvalidParams)
	}
}

// TestV1TodoNameLimitIsCharactersAndRefused (API-35): over 100 characters is a
// 422, never a silent cut; 100 non-ASCII characters (200 bytes) are stored
// whole, because every client caps the field in characters.
func TestV1TodoNameLimitIsCharactersAndRefused(t *testing.T) {
	e := newV1Env(t)
	token := e.token(service.ScopeTodosWrite)

	p := requireProblem(t, e.post("/api/v1/todos", token,
		fmt.Sprintf(`{"name":%q,"schedule":{"type":"daily"}}`, strings.Repeat("x", 101))), http.StatusUnprocessableEntity)
	if len(p.InvalidParams) == 0 || p.InvalidParams[0].Name != "name" {
		t.Errorf("invalid_params = %+v, want name", p.InvalidParams)
	}

	long := strings.Repeat("ä", 100)
	rec := e.post("/api/v1/todos", token, fmt.Sprintf(`{"name":%q,"schedule":{"type":"daily"}}`, long))
	if rec.Code != http.StatusCreated {
		t.Fatalf("100 characters: status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	var todo v1Todo
	decodeJSON(t, rec, &todo)
	if todo.Name != long {
		t.Errorf("stored name has %d characters, want 100", utf8.RuneCountInString(todo.Name))
	}
	requireProblem(t, e.patch(fmt.Sprintf("/api/v1/todos/%d", todo.ID), token,
		fmt.Sprintf(`{"name":%q}`, long+"ä")), http.StatusUnprocessableEntity)
}

// TestV1NotePutWithoutContentIsRefused (API-12): `{}` and `{"content":null}`
// used to decode to "" — the delete instruction — and wipe the note with 200.
func TestV1NotePutWithoutContentIsRefused(t *testing.T) {
	e := newV1Env(t)
	token := e.token(service.ScopeNotesWrite)
	const path = "/api/v1/notes/2026-08-05"

	if rec := e.do(call{Method: http.MethodPut, Path: path, Token: token, Body: `{"content":"keep me"}`}); rec.Code != http.StatusOK {
		t.Fatalf("seeding the note: %d %s", rec.Code, rec.Body.String())
	}
	for _, body := range []string{`{}`, `{"content":null}`} {
		p := requireProblem(t, e.do(call{Method: http.MethodPut, Path: path, Token: token, Body: body}),
			http.StatusUnprocessableEntity)
		if len(p.InvalidParams) == 0 || p.InvalidParams[0].Name != "content" {
			t.Errorf("%s: invalid_params = %+v, want content", body, p.InvalidParams)
		}
	}
	var got v1Note
	decodeJSON(t, e.get(path, token), &got)
	if got.Content != "keep me" {
		t.Errorf("note after the refused PUTs = %q, want it untouched", got.Content)
	}
}

// TestV1NoteLimitCountsCharacters (API-31): the spec promises 10000 characters
// (JSON Schema maxLength counts code points); the server counted bytes, so 6000
// "ä" were refused.
func TestV1NoteLimitCountsCharacters(t *testing.T) {
	e := newV1Env(t)
	token := e.token(service.ScopeNotesWrite)
	const path = "/api/v1/notes/2026-08-05"

	ok := strings.Repeat("ä", maxNoteLen)
	if rec := e.do(call{Method: http.MethodPut, Path: path, Token: token, Body: fmt.Sprintf(`{"content":%q}`, ok)}); rec.Code != http.StatusOK {
		t.Fatalf("%d characters: status = %d, want 200 (body: %.200s)", maxNoteLen, rec.Code, rec.Body.String())
	}
	requireProblem(t, e.do(call{Method: http.MethodPut, Path: path, Token: token,
		Body: fmt.Sprintf(`{"content":%q}`, ok+"ä")}), http.StatusUnprocessableEntity)
}

// TestV1CompletionWithoutStateIsRefused (API-13): `{}` and
// `{"completed":null}` used to decode to false and delete the completion.
func TestV1CompletionWithoutStateIsRefused(t *testing.T) {
	e := newV1Env(t)
	token := e.token(service.ScopeTodosWrite)

	rec := e.post("/api/v1/todos", token, `{"name":"Walk","schedule":{"type":"daily"}}`)
	var todo v1Todo
	decodeJSON(t, rec, &todo)
	path := fmt.Sprintf("/api/v1/todos/%d/completions/2026-08-05", todo.ID)
	if rec := e.do(call{Method: http.MethodPut, Path: path, Token: token, Body: `{"completed":true}`}); rec.Code != http.StatusOK {
		t.Fatalf("completing: %d %s", rec.Code, rec.Body.String())
	}
	for _, body := range []string{`{}`, `{"completed":null}`} {
		p := requireProblem(t, e.do(call{Method: http.MethodPut, Path: path, Token: token, Body: body}),
			http.StatusUnprocessableEntity)
		if len(p.InvalidParams) == 0 || p.InvalidParams[0].Name != "completed" {
			t.Errorf("%s: invalid_params = %+v, want completed", body, p.InvalidParams)
		}
	}
	var rows int
	if err := e.Pool.QueryRow(e.Ctx, `SELECT COUNT(*)::int FROM todo_completions WHERE todo_id = $1`, todo.ID).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Errorf("%d completion rows after the refused PUTs, want 1", rows)
	}
}

// TestSessionTodoAndNoteLimitsCountCharacters: the web surface truncated the
// same fields at a byte count, so a 60-character "ä" todo the app created
// through v1 lost its tail the next time the web saved it. Both surfaces now
// cap in characters.
func TestSessionTodoAndNoteLimitsCountCharacters(t *testing.T) {
	e := newV1Env(t)
	user := &model.User{ID: e.UserID, Email: e.Email}
	send := func(fn http.HandlerFunc, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(middleware.WithTestUser(e.Ctx, user))
		rec := httptest.NewRecorder()
		fn(rec, req)
		return rec
	}

	name := strings.Repeat("ä", 100)
	todos := &TodosHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	if rec := send(todos.Create, http.MethodPost, "/api/todos",
		fmt.Sprintf(`{"name":%q,"schedule":{"type":"daily"}}`, name+"ää")); rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("session create todo: %d %s", rec.Code, rec.Body.String())
	}
	var stored string
	if err := e.Pool.QueryRow(e.Ctx, `SELECT name FROM todos WHERE user_id = $1`, e.UserID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != name {
		t.Errorf("session todo name kept %d characters, want 100", utf8.RuneCountInString(stored))
	}

	note := strings.Repeat("ä", 10000)
	notes := &NotesHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	if rec := send(notes.Save, http.MethodPost, "/api/notes",
		fmt.Sprintf(`{"date":"2026-08-05","content":%q}`, note+"ä")); rec.Code != http.StatusOK {
		t.Fatalf("session save note: %d %s", rec.Code, rec.Body.String())
	}
	if err := e.Pool.QueryRow(e.Ctx, `SELECT content FROM daily_notes WHERE user_id = $1`, e.UserID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != note {
		t.Errorf("session note kept %d characters, want 10000", utf8.RuneCountInString(stored))
	}
}

func TestTruncateRunes(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"abc", 5, "abc"},
		{"abcdef", 3, "abc"},
		{"äöüß", 2, "äö"},
		{"👨‍👩‍👧", 1, "👨"},
		{"x", 0, ""},
	}
	for _, c := range cases {
		if got := truncateRunes(c.in, c.max); got != c.want {
			t.Errorf("truncateRunes(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
}
