package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

// storedToday reads the raw column ("<NULL>" for the default) and both feature switches.
func (e *v1Env) storedToday() (raw string, todos, notes bool) {
	e.t.Helper()
	var col *string
	if err := e.Pool.QueryRow(e.Ctx,
		`SELECT today_sections::text, COALESCE(todos_enabled, FALSE), COALESCE(notes_enabled, FALSE) FROM users WHERE id = $1`,
		e.UserID).Scan(&col, &todos, &notes); err != nil {
		e.t.Fatal(err)
	}
	if col == nil {
		return "<NULL>", todos, notes
	}
	return *col, todos, notes
}

func (e *v1Env) postTodaySections(h *SettingsHandler, body string) *httptest.ResponseRecorder {
	e.t.Helper()
	rec := httptest.NewRecorder()
	req := e.sessionRequest(http.MethodPost, "/settings/today-sections", strings.NewReader(body), e.UserID)
	req.Header.Set("Content-Type", "application/json")
	h.TodaySections(rec, req)
	return rec
}

func orderOf(list []service.TodaySection) string {
	ids := make([]string, len(list))
	for i, s := range list {
		ids[i] = s.ID
		if !s.Visible {
			ids[i] = "-" + s.ID
		}
	}
	return strings.Join(ids, ",")
}

// The session write stores the order, writes the todos/notes visibility into
// their feature columns, answers with the normalized list, rejects bad lists
// before writing anything, and `null` resets the order without touching the
// feature switches.
func TestSessionTodaySectionsWrite(t *testing.T) {
	e := newV1Env(t)
	h := &SettingsHandler{Pool: e.Pool}

	rec := e.postTodaySections(h, `{"sections":[
		{"id":"timeline","visible":false},{"id":"todos","visible":true},{"id":"entries","visible":true},
		{"id":"notes","visible":false},{"id":"weight","visible":true},{"id":"nutrition","visible":true}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK            bool                   `json:"ok"`
		TodaySections []service.TodaySection `json:"todaySections"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	const want = "-timeline,todos,entries,-notes,weight,nutrition"
	if got := orderOf(resp.TodaySections); got != want {
		t.Errorf("response = %s, want %s", got, want)
	}
	raw, todos, notes := e.storedToday()
	if !todos || notes {
		t.Errorf("todos_enabled = %v, notes_enabled = %v; want true, false (the list is the switch)", todos, notes)
	}
	if strings.Contains(raw, `"id": "todos", "visible"`) || strings.Contains(raw, `"id": "notes", "visible"`) {
		t.Errorf("stored %s carries a flag for todos or notes; their columns own it", raw)
	}

	for name, body := range map[string]string{
		"entries hidden":   `{"sections":[{"id":"entries","visible":false}]}`,
		"unknown id":       `{"sections":[{"id":"water","visible":true}]}`,
		"duplicate":        `{"sections":[{"id":"weight","visible":true},{"id":"weight","visible":true}]}`,
		"seven":            `{"sections":[{"id":"nutrition","visible":true},{"id":"entries","visible":true},{"id":"todos","visible":true},{"id":"weight","visible":true},{"id":"notes","visible":true},{"id":"timeline","visible":true},{"id":"nutrition","visible":true}]}`,
		"not a list":       `{"sections":"timeline"}`,
		"no sections key":  `{}`,
		"missing visible":  `{"sections":[{"id":"weight"}]}`,
		"null element":     `{"sections":[null]}`,
		"switch todos off": `{"sections":[{"id":"todos","visible":false},{"id":"water","visible":true}]}`,
	} {
		if rec := e.postTodaySections(h, body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", name, rec.Code)
		}
		if r2, td, nt := e.storedToday(); r2 != raw || !td || nt {
			t.Errorf("%s: a rejected request changed the setting (%s todos=%v notes=%v)", name, r2, td, nt)
		}
	}

	// A partial list switches only what it names: todos off, the order kept.
	if rec := e.postTodaySections(h, `{"sections":[{"id":"todos","visible":false}]}`); rec.Code != http.StatusOK {
		t.Fatalf("todos off: %d %s", rec.Code, rec.Body.String())
	}
	if _, todos, notes = e.storedToday(); todos || notes {
		t.Fatalf("after switching todos off: todos %v notes %v, want both false", todos, notes)
	}

	if rec := e.postTodaySections(h, `{"sections":null}`); rec.Code != http.StatusOK {
		t.Fatalf("reset: %d %s", rec.Code, rec.Body.String())
	}
	raw, todos, notes = e.storedToday()
	if raw != "<NULL>" || todos || notes {
		t.Errorf("after reset: column %s todos %v notes %v; want NULL and both switches left off", raw, todos, notes)
	}
}

// The existing todo and note switches and the list are one setting: what the
// switch writes is what the list reads.
func TestTodaySectionsReflectFeatureSwitches(t *testing.T) {
	e := newV1Env(t)
	if rec := e.postTodaySections(&SettingsHandler{Pool: e.Pool}, `{"sections":[{"id":"notes","visible":true},{"id":"todos","visible":true}]}`); rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	toggle := func(path string, fn http.HandlerFunc) {
		rec := httptest.NewRecorder()
		req := e.sessionRequest(http.MethodPost, path, strings.NewReader(`{"enabled":false}`), e.UserID)
		fn(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
	}
	toggle("/api/todos/toggle-enabled", (&TodosHandler{Pool: e.Pool}).ToggleEnabled)
	toggle("/api/notes/toggle-enabled", (&NotesHandler{Pool: e.Pool}).ToggleEnabled)

	cfg := &config.Config{}
	cache := database.NewSettingsCache(e.Pool)
	for path, h := range map[string]http.HandlerFunc{"/api/me": Me(e.Pool, "", cache, cfg), "/api/settings": Settings(e.Pool, "", cache, cfg)} {
		rec := httptest.NewRecorder()
		h(rec, e.sessionRequest(http.MethodGet, path, nil, e.UserID))
		var body struct {
			User struct {
				TodaySections []service.TodaySection `json:"todaySections"`
			} `json:"user"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if got, want := orderOf(body.User.TodaySections), "nutrition,entries,-notes,timeline,-todos,weight"; got != want {
			t.Errorf("GET %s todaySections = %s, want %s", path, got, want)
		}
	}
	// And the v1 read agrees.
	if got, want := orderOf(e.me(e.token(service.ScopeSettingsRead)).User.TodaySections), "nutrition,entries,-notes,timeline,-todos,weight"; got != want {
		t.Errorf("GET /api/v1/me today_sections = %s, want %s", got, want)
	}
}

// A NULL column (every account before this setting) reads as the default.
func TestTodaySectionsDefaultForExistingAccounts(t *testing.T) {
	e := newV1Env(t)
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET today_sections = NULL, todos_enabled = TRUE, notes_enabled = TRUE WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	if got, want := orderOf(e.me(e.token(service.ScopeEntriesRead)).User.TodaySections), strings.Join(service.DefaultTodaySections, ","); got != want {
		t.Errorf("today_sections = %s, want the default %s", got, want)
	}
}

// PATCH /api/v1/me today_sections: written under settings:write, todos/notes
// land in their columns, null resets, and every malformed body is a 422 before
// anything is written.
func TestV1MeTodaySections(t *testing.T) {
	e := newV1Env(t)
	write := e.token(service.ScopeSettingsWrite)

	u := e.patchMe(write, `{"today_sections":[{"id":"weight","visible":false},{"id":"todos","visible":true},{"id":"timeline","visible":true}]}`).User
	if got, want := orderOf(u.TodaySections), "nutrition,entries,-weight,notes,todos,timeline"; got != want {
		t.Errorf("echo = %s, want %s", got, want)
	}
	raw, todos, notes := e.storedToday()
	if !todos || !notes {
		t.Errorf("todos_enabled %v notes_enabled %v; want true (written) and true (untouched)", todos, notes)
	}

	if rec := e.patch("/api/v1/me", e.token(service.ScopeSettingsRead), `{"today_sections":null}`); rec.Code != http.StatusForbidden {
		t.Errorf("settings:read PATCH = %d, want 403", rec.Code)
	}

	for name, body := range map[string]string{
		"entries hidden":    `{"today_sections":[{"id":"entries","visible":false}]}`,
		"unknown":           `{"today_sections":[{"id":"water","visible":true}]}`,
		"duplicate":         `{"today_sections":[{"id":"notes","visible":true},{"id":"notes","visible":false}]}`,
		"seven":             `{"today_sections":[{"id":"nutrition","visible":true},{"id":"entries","visible":true},{"id":"todos","visible":true},{"id":"weight","visible":true},{"id":"notes","visible":true},{"id":"timeline","visible":true},{"id":"weight","visible":true}]}`,
		"null element":      `{"today_sections":[null]}`,
		"string element":    `{"today_sections":["weight"]}`,
		"missing visible":   `{"today_sections":[{"id":"weight"}]}`,
		"extra key":         `{"today_sections":[{"id":"weight","visible":true,"pos":1}]}`,
		"visible as string": `{"today_sections":[{"id":"weight","visible":"true"}]}`,
		"features disagree": `{"features":{"todos":false},"today_sections":[{"id":"todos","visible":true}]}`,
	} {
		rec := e.patch("/api/v1/me", write, body)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: status %d, want 422: %s", name, rec.Code, rec.Body.String())
			continue
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
			t.Errorf("%s: Content-Type %q, want problem+json", name, ct)
		}
		if r2, td, nt := e.storedToday(); r2 != raw || !td || !nt {
			t.Errorf("%s: a rejected PATCH changed the setting", name)
		}
	}
	if rec := e.patch("/api/v1/me", write, `{"today_sections":"weight"}`); rec.Code < 400 || rec.Code >= 500 {
		t.Errorf("not an array: status %d, want a 4xx", rec.Code)
	}

	// Agreeing with features is fine and writes the switch once.
	u = e.patchMe(write, `{"features":{"notes":false},"today_sections":[{"id":"notes","visible":false}]}`).User
	if _, _, nt := e.storedToday(); nt {
		t.Error("notes_enabled still true after an agreeing PATCH")
	}
	if v, _ := service.TodaySectionFlag(u.TodaySections, "notes"); v {
		t.Error("echo shows notes visible")
	}

	u = e.patchMe(write, `{"today_sections":null}`).User
	if got, want := orderOf(u.TodaySections), "nutrition,entries,todos,weight,-notes,timeline"; got != want {
		t.Errorf("after reset = %s, want %s (default order, switches untouched)", got, want)
	}
	if raw, _, _ := e.storedToday(); raw != "<NULL>" {
		t.Errorf("column after reset = %s, want NULL", raw)
	}
}

// Both writes announce settings-change, so another tab or device re-renders Today.
func TestTodaySectionsWritesBroadcastSettingsChange(t *testing.T) {
	e := newV1Env(t)
	broker := sse.NewBroker(nil) // local delivery
	stream := broker.Subscribe(e.UserID)
	defer broker.Unsubscribe(e.UserID, stream)

	expect := func(what string) {
		t.Helper()
		select {
		case msg := <-stream:
			if !strings.Contains(string(msg), "event: settings-change") || !strings.Contains(string(msg), "todaySections") {
				t.Errorf("%s: got %q, want a settings-change carrying todaySections", what, msg)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("%s: no settings-change", what)
		}
	}

	if rec := e.postTodaySections(&SettingsHandler{Pool: e.Pool, Broker: broker}, `{"sections":[{"id":"timeline","visible":false}]}`); rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	expect("POST /settings/today-sections")

	h := &V1Handler{Pool: e.Pool, BuildVersion: "v1-integration-test", Broker: broker}
	r := chi.NewRouter()
	r.Mount("/api/v1", h.MountAPIV1(e.Pool))
	e.Router = r
	if rec := e.patch("/api/v1/me", e.token(service.ScopeSettingsWrite), `{"today_sections":null}`); rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	expect("PATCH /api/v1/me")
}
