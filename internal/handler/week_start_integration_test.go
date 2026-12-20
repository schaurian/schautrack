package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/service"
)

// storedWeekStart reads users.week_start, "<NULL>" for Automatic.
func (e *v1Env) storedWeekStart(userID int) string {
	e.t.Helper()
	var ws *string
	if err := e.Pool.QueryRow(e.Ctx, `SELECT week_start FROM users WHERE id = $1`, userID).Scan(&ws); err != nil {
		e.t.Fatal(err)
	}
	if ws == nil {
		return "<NULL>"
	}
	return *ws
}

func (e *v1Env) postPreferences(body string) *httptest.ResponseRecorder {
	e.t.Helper()
	h := &SettingsHandler{Pool: e.Pool}
	rec := httptest.NewRecorder()
	req := e.sessionRequest(http.MethodPost, "/settings/preferences", strings.NewReader(body), e.UserID)
	req.Header.Set("Content-Type", "application/json")
	h.Preferences(rec, req)
	return rec
}

// The week start is saved with the other preferences, NULL is Automatic, and
// a request without the key leaves it alone: the endpoint rewrites every other
// preference, so an older client must not reset the choice.
func TestPreferencesWeekStart(t *testing.T) {
	e := newV1Env(t)
	steps := []struct {
		name   string
		body   string
		status int
		want   string
	}{
		{"monday", `{"weight_unit":"kg","timezone":"","language":"","week_start":"monday"}`, 200, "monday"},
		{"absent key keeps it", `{"weight_unit":"kg","timezone":"","language":""}`, 200, "monday"},
		{"case and space", `{"weight_unit":"kg","timezone":"","language":"","week_start":" Saturday "}`, 200, "saturday"},
		{"empty is automatic", `{"weight_unit":"kg","timezone":"","language":"","week_start":""}`, 200, "<NULL>"},
		{"sunday", `{"weight_unit":"kg","timezone":"","language":"","week_start":"sunday"}`, 200, "sunday"},
		{"auto is automatic", `{"weight_unit":"kg","timezone":"","language":"","week_start":"auto"}`, 200, "<NULL>"},
		{"set again", `{"weight_unit":"kg","timezone":"","language":"","week_start":"monday"}`, 200, "monday"},
		// Rejected before anything is written: the unit stays kg too.
		{"unknown day", `{"weight_unit":"lb","timezone":"","language":"","week_start":"friday"}`, 400, "monday"},
	}
	for _, s := range steps {
		rec := e.postPreferences(s.body)
		if rec.Code != s.status {
			t.Fatalf("%s: status = %d, want %d: %s", s.name, rec.Code, s.status, rec.Body.String())
		}
		if got := e.storedWeekStart(e.UserID); got != s.want {
			t.Fatalf("%s: stored week_start = %q, want %q", s.name, got, s.want)
		}
	}
	var unit string
	if err := e.Pool.QueryRow(e.Ctx, `SELECT weight_unit FROM users WHERE id = $1`, e.UserID).Scan(&unit); err != nil {
		t.Fatal(err)
	}
	if unit != "kg" {
		t.Errorf("weight_unit = %q after a rejected request, want kg unchanged", unit)
	}
}

// The column only holds the three days; the handlers validate, the CHECK is
// the backstop.
func TestWeekStartColumnRejectsOtherDays(t *testing.T) {
	e := newV1Env(t)
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET week_start = 'friday' WHERE id = $1`, e.UserID); err == nil {
		t.Fatal("storing week_start = 'friday' succeeded, want the CHECK constraint to reject it")
	}
}

// The SPA reads the week start from /api/me (the auth store) and
// /api/settings (the Settings page): both must carry it, null for Automatic.
func TestSessionPayloadsCarryWeekStart(t *testing.T) {
	e := newV1Env(t)
	cfg := &config.Config{}
	cache := database.NewSettingsCache(e.Pool)
	handlers := map[string]http.HandlerFunc{
		"/api/me":       Me(e.Pool, "", cache, cfg),
		"/api/settings": Settings(e.Pool, "", cache, cfg),
	}
	for _, stored := range []any{"saturday", nil} {
		if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET week_start = $1 WHERE id = $2`, stored, e.UserID); err != nil {
			t.Fatal(err)
		}
		for path, h := range handlers {
			rec := httptest.NewRecorder()
			h(rec, e.sessionRequest(http.MethodGet, path, nil, e.UserID))
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body.String())
			}
			var body struct {
				User map[string]any `json:"user"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			got, present := body.User["weekStart"]
			if !present || got != stored {
				t.Errorf("GET %s user.weekStart = %v (present %v), want %v", path, got, present, stored)
			}
		}
	}
}

// PATCH /api/v1/me sets and clears it (null = Automatic, invariant 7), GET
// reads it back, and an unknown day is a 422 that changes nothing.
func TestV1MeWeekStart(t *testing.T) {
	e := newV1Env(t)
	write := e.token(service.ScopeSettingsWrite)
	read := e.token(service.ScopeSettingsRead)

	if me := e.me(read); me.User.WeekStart != nil {
		t.Fatalf("fresh account week_start = %q, want null", *me.User.WeekStart)
	}
	if me := e.patchMe(write, `{"week_start":"Sunday"}`); me.User.WeekStart == nil || *me.User.WeekStart != "sunday" {
		t.Fatalf("after PATCH sunday: week_start = %v, want sunday", me.User.WeekStart)
	}
	if me := e.me(read); me.User.WeekStart == nil || *me.User.WeekStart != "sunday" {
		t.Fatalf("GET after PATCH sunday: week_start = %v, want sunday", me.User.WeekStart)
	}
	// An unrelated patch leaves it alone.
	if me := e.patchMe(write, `{"weight_unit":"lb"}`); me.User.WeekStart == nil || *me.User.WeekStart != "sunday" {
		t.Fatalf("after an unrelated PATCH: week_start = %v, want sunday", me.User.WeekStart)
	}
	rec := e.patch("/api/v1/me", write, `{"week_start":"friday"}`)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH friday: status = %d, want 422: %s", rec.Code, rec.Body.String())
	}
	if got := e.storedWeekStart(e.UserID); got != "sunday" {
		t.Fatalf("after a rejected PATCH: stored = %q, want sunday", got)
	}
	if me := e.patchMe(write, `{"week_start":null}`); me.User.WeekStart != nil {
		t.Fatalf("after PATCH null: week_start = %q, want null", *me.User.WeekStart)
	}
	if got := e.storedWeekStart(e.UserID); got != "<NULL>" {
		t.Fatalf("after PATCH null: stored = %q, want NULL", got)
	}
}
