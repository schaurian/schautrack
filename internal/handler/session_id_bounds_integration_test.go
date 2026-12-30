package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/config"
	"schautrack/internal/model"
	"schautrack/internal/sse"
)

// Every session-surface route that takes a row id — from the path or the JSON
// body — answers an id outside int4's positive range with the session's own
// 400 ({"ok": false, "error": ...}). Before, these routes checked only for a
// parse error or for zero, so an id above model.MaxID reached Postgres and the
// driver's encoding error came back as a 500. The v1 surface already goes
// through model.ParseID (pathID); this is the session half.
func TestSessionRoutesRejectOutOfRangeIDs(t *testing.T) {
	e := newV1Env(t)
	broker := sse.NewBroker(e.Pool)
	cfg := &config.Config{}

	passkeys := &PasskeyHandler{Pool: e.Pool}
	sso := &OIDCHandler{Pool: e.Pool, Cfg: cfg}
	links := &LinksHandler{Pool: e.Pool, Broker: broker}
	tokens := &APITokensHandler{Pool: e.Pool}
	weight := &WeightHandler{Pool: e.Pool, Broker: broker}
	entries := &EntriesHandler{Pool: e.Pool, Broker: broker, Cfg: cfg}
	foods := &SavedFoodsHandler{Pool: e.Pool, Broker: broker}
	todos := &TodosHandler{Pool: e.Pool, Broker: broker}
	admin := &AdminHandler{Pool: e.Pool, Cfg: cfg}

	// Each route is mounted at the path cmd/server uses. %s is where the id
	// goes: in the path for {id} routes, in the JSON body for the others.
	routes := []struct {
		pattern string
		h       http.HandlerFunc
		path    string
		body    string
	}{
		{"/passkeys/delete", passkeys.Delete, "/passkeys/delete", `{"id":%s}`},
		{"/passkeys/rename", passkeys.Rename, "/passkeys/rename", `{"id":%s,"name":"Laptop"}`},
		{"/settings/oidc/unlink", sso.Unlink, "/settings/oidc/unlink", `{"id":%s}`},
		{"/settings/link/respond", links.LinkRespond, "/settings/link/respond", `{"request_id":%s,"action":"accept"}`},
		{"/settings/link/remove", links.LinkRemove, "/settings/link/remove", `{"link_id":%s}`},
		{"/links/{id}/label", links.LinkLabel, "/links/%s/label", `{"label":"Partner"}`},
		{"/links/{id}/shares", links.SetShares, "/links/%s/shares", `{"entries":true}`},
		{"/api/tokens/{id}/delete", tokens.Revoke, "/api/tokens/%s/delete", `{}`},
		{"/weight/{id}/delete", weight.WeightDelete, "/weight/%s/delete", `{}`},
		{"/entries/{id}/update", entries.UpdateEntry, "/entries/%s/update", `{"amount":"100"}`},
		{"/entries/{id}/delete", entries.DeleteEntry, "/entries/%s/delete", `{}`},
		{"/api/saved-foods/{id}/update", foods.Update, "/api/saved-foods/%s/update", `{"name":"Oats"}`},
		{"/api/saved-foods/{id}/delete", foods.Delete, "/api/saved-foods/%s/delete", `{}`},
		{"/api/saved-foods/{id}/track", foods.Track, "/api/saved-foods/%s/track", `{}`},
		{"/api/entries/{id}/save-as-food", foods.SaveFromEntry, "/api/entries/%s/save-as-food", `{}`},
		{"/api/todos/{id}/update", todos.Update, "/api/todos/%s/update", `{"name":"Walk"}`},
		{"/api/todos/{id}/delete", todos.Delete, "/api/todos/%s/delete", `{}`},
		{"/api/todos/{id}/toggle", todos.Toggle, "/api/todos/%s/toggle", `{}`},
		{"/api/todos/reorder", todos.Reorder, "/api/todos/reorder", `{"order":[%s]}`},
		{"/admin/users/{id}/delete", admin.DeleteUser, "/admin/users/%s/delete", `{}`},
		{"/admin/invites/{id}/delete", admin.DeleteInvite, "/admin/invites/%s/delete", `{}`},
	}

	r := chi.NewRouter()
	for _, rt := range routes {
		r.Post(rt.pattern, rt.h)
	}
	serve := func(path, body string) *httptest.ResponseRecorder {
		req := e.sessionRequest(http.MethodPost, path, strings.NewReader(body), e.UserID)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}
	fill := func(path, body, id string) (string, string) {
		if strings.Contains(path, "%s") {
			return fmt.Sprintf(path, id), body
		}
		return path, fmt.Sprintf(body, id)
	}

	for _, rt := range routes {
		for _, id := range []string{
			fmt.Sprint(int64(model.MaxID) + 1), // the smallest value int4 cannot hold
			"34359738367",
			"0",
			"-1",
		} {
			t.Run(strings.TrimPrefix(rt.pattern, "/")+"/"+id, func(t *testing.T) {
				rec := serve(fill(rt.path, rt.body, id))
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("id %s: status %d, want 400; body %s", id, rec.Code, rec.Body.String())
				}
				var got struct {
					OK    *bool  `json:"ok"`
					Error string `json:"error"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.OK == nil || *got.OK || got.Error == "" {
					t.Errorf("id %s: body %s is not the session error shape", id, rec.Body.String())
				}
			})
		}
		// The largest id int4 holds is a well-formed id that matches no row:
		// the bound must not refuse it, and the database must not choke on it.
		t.Run(strings.TrimPrefix(rt.pattern, "/")+"/max", func(t *testing.T) {
			rec := serve(fill(rt.path, rt.body, fmt.Sprint(model.MaxID)))
			if rec.Code >= http.StatusInternalServerError {
				t.Errorf("id %d: status %d; body %s", model.MaxID, rec.Code, rec.Body.String())
			}
		})
	}

	// A reorder list is JSON numbers: a fraction is not an id either.
	if rec := serve("/api/todos/reorder", `{"order":[1.5]}`); rec.Code != http.StatusBadRequest {
		t.Errorf("reorder with a fractional id: status %d, want 400", rec.Code)
	}
}
