package handler

import (
	"net/http"
	"strings"

	"schautrack/internal/apierr"
	"schautrack/internal/middleware"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

// EventsV1 handles GET /api/v1/events: the same change notifications the web
// app's /api/events stream carries, filtered by what the token may read.
//
// Any valid token may connect, but each event is delivered only when the
// token could read what changed (eventAllowed). An event caused by ANOTHER
// account — the broker fans a friend's changes out to everyone they share
// with — additionally needs links:read: without it the token cannot read that
// account's data, so it must not learn when that account logs a meal either.
//
// Payloads are refetch hints, never data; the spec says so too.
func (h *V1Handler) EventsV1(w http.ResponseWriter, r *http.Request) {
	if h.Broker == nil {
		apierr.Write(w, r, apierr.New(http.StatusNotFound, "feature-disabled",
			"Not found", "Realtime events are not available on this server."))
		return
	}
	user := v1User(r)
	var scopes []string
	if token := middleware.GetAPIToken(r); token != nil {
		scopes = token.Scopes
	}
	h.Broker.ServeFiltered(w, r, user.ID, v1EventFilter(user.ID, scopes))
}

// v1EventFilter builds the per-stream filter for a token's scopes.
func v1EventFilter(userID int, scopes []string) sse.AllowFunc {
	return func(event string, sourceUserID int) bool {
		return eventAllowed(scopes, userID, event, sourceUserID)
	}
}

// eventAllowed is the scope rule for one event. Unknown events are dropped:
// a new event type must be added here deliberately, with the scope that
// guards what it announces, before a token sees it.
func eventAllowed(scopes []string, userID int, event string, sourceUserID int) bool {
	has := func(s string) bool { return service.ScopeSatisfies(scopes, s) }

	if sourceUserID != 0 && sourceUserID != userID && !has(service.ScopeLinksRead) {
		return false
	}
	switch {
	case event == "entry-change":
		// Entries and weight share this event name (BroadcastWeightChange).
		return has(service.ScopeEntriesRead) || has(service.ScopeWeightRead)
	case event == "todo-change":
		return has(service.ScopeTodosRead)
	case event == "note-change":
		return has(service.ScopeNotesRead)
	case event == "saved-food-change":
		return has(service.ScopeFoodsRead)
	case event == "settings-change":
		return true
	case strings.HasPrefix(event, "link-"):
		return has(service.ScopeLinksRead)
	}
	return false
}
