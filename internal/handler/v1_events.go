package handler

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"schautrack/internal/apierr"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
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
	// The cap is checked before anything is written or started, so a
	// refused stream gets a problem response, not a 200 that ends at once.
	ch, ok := h.Broker.TrySubscribe(user.ID, sse.SurfaceV1, MaxV1EventStreams)
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(sse.StreamRetryAfter/time.Second)))
		apierr.Write(w, r, apierr.New(http.StatusTooManyRequests, "too-many-streams", "Too many event streams",
			fmt.Sprintf("This account already has %d open event streams on this server. Close one, or retry after Retry-After seconds.", MaxV1EventStreams)))
		return
	}
	var scopes []string
	token := middleware.GetAPIToken(r)
	if token != nil {
		scopes = token.Scopes
		// The token was checked once, when the stream connected. A stream
		// lives for hours, so without this a revoked or expired token kept
		// receiving its account's (and its friends') activity for as long as
		// the connection stayed up: revocation, the kill switch for a leaked
		// token, did not reach the one request that never ends.
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		go h.closeWhenTokenInactive(ctx, cancel, token)
		r = r.WithContext(ctx)
	}
	h.Broker.Stream(w, r, user.ID, ch, v1EventFilter(user.ID, scopes))
}

// MaxV1EventStreams caps concurrent GET /api/v1/events streams per ACCOUNT
// (not per token: tokens are free to mint), per instance. Each stream holds a
// connection and a goroutine for hours. Ten leaves room for a phone, a tablet
// and some scripts, and for connections a mobile network dropped without the
// server noticing yet. A client that stops reading frees its slot once a write
// times out (sse.streamWriteTimeout); one that vanished without closing frees
// it only when TCP, or the reverse proxy in front, gives up on the connection.
const MaxV1EventStreams = 10

// defaultEventsRecheck bounds how long a stream outlives its token's
// revocation. Each open stream costs one primary-key lookup per interval.
const defaultEventsRecheck = 15 * time.Second

// closeWhenTokenInactive cancels an event stream once its token is revoked,
// deleted or expired. Expiry is known up front, so it is a timer of its own;
// revocation can only be noticed by asking, on a ticker. The re-check works
// across replicas because it reads the database, not a local signal.
//
// A failed lookup keeps the stream open: the token was valid at the last
// check, and closing every stream on a database blip would only turn it into
// a reconnect storm against the same unreachable database.
func (h *V1Handler) closeWhenTokenInactive(ctx context.Context, cancel context.CancelFunc, token *model.APIToken) {
	every := h.EventsRecheck
	if every <= 0 {
		every = defaultEventsRecheck
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()

	var expired <-chan time.Time
	if token.ExpiresAt != nil {
		timer := time.NewTimer(time.Until(*token.ExpiresAt))
		defer timer.Stop()
		expired = timer.C
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-expired:
			cancel()
			return
		case <-ticker.C:
			if h.Pool == nil {
				continue // route-table tests run without a database
			}
			active, err := service.APITokenActive(ctx, h.Pool, token.ID)
			if err != nil {
				if ctx.Err() == nil {
					slog.Warn("event stream token re-check failed", "error", err, "token_id", token.ID)
				}
				continue
			}
			if !active {
				cancel()
				return
			}
		}
	}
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
