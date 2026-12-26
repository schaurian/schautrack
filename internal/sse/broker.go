package sse

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/service"
)

// linkTarget is one accepted link of a source user: the friend's ID and what
// the SOURCE shares toward that friend (service.LinkUser.SharesWithThem).
type linkTarget struct {
	userID int
	shares map[string]bool
}

// linkCacheEntry holds a resolved set of accepted links for one source user
// together with its expiry.
type linkCacheEntry struct {
	linked  []linkTarget
	expires time.Time
}

// Broker manages SSE connections per user.
type Broker struct {
	mu      sync.RWMutex
	clients map[int]map[chan []byte]struct{}
	pool    *pgxpool.Pool

	// linkMu guards linkCache, a short-TTL cache of each user's accepted-link
	// target IDs so a burst of broadcasts does not repeat the same DB lookup,
	// and the two counters that keep a lookup racing an invalidation from
	// refilling the cache with what it read before the change: linkGen is
	// bumped per user by invalidateLocal, linkEpoch by clearLinkCache.
	linkMu    sync.Mutex
	linkCache map[int]linkCacheEntry
	linkGen   map[int]uint64
	linkEpoch uint64

	// loadLinks resolves a user's accepted links; nil means the database.
	// A seam for tests that need to interleave a lookup with an invalidation.
	loadLinks func(ctx context.Context, userID int) ([]linkTarget, error)
	// afterCacheClear, when set, runs right after clearLinkCache — a seam for
	// tests that check what the instance can still hear at that moment.
	afterCacheClear func()

	// listenedBefore is set by the first successful LISTEN; every later one
	// is a reconnect after a gap.
	listenedBefore atomic.Bool

	// surfaces tags each capped stream's channel with the surface it was
	// opened on (SurfaceWeb, SurfaceV1), under mu. Counting a user's streams
	// walks clients[userID] and reads this tag, so the count can never drift
	// from the set of streams actually held: whatever removes a channel from
	// clients (Unsubscribe, endLocalStreams) also frees its slot. A separate
	// counter would leak a slot every time endLocalStreams swapped the map
	// out from under a stream whose later Unsubscribe is then a no-op.
	surfaces map[chan []byte]string

	// onSettingsInvalidated drops this instance's admin-settings cache. It is
	// called when another instance (or this one) announces an admin-setting
	// write, and after every LISTEN reconnect, since an announcement sent
	// during the gap was never heard. Set it with SetSettingsInvalidator
	// before Listen starts.
	onSettingsInvalidated func()
}

// Stream surfaces, each with its own per-account cap: the web app's open
// tabs must not use up the slots a phone app or an API script needs.
const (
	SurfaceWeb = "web"
	SurfaceV1  = "v1"
)

// MaxWebStreamsPerAccount caps the session surface's concurrent
// /events/entries streams per account, per instance. The web app opens one
// per tab, so it is generous; it exists so one account cannot pin an
// unbounded number of goroutines and connections.
const MaxWebStreamsPerAccount = 20

// StreamRetryAfter is what a refused stream is told to wait. A slot frees
// when any of the account's streams disconnects. A client that stops reading
// is noticed once a write cannot complete within streamWriteTimeout; a peer
// that vanished without closing (a phone dropping off the network) is noticed
// only when TCP gives up on it, or, behind a reverse proxy, when the proxy
// closes the upstream connection.
const StreamRetryAfter = 30 * time.Second

// streamKeepalive is how often an idle stream sends a ping. It keeps proxy
// idle timeouts from closing a quiet stream.
var streamKeepalive = 25 * time.Second

// streamWriteTimeout bounds each write to a stream (an event or a ping). The
// deadline is set afresh before every write, so a stream can stay open for
// hours, but one whose client stopped reading ends, and frees its cap slot,
// once its buffers are full and a write has waited this long.
var streamWriteTimeout = 30 * time.Second

// linkStamp is the cache version a lookup started from. storeLinks only keeps
// the result if neither the user's generation nor the epoch moved meanwhile.
type linkStamp struct {
	gen, epoch uint64
}

func NewBroker(pool *pgxpool.Pool) *Broker {
	b := &Broker{
		clients:   make(map[int]map[chan []byte]struct{}),
		pool:      pool,
		linkCache: make(map[int]linkCacheEntry),
	}
	go b.cleanupLoop()
	return b
}

func (b *Broker) Subscribe(userID int) chan []byte {
	ch, _ := b.TrySubscribe(userID, "", 0)
	return ch
}

// TrySubscribe registers a stream for userID on surface unless the account
// already holds max streams on that surface on this instance; max <= 0 means
// no cap. The check and the add happen under one lock, so concurrent
// connects cannot overshoot. The cap is per instance: with N replicas an
// account can hold up to N*max streams in total.
func (b *Broker) TrySubscribe(userID int, surface string, max int) (chan []byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if max > 0 {
		n := 0
		for c := range b.clients[userID] {
			if b.surfaces[c] == surface {
				n++
			}
		}
		if n >= max {
			return nil, false
		}
	}
	ch := make(chan []byte, 16)
	if b.clients[userID] == nil {
		b.clients[userID] = make(map[chan []byte]struct{})
	}
	b.clients[userID][ch] = struct{}{}
	if surface != "" {
		if b.surfaces == nil {
			b.surfaces = make(map[chan []byte]string)
		}
		b.surfaces[ch] = surface
	}
	return ch, true
}

// StreamCount reports how many streams userID holds on surface on this
// instance.
func (b *Broker) StreamCount(userID int, surface string) int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	n := 0
	for c := range b.clients[userID] {
		if b.surfaces[c] == surface {
			n++
		}
	}
	return n
}

// Unsubscribe removes ch and closes it. A channel that endLocalStreams already
// removed and closed is left alone, so a stream's deferred Unsubscribe after
// that is a no-op rather than a double close.
func (b *Broker) Unsubscribe(userID int, ch chan []byte) {
	b.mu.Lock()
	registered := false
	delete(b.surfaces, ch)
	if set, ok := b.clients[userID]; ok {
		_, registered = set[ch]
		delete(set, ch)
		if len(set) == 0 {
			delete(b.clients, userID)
		}
	}
	b.mu.Unlock()
	if registered {
		close(ch)
	}
}

// endLocalStreams closes every stream this instance holds. Each one's
// ServeFiltered loop then returns, and its client reconnects — which is the
// one signal every client already treats as "refetch everything": the web app
// revalidates its queries when its EventSource reopens, and the native apps
// emit their resync. It runs once LISTEN is re-established: an event
// published while this instance was not listening never reached its streams,
// and nothing else would tell them.
func (b *Broker) endLocalStreams() {
	b.mu.Lock()
	clients := b.clients
	b.clients = make(map[int]map[chan []byte]struct{})
	b.surfaces = nil
	// Closed under the write lock: deliverLocal sends under the read lock, so
	// no send can race a close here.
	n := 0
	for _, set := range clients {
		for ch := range set {
			close(ch)
			n++
		}
	}
	b.mu.Unlock()
	if n > 0 {
		slog.Info("sse: ended local streams after a listener gap so clients resync", "streams", n)
	}
}

// notifyChannel is the Postgres LISTEN/NOTIFY channel every instance uses to
// fan events out to its own subscribers.
const notifyChannel = "schautrack_events"

// pgNotifyMaxPayload is Postgres' hard limit for a NOTIFY payload (8000 bytes).
const pgNotifyMaxPayload = 8000

// envelope is one event addressed to one user, as it travels through Postgres.
//
// An envelope with Invalidate set is not an event but a link-cache
// invalidation for those users, so a share revoked on one instance stops
// activity events from every instance, not just after the cache TTL elsewhere.
// (An instance predating the field reads it as an event for user 0, which has
// no subscribers.)
type envelope struct {
	UserID     int             `json:"u"`
	Event      string          `json:"e"`
	Data       json.RawMessage `json:"d"`
	Invalidate []int           `json:"i,omitempty"`
	// Settings announces an admin-settings write: every instance drops its
	// settings cache. Instances that predate the field decode it as an event
	// for user 0, which nobody subscribes to, so a mixed rollout is harmless.
	Settings bool `json:"s,omitempty"`
	// Users addresses one event to several users at once: an activity
	// broadcast to the source and its linked friends is one NOTIFY instead of
	// one per recipient. UserID still carries Users[0] (the source), so an
	// instance predating the field delivers it to the source at least.
	Users []int `json:"us,omitempty"`
}

// SendEvent delivers an event to every connection of one user — including the
// ones held by *other* instances.
//
// A subscriber's channel lives in the memory of whichever instance is serving
// its SSE stream, while the write that triggers the event can land on any
// instance. So events are published through Postgres NOTIFY and delivered by
// each instance's listener (including this one's), rather than written straight
// to the local map. Publishing locally instead would mean a user only sees
// realtime updates when their write happens to hit the same pod that holds
// their stream.
func (b *Broker) SendEvent(userID int, eventName string, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}

	if b.pool == nil {
		// No database to publish through (tests, and any future in-process use).
		b.deliverLocal(userID, eventName, data)
		return
	}

	msg, err := json.Marshal(envelope{UserID: userID, Event: eventName, Data: data})
	if err != nil || len(msg) > pgNotifyMaxPayload {
		// Oversized or unmarshalable: still serve the connections we hold, so
		// a single-instance deployment degrades to exactly the old behaviour.
		slog.Warn("sse: publishing locally only", "event", eventName, "bytes", len(msg), "error", err)
		b.deliverLocal(userID, eventName, data)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := b.pool.Exec(ctx, "SELECT pg_notify($1, $2)", notifyChannel, string(msg)); err != nil {
		// Postgres unreachable — local delivery is better than none.
		slog.Error("sse: pg_notify failed, delivering locally only", "event", eventName, "error", err)
		b.deliverLocal(userID, eventName, data)
	}
}

// deliverLocal writes an event to the subscribers this instance holds.
func (b *Broker) deliverLocal(userID int, eventName string, data []byte) {
	msg := fmt.Appendf(nil, "event: %s\ndata: %s\n\n", eventName, data)

	b.mu.RLock()
	defer b.mu.RUnlock()
	for ch := range b.clients[userID] {
		select {
		case ch <- msg:
		default:
			// Channel full, skip
		}
	}
}

// Listen consumes the NOTIFY channel for the lifetime of ctx and hands each
// event to this instance's subscribers. It reconnects with backoff, and uses
// its own connection rather than one from the shared pool — a LISTEN occupies
// its connection permanently, and the pool is sized for request traffic.
//
// The backoff grows only across attempts that never got LISTEN in place. A
// connection that did listen resets it, so a drop after a healthy session is
// retried after listenRetryMin again. It used to double on every drop for the
// life of the process, leaving each later gap deaf for longer: 1, 2, 4 … 30 s.
func (b *Broker) Listen(ctx context.Context, dsn string) {
	backoff := listenRetryMin
	for {
		listened, err := b.listenOnce(ctx, dsn)
		if listened {
			backoff = listenRetryMin
		}
		if err != nil && ctx.Err() == nil {
			slog.Error("sse: listener connection lost", "error", err, "retry_in", backoff)
		}
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, listenRetryMax)
	}
}

// The listener's reconnect backoff bounds.
const (
	listenRetryMin = time.Second
	listenRetryMax = 30 * time.Second
)

// listenOnce holds one LISTEN connection until it fails. listened reports
// whether LISTEN was in place at some point, which is what resets Listen's
// backoff.
func (b *Broker) listenOnce(ctx context.Context, dsn string) (listened bool, err error) {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return false, err
	}
	defer conn.Close(context.Background())

	if _, err := conn.Exec(ctx, "LISTEN "+notifyChannel); err != nil {
		return false, err
	}
	// Events published during a reconnect gap never reached the streams this
	// instance holds. Ending them makes every client reconnect and refetch.
	// Not on the first LISTEN: the process has only just started, and its
	// streams have had no gap to miss anything in.
	if b.listenedBefore.Swap(true) {
		b.endLocalStreams()
	}
	// Invalidations from that gap are lost the same way, so nothing in the
	// cache can be trusted any more. Both happen only now that LISTEN is in
	// place: every event and invalidation from here on will be heard.
	b.clearLinkCache()
	if b.onSettingsInvalidated != nil {
		b.onSettingsInvalidated()
	}
	slog.Info("sse: listening for cross-instance events", "channel", notifyChannel)

	for {
		n, err := conn.WaitForNotification(ctx)
		if err != nil {
			return true, err
		}
		b.handleNotification(n.Payload)
	}
}

// handleNotification applies one message heard on notifyChannel: a link-cache
// invalidation, or an event for this instance's subscribers.
func (b *Broker) handleNotification(payload string) {
	var env envelope
	if err := json.Unmarshal([]byte(payload), &env); err != nil {
		slog.Error("sse: dropping malformed event", "error", err)
		return
	}
	if env.Settings {
		if b.onSettingsInvalidated != nil {
			b.onSettingsInvalidated()
		}
		return
	}
	if len(env.Invalidate) > 0 {
		b.invalidateLocal(env.Invalidate...)
		return
	}
	if len(env.Users) > 0 {
		for _, id := range env.Users {
			b.deliverLocal(id, env.Event, env.Data)
		}
		return
	}
	b.deliverLocal(env.UserID, env.Event, env.Data)
}

// The activity broadcasts below reach the source user and only those linked
// friends the source shares the matching category with. An event carries no
// data, but its arrival alone tells the receiver "they just logged a meal /
// weighed in / edited a note" — so a friend who cannot see that category must
// not get it either. Same reasoning as BroadcastSavedFoodChange.

// BroadcastEntryChange announces a change to calorie entries or to the daily
// budget (planner) — the nutrition category.
func (b *Broker) BroadcastEntryChange(sourceUserID int) {
	b.broadcastActivity(sourceUserID, "entry-change", service.ShareNutrition)
}

// BroadcastWeightChange announces a weight change. The event name stays
// "entry-change": the client refetches weight on it.
func (b *Broker) BroadcastWeightChange(sourceUserID int) {
	b.broadcastActivity(sourceUserID, "entry-change", service.ShareWeight)
}

func (b *Broker) BroadcastTodoChange(sourceUserID int) {
	b.broadcastActivity(sourceUserID, "todo-change", service.ShareTodos)
}

func (b *Broker) BroadcastNoteChange(sourceUserID int) {
	b.broadcastActivity(sourceUserID, "note-change", service.ShareNotes)
}

func (b *Broker) broadcastActivity(sourceUserID int, event, category string) {
	payload := map[string]any{"sourceUserId": sourceUserID, "at": time.Now().UnixMilli()}
	b.sendEventToUsers(b.getTargets(sourceUserID, category), event, payload)
}

// sendEventToUsers is SendEvent for several recipients of the same event, in
// ONE notification. Every NOTIFY is its own transaction, and Postgres
// serialises NOTIFY commits on a single lock, so publishing per recipient made
// each write in a linked group pay that many round trips and lock waits in
// the request path; the load test showed them queued on Lock:object.
func (b *Broker) sendEventToUsers(userIDs []int, eventName string, payload any) {
	if len(userIDs) == 0 {
		return
	}
	if len(userIDs) == 1 || b.pool == nil {
		for _, id := range userIDs {
			b.SendEvent(id, eventName, payload)
		}
		return
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	msg, err := json.Marshal(envelope{UserID: userIDs[0], Event: eventName, Data: data, Users: userIDs})
	if err != nil || len(msg) > pgNotifyMaxPayload {
		// Too many recipients for one payload: one notification each, as before.
		for _, id := range userIDs {
			b.SendEvent(id, eventName, payload)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := b.pool.Exec(ctx, "SELECT pg_notify($1, $2)", notifyChannel, string(msg)); err != nil {
		slog.Error("sse: pg_notify failed, delivering locally only", "event", eventName, "error", err)
		for _, id := range userIDs {
			b.deliverLocal(id, eventName, data)
		}
	}
}

// BroadcastSavedFoodChange notifies the owner and only those linked friends the
// owner shares quick-adds with: a friend who is not shared savedfoods has
// nothing to refetch, so an event to them is both wasted work and an activity
// oracle.
func (b *Broker) BroadcastSavedFoodChange(sourceUserID int) {
	b.broadcastActivity(sourceUserID, "saved-food-change", service.ShareSavedFoods)
}

func (b *Broker) BroadcastSettingsChange(userID int, settings any) {
	b.SendEvent(userID, "settings-change", settings)
}

func (b *Broker) BroadcastLinkChange(targetUserID int, linkType string, detail map[string]any) {
	payload := map[string]any{"type": linkType}
	for k, v := range detail {
		payload[k] = v
	}
	b.SendEvent(targetUserID, "link-change", payload)
}

func (b *Broker) BroadcastLinkLabelChange(linkID, userID int, label string) {
	b.SendEvent(userID, "link-label-change", map[string]any{
		"linkId": linkID, "label": label,
	})
}

func (b *Broker) BroadcastLinkSharesChange(linkID, userID int, shares map[string]bool) {
	b.SendEvent(userID, "link-shares-change", map[string]any{
		"linkId": linkID, "shares": shares,
	})
}

// userIDKey is the context key carrying the authenticated user ID into
// ServeHTTP. It is an unexported zero-width struct type rather than a string:
// a bare string key lives in the same namespace as every other package's
// string keys, so any dependency storing "sseUserID" — for its own unrelated
// purpose — would silently satisfy the type assertion below and hand this
// handler someone else's user ID. A private type cannot collide by
// construction.
type userIDKey struct{}

// WithUserID returns a context carrying the user ID that ServeHTTP will stream
// events for. Callers must use this rather than setting the key themselves,
// which is the point of keeping the key type unexported.
func WithUserID(ctx context.Context, userID int) context.Context {
	return context.WithValue(ctx, userIDKey{}, userID)
}

// SetSettingsInvalidator installs the hook that drops this instance's
// admin-settings cache (database.SettingsCache.Invalidate). Call it before
// Listen starts.
func (b *Broker) SetSettingsInvalidator(fn func()) {
	b.onSettingsInvalidated = fn
}

// PublishSettingsInvalidation tells every instance listening on the channel,
// this one included, to drop its admin-settings cache. Best effort, bounded
// by a 3 s timeout: an instance that misses it (its listener is down, or the
// publish failed) serves the old value until its cache TTL runs out, or until
// its listener reconnects and flushes the cache.
func (b *Broker) PublishSettingsInvalidation(ctx context.Context) {
	if b.pool == nil {
		return
	}
	msg, err := json.Marshal(envelope{Settings: true})
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if _, err := b.pool.Exec(ctx, "SELECT pg_notify($1, $2)", notifyChannel, string(msg)); err != nil {
		slog.Error("sse: could not publish settings invalidation; other instances catch up within the cache TTL", "error", err)
	}
}

// ServeHTTP is the SSE endpoint handler for the web app's session: every event
// published to the user is passed through. At most MaxWebStreamsPerAccount
// streams per account per instance; one more is refused with 429 before any
// stream header is written.
func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Get user ID from context (set by auth middleware)
	userID, ok := r.Context().Value(userIDKey{}).(int)
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	ch, ok := b.TrySubscribe(userID, SurfaceWeb, MaxWebStreamsPerAccount)
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(StreamRetryAfter/time.Second)))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"error":"Too many open event streams for this account."}`+"\n")
		return
	}
	b.Stream(w, r, userID, ch, nil)
}

// AllowFunc decides whether one event reaches a filtered stream. sourceUserID
// is the payload's sourceUserId, or 0 when the event names none (it is then
// about the receiving account itself: settings, links).
type AllowFunc func(event string, sourceUserID int) bool

// ServeFiltered streams userID's events, passing each published message
// through allow first. A nil allow passes everything, which is ServeHTTP.
//
// With a filter, a message whose event name or JSON payload cannot be parsed
// is dropped, never passed through: a filter that waved through what it could
// not read would fail open. The stream's own ready and ping frames are not
// published messages and always arrive.
func (b *Broker) ServeFiltered(w http.ResponseWriter, r *http.Request, userID int, allow AllowFunc) {
	b.Stream(w, r, userID, b.Subscribe(userID), allow)
}

// Stream serves an already-subscribed channel (from TrySubscribe) as the
// event stream and unsubscribes it when the stream ends, for whatever
// reason: the client disconnected, or the channel was closed under it. That
// is what frees the stream's slot.
func (b *Broker) Stream(w http.ResponseWriter, r *http.Request, userID int, ch chan []byte, allow AllowFunc) {
	defer b.Unsubscribe(userID, ch)
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming not supported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	flusher.Flush()

	// The server's 60 s WriteTimeout is a single absolute deadline for the
	// whole response — net/http never refreshes it per write — so left in
	// place it would force-close every stream after a minute. Instead each
	// write gets its own deadline (send): a long stream stays open, and a
	// write that cannot complete because the client stopped reading ends the
	// stream instead of blocking it, and its cap slot, indefinitely.
	// NewResponseController reaches the underlying net/http conn through the
	// session middleware's deferredSaveWriter.Unwrap().
	rc := http.NewResponseController(w)
	send := func(p []byte) bool {
		if err := rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return false
		}
		if _, err := w.Write(p); err != nil {
			return false
		}
		return rc.Flush() == nil
	}

	if !send([]byte("event: ready\ndata: {}\n\n")) {
		return
	}

	// Keepalive ticker
	ticker := time.NewTicker(streamKeepalive)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg, open := <-ch:
			if !open {
				return
			}
			if allow != nil {
				event, source, ok := parseMessage(msg)
				if !ok || !allow(event, source) {
					continue
				}
			}
			if !send(msg) {
				return
			}
		case <-ticker.C:
			if !send([]byte("event: ping\ndata: {}\n\n")) {
				return
			}
		}
	}
}

// parseMessage reads back the event name and the payload's sourceUserId from
// a message as deliverLocal frames it: "event: <name>\ndata: <json>\n\n". ok
// is false for anything else, including a data line that is not a JSON object
// or a sourceUserId that is not a whole number.
func parseMessage(msg []byte) (event string, sourceUserID int, ok bool) {
	rest, found := bytes.CutPrefix(msg, []byte("event: "))
	if !found {
		return "", 0, false
	}
	name, rest, found := bytes.Cut(rest, []byte("\n"))
	if !found || len(name) == 0 {
		return "", 0, false
	}
	data, found := bytes.CutPrefix(rest, []byte("data: "))
	if !found {
		return "", 0, false
	}
	data, found = bytes.CutSuffix(data, []byte("\n\n"))
	if !found {
		return "", 0, false
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(data, &payload); err != nil || payload == nil {
		return "", 0, false
	}
	if raw, present := payload["sourceUserId"]; present {
		if err := json.Unmarshal(raw, &sourceUserID); err != nil {
			return "", 0, false
		}
	}
	return string(name), sourceUserID, true
}

// linkCacheTTL bounds how long a resolved accepted-links set is reused between
// broadcasts. It absorbs bursts of rapid mutations — which would otherwise each
// issue an identical link lookup — and is the upper bound on staleness:
// InvalidateLinks reaches other instances only as fast as their listeners
// hear it, and not at all while one is disconnected (the cache is cleared when
// it reconnects, but a lookup during the gap can still be stale until then).
const linkCacheTTL = 5 * time.Second

// getTargets returns the source user followed by every linked friend the
// source shares category with.
func (b *Broker) getTargets(sourceUserID int, category string) []int {
	// This used to return early when *this* instance held no subscribers, on
	// the reasoning that an event with nobody to deliver it to is waste. That
	// only holds for a single instance: behind a load balancer the pod handling
	// a write is usually not the pod holding the user's stream, so the check
	// fired exactly when the event was needed and nothing was ever published.
	// Resolving targets is cheap — the link set is cached below, and publishing
	// is one pg_notify.
	linked, stamp, ok := b.cachedLinks(sourceUserID)
	if !ok {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var err error
		linked, err = b.lookupLinks(ctx, sourceUserID)
		if err != nil {
			// Don't cache failures — fall back to just the source user.
			slog.Error("failed to load linked users for broadcast", "error", err)
			return []int{sourceUserID}
		}
		b.storeLinks(sourceUserID, stamp, linked)
	}
	targets := []int{sourceUserID}
	for _, l := range linked {
		if l.shares[category] {
			targets = append(targets, l.userID)
		}
	}
	return targets
}

func (b *Broker) lookupLinks(ctx context.Context, userID int) ([]linkTarget, error) {
	if b.loadLinks != nil {
		return b.loadLinks(ctx, userID)
	}
	links, err := service.GetAcceptedLinkUsers(ctx, b.pool, userID)
	if err != nil {
		return nil, err
	}
	linked := make([]linkTarget, 0, len(links))
	for _, link := range links {
		linked = append(linked, linkTarget{userID: link.UserID, shares: link.SharesWithThem})
	}
	return linked, nil
}

// cachedLinks returns the cached accepted links for userID when a fresh entry
// exists, and otherwise the stamp a lookup must hand to storeLinks. The
// returned slice is owned by the cache and must not be mutated by callers
// (getTargets only reads it).
func (b *Broker) cachedLinks(userID int) ([]linkTarget, linkStamp, bool) {
	b.linkMu.Lock()
	defer b.linkMu.Unlock()
	stamp := linkStamp{gen: b.linkGen[userID], epoch: b.linkEpoch}
	entry, ok := b.linkCache[userID]
	if !ok || time.Now().After(entry.expires) {
		return nil, stamp, false
	}
	return entry.linked, stamp, true
}

// storeLinks caches linked for userID — unless an invalidation for that user,
// or a full clear, happened since stamp was taken. A lookup that read the
// links just before a revoke committed would otherwise write the old set back
// after the invalidation dropped it, and serve it for the whole TTL.
func (b *Broker) storeLinks(userID int, stamp linkStamp, linked []linkTarget) {
	b.linkMu.Lock()
	defer b.linkMu.Unlock()
	if b.linkGen[userID] != stamp.gen || b.linkEpoch != stamp.epoch {
		return
	}
	if b.linkCache == nil {
		b.linkCache = make(map[int]linkCacheEntry)
	}
	b.linkCache[userID] = linkCacheEntry{linked: linked, expires: time.Now().Add(linkCacheTTL)}
}

// InvalidateLinks drops any cached accepted-links set for the given users so the
// next broadcast re-resolves it from the database. Callers in the link handlers
// invoke this whenever a user's set of accepted links or their shares change.
//
// This instance forgets at once; every other instance forgets when its
// listener hears the published invalidation, which arrives through the same
// ordered channel as events. That shortens staleness elsewhere to the
// listener's lag; it does not remove it. A failed publish, or a listener that
// is disconnected when the invalidation goes out, leaves the old set in place
// until linkCacheTTL (or, for the disconnected one, until it reconnects and
// clears its whole cache).
func (b *Broker) InvalidateLinks(userIDs ...int) {
	b.invalidateLocal(userIDs...)
	if b.pool == nil || len(userIDs) == 0 {
		return
	}
	// The reaper can hand over many ids at once; NOTIFY caps a payload at
	// 8000 bytes, so publish as many messages as it takes.
	for _, chunk := range invalidationChunks(userIDs) {
		msg, err := json.Marshal(envelope{Invalidate: chunk})
		if err != nil || len(msg) > pgNotifyMaxPayload {
			slog.Error("sse: link-cache invalidation not published to other instances",
				"ids", len(chunk), "bytes", len(msg), "error", err)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, err = b.pool.Exec(ctx, "SELECT pg_notify($1, $2)", notifyChannel, string(msg))
		cancel()
		if err != nil {
			slog.Error("sse: could not publish link-cache invalidation", "error", err)
		}
	}
}

// invalidationEnvelopeOverhead is a safe upper bound on an invalidation
// envelope's bytes other than its ids: {"u":0,"e":"","d":null,"i":[]}.
const invalidationEnvelopeOverhead = 64

// invalidationChunks splits ids so each chunk's envelope fits a NOTIFY
// payload. Each id costs its decimal digits (and sign) plus a comma.
func invalidationChunks(ids []int) [][]int {
	var chunks [][]int
	start, size := 0, invalidationEnvelopeOverhead
	for i, id := range ids {
		n := len(strconv.Itoa(id)) + 1
		if i > start && size+n > pgNotifyMaxPayload {
			chunks = append(chunks, ids[start:i])
			start, size = i, invalidationEnvelopeOverhead
		}
		size += n
	}
	if start < len(ids) {
		chunks = append(chunks, ids[start:])
	}
	return chunks
}

func (b *Broker) invalidateLocal(userIDs ...int) {
	b.linkMu.Lock()
	defer b.linkMu.Unlock()
	if b.linkGen == nil {
		b.linkGen = make(map[int]uint64)
	}
	for _, id := range userIDs {
		delete(b.linkCache, id)
		b.linkGen[id]++
	}
}

// clearLinkCache drops every cached link set and fences off lookups already in
// flight. The per-user generations are reset with it: the epoch bump alone
// already rejects every stamp taken before this point, and starting the map
// over keeps it from growing with every user ever invalidated.
func (b *Broker) clearLinkCache() {
	b.linkMu.Lock()
	b.linkCache = make(map[int]linkCacheEntry)
	b.linkGen = make(map[int]uint64)
	b.linkEpoch++
	b.linkMu.Unlock()
	if b.afterCacheClear != nil {
		b.afterCacheClear()
	}
}

func (b *Broker) cleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		// Copy user IDs while holding lock, then send outside lock
		// to avoid deadlock (SendEvent also acquires RLock).
		b.mu.RLock()
		userIDs := make([]int, 0, len(b.clients))
		for userID := range b.clients {
			userIDs = append(userIDs, userID)
		}
		b.mu.RUnlock()
		for _, userID := range userIDs {
			b.SendEvent(userID, "cleanup-ping", map[string]any{})
		}
	}
}
