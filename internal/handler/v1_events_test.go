package handler

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"schautrack/internal/service"
	"schautrack/internal/sse"
)

// GET /events (plan B2, test 10). DB-free: the real route table with the stub
// Auth, a real broker publishing locally, and a real connection, so nothing
// here can be skipped for want of a database.

const eventsUser = 7

// openEvents connects a token with scopes to /api/v1/events and returns a
// reader positioned after the ready frame (the subscription then exists).
func openEvents(t *testing.T, b *sse.Broker, scopes ...string) *bufio.Reader {
	t.Helper()
	router := (&V1Handler{Auth: stubAuth(1, eventsUser, scopes...), Broker: b}).MountAPIV1(nil)
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/events", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("status %d, Content-Type %q; want a 200 event stream", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	br := bufio.NewReader(resp.Body)
	if ev, _ := readFrame(t, br); ev != "ready" {
		t.Fatalf("first event = %q, want ready", ev)
	}
	return br
}

// readFrame reads the next non-ping frame: its event name and data line.
func readFrame(t *testing.T, br *bufio.Reader) (event, data string) {
	t.Helper()
	for {
		event, data = "", ""
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("reading the stream: %v", err)
			}
			line = strings.TrimRight(line, "\n")
			if line == "" {
				break
			}
			if v, ok := strings.CutPrefix(line, "event: "); ok {
				event = v
			} else if v, ok := strings.CutPrefix(line, "data: "); ok {
				data = v
			}
		}
		if event != "ping" {
			return event, data
		}
	}
}

func activity(source int) map[string]any { return map[string]any{"sourceUserId": source} }

const friend = 8

// Test 10 (M-B2-3): an entries:read token gets its own entry-change, not a
// todo-change, and not a FRIEND's entry-change — the broker fans those out to
// linked accounts by design, so the scope filter is the only thing between a
// token that cannot read the friend and the news that the friend just ate.
// Each "not received" is proven by order: the blocked event is sent first and
// the next frame must be the allowed one sent after it.
func TestEventsFilterByScope(t *testing.T) {
	b := sse.NewBroker(nil)
	br := openEvents(t, b, service.ScopeEntriesRead)

	b.SendEvent(eventsUser, "todo-change", activity(eventsUser))
	b.SendEvent(eventsUser, "entry-change", activity(friend))
	b.SendEvent(eventsUser, "cleanup-ping", map[string]any{})
	b.SendEvent(eventsUser, "link-change", map[string]any{"type": "request"})
	b.SendEvent(eventsUser, "entry-change", activity(eventsUser))
	if ev, data := readFrame(t, br); ev != "entry-change" || !strings.Contains(data, `"sourceUserId":7`) {
		t.Fatalf("next frame = %s %s, want the token's own entry-change", ev, data)
	}
	b.SendEvent(eventsUser, "settings-change", map[string]any{"dailyGoal": 2000})
	if ev, _ := readFrame(t, br); ev != "settings-change" {
		t.Fatalf("next frame = %s, want settings-change (always delivered)", ev)
	}
}

// With links:read added, the friend's event arrives.
func TestEventsFromAFriendNeedLinksRead(t *testing.T) {
	b := sse.NewBroker(nil)
	br := openEvents(t, b, service.ScopeEntriesRead, service.ScopeLinksRead)

	b.SendEvent(eventsUser, "todo-change", activity(friend)) // links:read, but no todos:read
	b.SendEvent(eventsUser, "entry-change", activity(friend))
	if ev, data := readFrame(t, br); ev != "entry-change" || !strings.Contains(data, `"sourceUserId":8`) {
		t.Fatalf("next frame = %s %s, want the friend's entry-change", ev, data)
	}
	b.SendEvent(eventsUser, "link-change", map[string]any{"type": "accepted"})
	if ev, _ := readFrame(t, br); ev != "link-change" {
		t.Fatalf("next frame = %s, want link-change for a links:read token", ev)
	}
}

// The whole rule table, DB- and network-free.
func TestEventAllowed(t *testing.T) {
	all := service.AllScopes()
	for _, c := range []struct {
		scopes []string
		event  string
		source int
		want   bool
	}{
		{[]string{service.ScopeWeightRead}, "entry-change", eventsUser, true},
		{[]string{service.ScopeEntriesRead}, "entry-change", 0, true},
		{[]string{service.ScopeEntriesWrite}, "entry-change", eventsUser, true}, // write implies read
		{[]string{service.ScopeTodosRead}, "entry-change", eventsUser, false},
		{[]string{service.ScopeTodosRead}, "todo-change", eventsUser, true},
		{[]string{service.ScopeNotesRead}, "note-change", eventsUser, true},
		{[]string{service.ScopeEntriesRead}, "note-change", eventsUser, false},
		{[]string{service.ScopeFoodsRead}, "saved-food-change", eventsUser, true},
		{[]string{service.ScopeFoodsRead}, "saved-food-change", friend, false},
		{[]string{service.ScopeFoodsRead, service.ScopeLinksRead}, "saved-food-change", friend, true},
		{[]string{service.ScopeTodosRead}, "settings-change", 0, true},
		{[]string{service.ScopeTodosRead}, "link-change", 0, false},
		{[]string{service.ScopeLinksRead}, "link-label-change", 0, true},
		{[]string{service.ScopeLinksRead}, "link-shares-change", 0, true},
		{all, "cleanup-ping", 0, false},
		{all, "something-new", eventsUser, false},
	} {
		if got := eventAllowed(c.scopes, eventsUser, c.event, c.source); got != c.want {
			t.Errorf("eventAllowed(%v, %s, source %d) = %v, want %v", c.scopes, c.event, c.source, got, c.want)
		}
	}
}

// Without a broker the route answers a problem rather than hanging or
// panicking — which is also what the GET route tables, built without one, see.
func TestEventsWithoutBroker(t *testing.T) {
	rec := serveParity(t, http.MethodGet, "/events", "", service.ScopeTodosRead)
	if rec.Code != http.StatusNotFound || rec.Header().Get("Content-Type") != "application/problem+json" {
		t.Errorf("status %d, Content-Type %q; want a 404 problem", rec.Code, rec.Header().Get("Content-Type"))
	}
}
