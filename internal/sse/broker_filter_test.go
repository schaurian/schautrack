package sse

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseMessage(t *testing.T) {
	for _, c := range []struct {
		msg    string
		event  string
		source int
		ok     bool
	}{
		{"event: entry-change\ndata: {\"sourceUserId\":7,\"at\":1}\n\n", "entry-change", 7, true},
		{"event: settings-change\ndata: {\"dailyGoal\":2000}\n\n", "settings-change", 0, true},
		{"event: link-change\ndata: {}\n\n", "link-change", 0, true},
		{"event: entry-change\ndata: {\"sourceUserId\":\"7\"}\n\n", "", 0, false},
		{"event: entry-change\ndata: {\"sourceUserId\":7.5}\n\n", "", 0, false},
		{"event: entry-change\ndata: [1]\n\n", "", 0, false},
		{"event: entry-change\ndata: null\n\n", "", 0, false},
		{"event: entry-change\ndata: {\"sourceUserId\":7}\n", "", 0, false},
		{"event: \ndata: {}\n\n", "", 0, false},
		{"data: {}\n\n", "", 0, false},
		{"", "", 0, false},
	} {
		event, source, ok := parseMessage([]byte(c.msg))
		if event != c.event || source != c.source || ok != c.ok {
			t.Errorf("parseMessage(%q) = %q, %d, %v; want %q, %d, %v", c.msg, event, source, ok, c.event, c.source, c.ok)
		}
	}
}

// inject puts a raw, possibly malformed message on userID's channels, as a
// published message would arrive.
func inject(b *Broker, userID int, raw string) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for ch := range b.clients[userID] {
		ch <- []byte(raw)
	}
}

// openStream serves ServeFiltered over a real connection and returns a reader
// positioned after the ready frame, so the subscription exists.
func openStream(t *testing.T, b *Broker, userID int, allow AllowFunc) *bufio.Reader {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.ServeFiltered(w, r, userID, allow)
	}))
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	br := bufio.NewReader(resp.Body)
	if ev := nextEvent(t, br); ev != "ready" {
		t.Fatalf("first event = %q, want ready", ev)
	}
	return br
}

// nextEvent reads one frame and returns its event name, skipping pings.
func nextEvent(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	for {
		var event string
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("reading the stream: %v", err)
			}
			line = strings.TrimRight(line, "\n")
			if line == "" {
				break
			}
			if name, ok := strings.CutPrefix(line, "event: "); ok {
				event = name
			}
		}
		if event != "ping" {
			return event
		}
	}
}

// A filtered stream drops what allow refuses and anything it cannot parse,
// and passes the rest through with the parsed name and source.
func TestServeFilteredAppliesTheFilter(t *testing.T) {
	b := NewBroker(nil)
	var mu sync.Mutex
	var seen []string
	br := openStream(t, b, 5, func(event string, source int) bool {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, event)
		return event != "todo-change" && source != 9
	})

	b.SendEvent(5, "todo-change", map[string]any{"sourceUserId": 5})
	b.SendEvent(5, "entry-change", map[string]any{"sourceUserId": 9})
	inject(b, 5, "event: entry-change\ndata: {not json\n\n")
	inject(b, 5, "garbage")
	b.SendEvent(5, "entry-change", map[string]any{"sourceUserId": 5})

	if ev := nextEvent(t, br); ev != "entry-change" {
		t.Fatalf("first delivered event = %q, want the own entry-change", ev)
	}
	b.SendEvent(5, "settings-change", map[string]any{})
	if ev := nextEvent(t, br); ev != "settings-change" {
		t.Fatalf("second delivered event = %q, want settings-change", ev)
	}
	// The two unparseable messages never reached allow.
	mu.Lock()
	defer mu.Unlock()
	if got := strings.Join(seen, ","); got != "todo-change,entry-change,entry-change,settings-change" {
		t.Errorf("allow saw %s", got)
	}
}

// No filter (what ServeHTTP passes): everything arrives.
func TestServeFilteredWithoutFilterPassesEverything(t *testing.T) {
	b := NewBroker(nil)
	br := openStream(t, b, 6, nil)
	b.SendEvent(6, "cleanup-ping", map[string]any{})
	if ev := nextEvent(t, br); ev != "cleanup-ping" {
		t.Fatalf("event = %q, want cleanup-ping passed through unfiltered", ev)
	}
}
