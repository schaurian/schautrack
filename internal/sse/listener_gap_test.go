package sse

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"schautrack/internal/database"
)

// TestListenerGapEndsStreamsAndBackoffResets (DATA-12) kills this instance's
// LISTEN connection four times in a row, each after a healthy session.
//
//   - An event published during the first gap goes through pg_notify, which
//     succeeds through the pool, so nothing ever delivers it to this
//     instance's stream. Once LISTEN is back, the stream must be ended, which
//     is what makes its client reconnect and refetch. It used to stay open and
//     silently miss the event.
//   - Every reconnect must come after the minimum backoff. The backoff used to
//     double on every drop for the life of the process: 1, 2, 4, 8 s.
func TestListenerGapEndsStreamsAndBackoffResets(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	pool, err := database.NewPool(ctx, dsn)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("application_name", "sse_listener_gap_test")
	u.RawQuery = q.Encode()

	b := &Broker{clients: make(map[int]map[chan []byte]struct{}), pool: pool}
	lctx, lcancel := context.WithCancel(ctx)
	defer lcancel()
	go b.Listen(lctx, u.String())

	listenerPID := func() int {
		var pid int
		_ = pool.QueryRow(ctx, `SELECT pid FROM pg_stat_activity
			WHERE application_name = 'sse_listener_gap_test' AND query LIKE 'LISTEN%'`).Scan(&pid)
		return pid
	}
	waitUp := func() time.Duration {
		start := time.Now()
		for listenerPID() == 0 {
			if time.Since(start) > 60*time.Second {
				t.Fatal("the listener never came back")
			}
			time.Sleep(20 * time.Millisecond)
		}
		return time.Since(start)
	}
	waitUp()

	const uid = 990001
	ch := b.Subscribe(uid)
	defer b.Unsubscribe(uid, ch)
	b.SendEvent(uid, "entry-change", map[string]any{"n": "control"})
	select {
	case m := <-ch:
		if !strings.Contains(string(m), "control") {
			t.Fatalf("unexpected first message %q", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the control event was never delivered")
	}

	var gaps []time.Duration
	for i := 0; i < 4; i++ {
		pid := listenerPID()
		if _, err := pool.Exec(ctx, `SELECT pg_terminate_backend($1)`, pid); err != nil {
			t.Fatal(err)
		}
		for listenerPID() == pid {
			time.Sleep(5 * time.Millisecond)
		}
		if i == 0 {
			b.SendEvent(uid, "entry-change", map[string]any{"n": "during-gap"})
		}
		gaps = append(gaps, waitUp())
		if i == 0 {
			select {
			case m, open := <-ch:
				if open {
					t.Fatalf("got %q; the gap's event cannot arrive, the stream must be ended instead", m)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("the stream stayed open across the listener gap, so its client never " +
					"learns about the event published while nobody was listening")
			}
		}
		time.Sleep(300 * time.Millisecond) // a healthy session before the next drop
	}
	t.Logf("reconnect gaps after consecutive drops: %v", gaps)
	for i, g := range gaps {
		if g > 3*time.Second {
			t.Errorf("drop %d stayed deaf for %v: the backoff did not reset after a healthy session", i+1, g)
		}
	}
}
