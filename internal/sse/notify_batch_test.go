package sse

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"schautrack/internal/database"
	"schautrack/internal/dbtest"
)

// An activity broadcast to a linked group used to publish one NOTIFY per
// recipient. Each NOTIFY is its own transaction and Postgres serialises NOTIFY
// commits on one lock, so in the load test writes queued on Lock:object in the
// request path. It is one notification for the whole group now, and every
// recipient on another instance still gets the event.
func TestActivityBroadcastIsOneNotifyForTheWholeGroup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dsn := dbtest.FreshDatabase(t)
	pool, err := database.NewPool(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	// A raw listener counts what crosses the channel.
	spy, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer spy.Close(context.Background())
	if _, err := spy.Exec(ctx, "LISTEN "+notifyChannel); err != nil {
		t.Fatal(err)
	}

	writer := startInstance(t, ctx, pool, dsn, "batch-writer")
	streamer := startInstance(t, ctx, pool, dsn, "batch-streamer")

	// User 1 shares nutrition with 2, 3 and 4, and nothing with 5.
	// Through the lookup seam, not the cache: the listener clears the cache
	// once LISTEN is in place, which can land after startInstance returns.
	writer.broker.loadLinks = func(context.Context, int) ([]linkTarget, error) {
		return []linkTarget{
			{userID: 2, shares: allShared}, {userID: 3, shares: allShared},
			{userID: 4, shares: allShared}, {userID: 5, shares: map[string]bool{}},
		}, nil
	}
	chans := map[int]chan []byte{}
	for _, id := range []int{1, 2, 3, 4, 5} {
		chans[id] = streamer.broker.Subscribe(id)
		defer streamer.broker.Unsubscribe(id, chans[id])
	}

	writer.broker.BroadcastEntryChange(1)

	for _, id := range []int{1, 2, 3, 4} {
		select {
		case msg := <-chans[id]:
			if !strings.HasPrefix(string(msg), "event: entry-change\n") || !strings.Contains(string(msg), `"sourceUserId":1`) {
				t.Errorf("user %d got %q", id, msg)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("user %d on the other instance never got the event", id)
		}
	}
	select {
	case msg := <-chans[5]:
		t.Fatalf("user 5 is not shared nutrition but got %q", msg)
	case <-time.After(200 * time.Millisecond):
	}

	notifies := 0
	for {
		wctx, wcancel := context.WithTimeout(ctx, 500*time.Millisecond)
		n, err := spy.WaitForNotification(wctx)
		wcancel()
		if err != nil {
			break
		}
		var env envelope
		if json.Unmarshal([]byte(n.Payload), &env) == nil && env.Event == "entry-change" {
			notifies++
		}
	}
	if notifies != 1 {
		t.Fatalf("broadcast to a group of 4 published %d notifications, want 1", notifies)
	}
}

// An instance that predates the Users field reads a group envelope as an
// event for UserID alone, so UserID must be the source: during a rolling
// deploy the old pods still tell the writer's own streams.
func TestGroupEnvelopeNamesTheSourceForOlderInstances(t *testing.T) {
	data, _ := json.Marshal(map[string]any{"sourceUserId": 1})
	raw, err := json.Marshal(envelope{UserID: 1, Event: "entry-change", Data: data, Users: []int{1, 2}})
	if err != nil {
		t.Fatal(err)
	}
	var old struct {
		UserID int `json:"u"`
	}
	if err := json.Unmarshal(raw, &old); err != nil || old.UserID != 1 {
		t.Fatalf("an older instance reads u=%d (%v), want the source 1", old.UserID, err)
	}

	b := newTestBroker()
	ch := b.Subscribe(2)
	defer b.Unsubscribe(2, ch)
	b.handleNotification(string(raw))
	select {
	case <-ch:
	default:
		t.Fatal("a group envelope did not reach user 2")
	}
}
