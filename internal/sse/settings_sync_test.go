package sse

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/database"
)

// instance is one simulated replica: its own settings cache and its own
// broker listening on the shared channel, wired as cmd/server/main.go wires
// them.
type instance struct {
	cache  *database.SettingsCache
	broker *Broker
	app    string
}

func startInstance(t *testing.T, ctx context.Context, pool *pgxpool.Pool, dsn, app string) *instance {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("application_name", app)
	u.RawQuery = q.Encode()

	in := &instance{
		cache:  database.NewSettingsCache(pool),
		broker: &Broker{clients: make(map[int]map[chan []byte]struct{}), pool: pool, linkCache: make(map[int]linkCacheEntry)},
		app:    app,
	}
	in.cache.SetPublisher(in.broker.PublishSettingsInvalidation)
	in.broker.SetSettingsInvalidator(in.cache.Invalidate)
	go in.broker.Listen(ctx, u.String())
	waitFor(t, func() bool { return listenerPID(ctx, pool, app) != 0 }, "listener of "+app+" never came up")
	return in
}

func listenerPID(ctx context.Context, pool *pgxpool.Pool, app string) int {
	var pid int
	_ = pool.QueryRow(ctx, `SELECT pid FROM pg_stat_activity
		WHERE application_name = $1 AND query LIKE 'LISTEN%'`, app).Scan(&pid)
	return pid
}

func waitFor(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal(msg)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (in *instance) get(ctx context.Context, key string) string {
	r := in.cache.GetEffectiveSetting(ctx, key, "")
	if r.Value == nil {
		return "<unset>"
	}
	return *r.Value
}

// TestAdminSettingWriteReachesOtherReplicas: SettingsCache.Invalidate used to
// clear only the replica that took the admin write; the others served their
// cached value for up to the one-minute TTL (staging showed replicas
// disagreeing after a flip). The write is now announced on the shared
// LISTEN/NOTIFY channel. Two instances on one database: warm both caches,
// write through A, and B must see the new value well inside the TTL.
//
// It also covers the gap: an announcement sent while B's listener is down is
// lost, so B must flush its cache when LISTEN comes back rather than serve
// the stale value for the rest of the TTL.
func TestAdminSettingWriteReachesOtherReplicas(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool, err := database.NewPool(ctx, dsn)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()
	if err := database.InitSchemaWithRetry(ctx, pool, 1); err != nil {
		t.Fatalf("schema: %v", err)
	}

	key := fmt.Sprintf("settings_sync_test_%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM admin_settings WHERE key = $1`, key) })
	if _, err := pool.Exec(ctx, `INSERT INTO admin_settings (key, value) VALUES ($1, 'old')`, key); err != nil {
		t.Fatal(err)
	}

	lctx, lcancel := context.WithCancel(ctx)
	defer lcancel()
	a := startInstance(t, lctx, pool, dsn, "settings_sync_a")
	b := startInstance(t, lctx, pool, dsn, "settings_sync_b")

	if got := a.get(ctx, key); got != "old" {
		t.Fatalf("A warm-up read %q", got)
	}
	if got := b.get(ctx, key); got != "old" {
		t.Fatalf("B warm-up read %q", got)
	}

	if err := a.cache.SetAdminSetting(ctx, key, "new"); err != nil {
		t.Fatal(err)
	}
	if got := a.get(ctx, key); got != "new" {
		t.Errorf("A (the writer) reads %q after its own write", got)
	}
	waitFor(t, func() bool { return b.get(ctx, key) == "new" },
		"B still serves the old value; the write was not announced to other instances")

	// The gap. B caches "new"; the row changes with no announcement (as if it
	// had been sent while B was deaf); B's listener drops and reconnects.
	if _, err := pool.Exec(ctx, `UPDATE admin_settings SET value = 'gap' WHERE key = $1`, key); err != nil {
		t.Fatal(err)
	}
	if got := b.get(ctx, key); got != "new" {
		t.Fatalf("precondition: B should still serve its cached value, got %q", got)
	}
	old := listenerPID(ctx, pool, b.app)
	if _, err := pool.Exec(ctx, `SELECT pg_terminate_backend($1)`, old); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		pid := listenerPID(ctx, pool, b.app)
		return pid != 0 && pid != old
	}, "B's listener never reconnected")
	waitFor(t, func() bool { return b.get(ctx, key) == "gap" },
		"B kept its cached value across a listener gap instead of flushing it")
}

// TestSettingWriteSurvivesAFailedAnnouncement: the announcement is best
// effort. With Postgres unreachable for the publish (here: the broker's pool
// is closed) the admin write still succeeds promptly; the other instances
// then fall back to their cache TTL.
func TestSettingWriteSurvivesAFailedAnnouncement(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := database.NewPool(ctx, dsn)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()
	if err := database.InitSchemaWithRetry(ctx, pool, 1); err != nil {
		t.Fatalf("schema: %v", err)
	}
	dead, err := database.NewPool(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	dead.Close()

	key := fmt.Sprintf("settings_sync_fail_test_%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM admin_settings WHERE key = $1`, key) })

	cache := database.NewSettingsCache(pool)
	cache.SetPublisher((&Broker{clients: make(map[int]map[chan []byte]struct{}), pool: dead}).PublishSettingsInvalidation)
	start := time.Now()
	if err := cache.SetAdminSetting(ctx, key, "v"); err != nil {
		t.Fatalf("SetAdminSetting failed because the announcement did: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("SetAdminSetting took %v with the announcement failing", d)
	}
	if r := cache.GetEffectiveSetting(ctx, key, ""); r.Value == nil || *r.Value != "v" {
		t.Errorf("the writer's own cache reads %+v", r)
	}
}
