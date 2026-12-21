package database

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestSettingsLookupRacingAWriteDoesNotRecacheTheOldValue (DATA-15): a lookup
// whose SELECT ran before an admin write committed must not store what it read
// after SetAdminSetting has invalidated the cache. It used to, so the old
// value (enable_registration, ai_key, ai_daily_limit) was served, freshly
// stamped, for the whole TTL. The afterQuery seam holds the lookup between
// its SELECT and its store, so the interleaving is exact.
func TestSettingsLookupRacingAWriteDoesNotRecacheTheOldValue(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := NewPool(ctx, url)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer pool.Close()
	if err := runAllMigrations(ctx, pool); err != nil {
		t.Fatalf("migrations: %v", err)
	}

	const key = "settings_race_test_key"
	cleanup := func() { _, _ = pool.Exec(context.Background(), `DELETE FROM admin_settings WHERE key = $1`, key) }
	cleanup()
	t.Cleanup(cleanup)

	sc := NewSettingsCache(pool)
	if err := sc.SetAdminSetting(ctx, key, "old"); err != nil {
		t.Fatal(err)
	}

	queried := make(chan struct{})
	release := make(chan struct{})
	sc.afterQuery = func() {
		sc.afterQuery = nil // only the racing lookup is held
		close(queried)
		<-release
	}
	got := make(chan SettingResult, 1)
	go func() { got <- sc.GetEffectiveSetting(ctx, key, "") }()

	<-queried // the lookup has read "old" and not stored it yet
	if err := sc.SetAdminSetting(ctx, key, "new"); err != nil {
		t.Fatal(err)
	}
	close(release)
	if r := <-got; r.Value == nil || *r.Value != "old" {
		t.Fatalf("the racing lookup itself returned %v, want the old value it read", r.Value)
	}

	if r := sc.GetEffectiveSetting(ctx, key, ""); r.Value == nil || *r.Value != "new" {
		v := "<nil>"
		if r.Value != nil {
			v = *r.Value
		}
		t.Fatalf("after SetAdminSetting(\"new\") returned, the cache serves %q: the lookup that raced "+
			"the write stored the old value after the invalidation", v)
	}
}
