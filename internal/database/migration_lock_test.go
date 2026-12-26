package database

import (
	"context"
	"testing"
	"time"

	"schautrack/internal/dbtest"
)

// TestConcurrentIndexBuildDoesNotDeadlockWithALockWaiter: replica A holds the
// migration lock and reaches the CREATE INDEX CONCURRENTLY step while replica B
// is waiting for that lock. CIC waits for every transaction whose snapshot is
// older than its own; a waiter blocked inside pg_advisory_lock is one, and it
// waits for A to unlock — a cycle Postgres cannot see, so both used to hang
// until their contexts expired. A's index build must finish promptly, and B
// must then get the lock and migrate.
func TestConcurrentIndexBuildDoesNotDeadlockWithALockWaiter(t *testing.T) {
	url := dbtest.FreshDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool, err := NewPool(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := runAllMigrations(ctx, pool); err != nil {
		t.Fatalf("first run: %v", err)
	}
	// Make the hot-path step do real CIC work again, as on a database from
	// before it existed.
	if _, err := pool.Exec(ctx, `DROP INDEX calorie_entries_user_date_totals_idx, session_user_id_idx`); err != nil {
		t.Fatal(err)
	}

	// Replica A: holds the migration lock on its own session.
	holder, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Release()
	if err := acquireMigrationLock(ctx, holder.Conn()); err != nil {
		t.Fatalf("holder lock: %v", err)
	}

	// Replica B: a second migrator, with its own pool like a separate pod.
	poolB, err := NewPool(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer poolB.Close()
	busy := make(chan struct{})
	prev := onMigrationLockBusy
	onMigrationLockBusy = func() { close(busy) }
	defer func() { onMigrationLockBusy = prev }()
	waiterDone := make(chan error, 1)
	go func() { waiterDone <- runAllMigrations(ctx, poolB) }()
	select {
	case <-busy:
	case err := <-waiterDone:
		t.Fatalf("waiter finished while the lock was held: %v", err)
	case <-ctx.Done():
		t.Fatal("waiter never tried the lock")
	}
	// Let the waiter settle into its wait (a blocking pg_advisory_lock call
	// would now be in flight).
	time.Sleep(500 * time.Millisecond)

	// Replica A reaches the concurrent index build while B waits.
	cicCtx, cicCancel := context.WithTimeout(ctx, 15*time.Second)
	defer cicCancel()
	if err := ensureHotPathIndexes(cicCtx, pool); err != nil {
		t.Fatalf("concurrent index build while a replica waits for the migration lock: %v", err)
	}
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_unlock($1)`, migrationLockKey); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-waiterDone:
		if err != nil {
			t.Fatalf("waiter: %v", err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("waiter did not finish after the lock was released")
	}
}
