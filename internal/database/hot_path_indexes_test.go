package database

import (
	"context"
	"testing"
	"time"

	"schautrack/internal/dbtest"
)

// TestHotPathIndexesReplaceTheOldOne: a database migrated before this change
// has calorie_entries_user_date_idx. After the migrations it has the covering
// rollup index and the session-owner index, both valid, and no longer the old
// index the covering one replaces. A second run changes nothing.
func TestHotPathIndexesReplaceTheOldOne(t *testing.T) {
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
	// What a database from before this change still carries.
	if _, err := pool.Exec(ctx, `CREATE INDEX calorie_entries_user_date_idx ON calorie_entries (user_id, entry_date)`); err != nil {
		t.Fatal(err)
	}
	for run := 1; run <= 2; run++ {
		if err := runAllMigrations(ctx, pool); err != nil {
			t.Fatalf("re-run %d: %v", run, err)
		}
		for name, wantExists := range map[string]bool{
			"calorie_entries_user_date_totals_idx": true,
			"session_user_id_idx":                  true,
			"calorie_entries_user_date_idx":        false,
		} {
			var exists, valid bool
			if err := pool.QueryRow(ctx, `
				SELECT COUNT(*) > 0, COALESCE(bool_and(i.indisvalid), false)
				FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid
				WHERE c.relname = $1 AND c.relnamespace = current_schema()::regnamespace`, name).Scan(&exists, &valid); err != nil {
				t.Fatal(err)
			}
			if exists != wantExists || (wantExists && !valid) {
				t.Errorf("run %d: index %s exists=%v valid=%v, want exists=%v and valid", run, name, exists, valid, wantExists)
			}
		}
	}
}

// TestCreateIndexesConcurrentlyRebuildsAnInvalidIndex: a concurrent build that
// fails (or whose pod is killed mid-build) leaves an INVALID index under the
// final name, which the planner never uses. IF NOT EXISTS alone would skip it
// on every later boot; the helper drops and rebuilds it instead.
func TestCreateIndexesConcurrentlyRebuildsAnInvalidIndex(t *testing.T) {
	url := dbtest.FreshDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool, err := NewPool(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	const stmt = `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS cic_probe_x_idx ON cic_probe (x)`
	if _, err := pool.Exec(ctx, `CREATE TABLE cic_probe (x int); INSERT INTO cic_probe VALUES (1), (1)`); err != nil {
		t.Fatal(err)
	}
	// The duplicate makes the unique build fail half-way, as an interrupted one would.
	if _, err := pool.Exec(ctx, stmt); err == nil {
		t.Fatal("precondition: the unique build over a duplicate should have failed")
	}
	valid := func() (bool, bool) {
		var exists, ok bool
		if err := pool.QueryRow(ctx, `SELECT COUNT(*) > 0, COALESCE(bool_and(indisvalid), false)
			FROM pg_index WHERE indexrelid = to_regclass('cic_probe_x_idx')`).Scan(&exists, &ok); err != nil {
			t.Fatal(err)
		}
		return exists, ok
	}
	if exists, ok := valid(); !exists || ok {
		t.Fatalf("precondition: want an invalid index left behind, got exists=%v valid=%v", exists, ok)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM cic_probe WHERE ctid = (SELECT max(ctid) FROM cic_probe)`); err != nil {
		t.Fatal(err)
	}

	if err := createIndexesConcurrently(ctx, pool, stmt); err != nil {
		t.Fatalf("createIndexesConcurrently: %v", err)
	}
	if exists, ok := valid(); !exists || !ok {
		t.Errorf("after the helper: exists=%v valid=%v, want a valid index", exists, ok)
	}
}

func TestParseIndexNameConcurrently(t *testing.T) {
	got, err := parseIndexName("CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS Some_Idx\n\tON t (c)", true)
	if err != nil || got != "some_idx" {
		t.Errorf("parseIndexName(concurrent) = %q, %v; want some_idx", got, err)
	}
	for _, stmt := range []string{
		`CREATE INDEX IF NOT EXISTS x ON t (c)`,   // a transaction-bound statement
		`CREATE INDEX CONCURRENTLY x ON t (c)`,    // not idempotent
		`CREATE INDEX CONCURRENTLY IF NOT EXISTS`, // no name
	} {
		if _, err := parseIndexName(stmt, true); err == nil {
			t.Errorf("parseIndexName(%q, true) accepted it", stmt)
		}
	}
}
