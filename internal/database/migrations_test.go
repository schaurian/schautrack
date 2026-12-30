package database

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/dbtest"
)

// TestRetrySchemaInitReturnsLastError is a regression guard for the fail-fast
// fix: once all retries are exhausted, retrySchemaInit must RETURN the last
// error (not nil). Returning nil made the caller's error check dead code, so
// the app booted against a partial/missing schema.
func TestRetrySchemaInitReturnsLastError(t *testing.T) {
	boom := errors.New("boom")
	calls := 0

	err := retrySchemaInit(3, 0, func() error {
		calls++
		return boom
	})

	if !errors.Is(err, boom) {
		t.Fatalf("expected the last error to propagate, got %v", err)
	}
	if calls != 3 {
		t.Fatalf("expected 3 attempts, got %d", calls)
	}
}

// TestRetrySchemaInitSucceedsAfterTransientFailures verifies the loop stops and
// returns nil on the first success, without exhausting the remaining retries.
func TestRetrySchemaInitSucceedsAfterTransientFailures(t *testing.T) {
	calls := 0

	err := retrySchemaInit(5, 0, func() error {
		calls++
		if calls < 3 {
			return errors.New("transient")
		}
		return nil
	})

	if err != nil {
		t.Fatalf("expected nil after eventual success, got %v", err)
	}
	if calls != 3 {
		t.Fatalf("expected to stop at the 3rd (successful) attempt, got %d calls", calls)
	}
}

// TestRunAllMigrationsIdempotentBodyProfileAndWeightGoals verifies that the
// body-metric columns on users and the new weight_goals table are created,
// and that running all migrations a second time is a no-op (no error) —
// guarding against non-idempotent DDL (e.g. duplicate CHECK constraints).
//
// Skipped unless TEST_DATABASE_URL is set, so it does not gate CI (which has
// no database). Run locally with, e.g.:
//
//	TEST_DATABASE_URL='postgres://postgres:postgres@localhost:5432/postgres?sslmode=disable' go test ./internal/database/ -run TestRunAllMigrationsIdempotentBodyProfileAndWeightGoals -v
func TestRunAllMigrationsIdempotentBodyProfileAndWeightGoals(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pool, err := NewPool(ctx, url)
	if err != nil {
		t.Fatalf("NewPool failed: %v", err)
	}
	defer pool.Close()

	if err := runAllMigrations(ctx, pool); err != nil {
		t.Fatalf("first runAllMigrations failed: %v", err)
	}
	if err := runAllMigrations(ctx, pool); err != nil {
		t.Fatalf("second runAllMigrations (idempotency check) failed: %v", err)
	}

	var columnExists bool
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM information_schema.columns
			WHERE table_name = 'users' AND column_name = 'height_cm'
		)`).Scan(&columnExists); err != nil {
		t.Fatalf("querying information_schema.columns failed: %v", err)
	}
	if !columnExists {
		t.Error("expected users.height_cm column to exist")
	}

	var tableExists bool
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM information_schema.tables
			WHERE table_name = 'weight_goals' AND table_schema = 'public'
		)`).Scan(&tableExists); err != nil {
		t.Fatalf("querying information_schema.tables failed: %v", err)
	}
	if !tableExists {
		t.Error("expected weight_goals table to exist")
	}

	// ensureBodyFatSchema also adds a CHECK constraint, which is the part that
	// would blow up on a second run without the duplicate_object guard — so the
	// two runs above are the real assertion and these only prove it ran at all.
	for _, c := range []struct{ table, column string }{
		{"weight_entries", "body_fat"},
		{"users", "body_fat_enabled"},
		{"users", "last_login_at"},
	} {
		var exists bool
		if err := pool.QueryRow(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM information_schema.columns
				WHERE table_name = $1 AND column_name = $2
			)`, c.table, c.column).Scan(&exists); err != nil {
			t.Fatalf("querying information_schema.columns failed: %v", err)
		}
		if !exists {
			t.Errorf("expected %s.%s column to exist", c.table, c.column)
		}
	}
}

func TestAccountLinksShareColumns(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	ctx := context.Background()
	pool, err := NewPool(ctx, url)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()

	// account_links has FKs to users, which only runAllMigrations/ensureBaseSchema
	// create, so run the full migration set first to get a valid schema to test
	// against.
	if err := runAllMigrations(ctx, pool); err != nil {
		t.Fatalf("runAllMigrations: %v", err)
	}

	// Running ensureAccountLinksSchema again on top must be clean (idempotent).
	if err := ensureAccountLinksSchema(ctx, pool); err != nil {
		t.Fatalf("second run: %v", err)
	}

	for _, col := range []string{"requester_shares", "target_shares"} {
		var dataType, isNullable string
		var columnDefault *string
		err := pool.QueryRow(ctx, `
			SELECT data_type, is_nullable, column_default FROM information_schema.columns
			WHERE table_name='account_links' AND column_name=$1`, col).Scan(&dataType, &isNullable, &columnDefault)
		if err != nil {
			t.Fatalf("column %s missing (err=%v)", col, err)
		}
		if dataType != "jsonb" {
			t.Errorf("column %s data_type = %q, want jsonb", col, dataType)
		}
		if isNullable != "NO" {
			t.Errorf("column %s is_nullable = %q, want NO", col, isNullable)
		}
		if columnDefault == nil || !strings.Contains(*columnDefault, "'{}'") {
			t.Errorf("column %s column_default = %v, want it to contain '{}'", col, columnDefault)
		}
	}
}

// TestMigrationsHealJSONNullMacroSettings: an account import used to store
// macro_goals and macros_enabled as JSON null. With users.daily_goal still set,
// the calorie-goal migration then called jsonb_set on that null on every boot
// and failed with "cannot set path in scalar", so the server could not start.
// The re-run must succeed and turn the broken row back into objects, with the
// legacy goal moved into macro_goals.calories. A row whose goal already lives
// in macro_goals loses the stale column, which would otherwise resurface as
// the goal when macro_goals.calories is cleared.
func TestMigrationsHealJSONNullMacroSettings(t *testing.T) {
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

	var broken, stale int
	if err := pool.QueryRow(ctx, `INSERT INTO users (email, password_hash, daily_goal, macro_goals, macros_enabled)
		VALUES ('json-null@migration.test', 'x', 1800, 'null'::jsonb, 'null'::jsonb) RETURNING id`).Scan(&broken); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO users (email, password_hash, daily_goal, macro_goals)
		VALUES ('stale-goal@migration.test', 'x', 1500, '{"calories": 2000}'::jsonb) RETURNING id`).Scan(&stale); err != nil {
		t.Fatal(err)
	}

	// The goal migration must survive the broken row on its own, too: the
	// repair step ahead of it is the fix, this guard is what keeps a row the
	// repair ever misses from taking the boot down again.
	if err := migrateCalorieGoalToMacroGoals(ctx, pool); err != nil {
		t.Fatalf("calorie-goal migration on a JSON-null macro_goals: %v", err)
	}
	if err := runAllMigrations(ctx, pool); err != nil {
		t.Fatalf("re-run with a JSON-null macro_goals (the next pod start): %v", err)
	}

	var goalsType, enabledType string
	var calories, dailyGoal *int
	if err := pool.QueryRow(ctx, `SELECT jsonb_typeof(macro_goals), jsonb_typeof(macros_enabled),
		(macro_goals ->> 'calories')::int, daily_goal FROM users WHERE id = $1`, broken).
		Scan(&goalsType, &enabledType, &calories, &dailyGoal); err != nil {
		t.Fatal(err)
	}
	if goalsType != "object" || enabledType != "object" {
		t.Errorf("repaired row: macro_goals is JSON %s, macros_enabled is JSON %s; want objects", goalsType, enabledType)
	}
	if calories == nil || *calories != 1800 || dailyGoal != nil {
		t.Errorf("repaired row: macro_goals.calories = %v, daily_goal = %v; want 1800 and NULL", calories, dailyGoal)
	}

	if err := pool.QueryRow(ctx, `SELECT (macro_goals ->> 'calories')::int, daily_goal FROM users WHERE id = $1`, stale).
		Scan(&calories, &dailyGoal); err != nil {
		t.Fatal(err)
	}
	if calories == nil || *calories != 2000 || dailyGoal != nil {
		t.Errorf("row with both goals: macro_goals.calories = %v, daily_goal = %v; want 2000 and NULL", calories, dailyGoal)
	}
}

// TestRerunMigrationsBlockNoWriter: every pod start, and every test package in
// CI, re-runs the migrations against a schema that is already complete.
// ALTER TABLE ... ADD COLUMN IF NOT EXISTS (and ADD CONSTRAINT caught as
// duplicate_object, SET DEFAULT, DROP NOT NULL) take ACCESS EXCLUSIVE on the
// table before finding nothing to do, so the no-op re-run queued behind — and
// deadlocked with — ordinary queries: CI runs 50684876998, 50928917813 and
// 50991012329 failed with "migration body_fat: ERROR: deadlock detected"
// against a cascading DELETE FROM users. CREATE INDEX IF NOT EXISTS likewise
// locks the table SHARE, which conflicts with every INSERT, UPDATE and DELETE.
// Here another session holds ROW EXCLUSIVE (what any write takes) on every
// table while the migrations re-run under a lock_timeout; a single lock that
// would make a writer wait — SHARE or stronger — fails it.
func TestRerunMigrationsBlockNoWriter(t *testing.T) {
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

	reader, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close(context.Background())
	tx, err := reader.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	rows, err := tx.Query(ctx, `SELECT quote_ident(tablename) FROM pg_tables WHERE schemaname = current_schema()`)
	if err != nil {
		t.Fatal(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if len(tables) < 10 {
		t.Fatalf("found %d tables after migrating; the lock below would prove nothing", len(tables))
	}
	if _, err := tx.Exec(ctx, "LOCK TABLE "+strings.Join(tables, ", ")+" IN ROW EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}

	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["lock_timeout"] = "3s"
	rerun, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer rerun.Close()
	if err := runAllMigrations(ctx, rerun); err != nil {
		t.Errorf("re-running the migrations while another session writes every table: %v", err)
	}
}

// TestCreateIndexesRecreatesAMissingIndex: createIndexes skips an index that
// already exists, so it must still find the ones that do not — including a
// quoted mixed-case name ("IDX_session_expire"), which the catalog stores
// verbatim, and an unquoted one, which it stores folded to lower case.
func TestCreateIndexesRecreatesAMissingIndex(t *testing.T) {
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
	indexes := []string{"IDX_session_expire", "account_links_pair_idx", "weight_unique_per_day_idx"}
	if _, err := pool.Exec(ctx, `DROP INDEX "IDX_session_expire", account_links_pair_idx, weight_unique_per_day_idx`); err != nil {
		t.Fatal(err)
	}
	if err := runAllMigrations(ctx, pool); err != nil {
		t.Fatalf("re-run: %v", err)
	}
	for _, name := range indexes {
		var exists bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass(quote_ident($1)) IS NOT NULL`, name).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			t.Errorf("index %s was dropped and the re-run did not recreate it", name)
		}
	}
}

func TestIndexName(t *testing.T) {
	for stmt, want := range map[string]string{
		`CREATE INDEX IF NOT EXISTS "IDX_session_expire" ON "session" ("expire")`:        "IDX_session_expire",
		"\n\t\t\tCREATE UNIQUE INDEX IF NOT EXISTS Account_Links_Pair_Idx\n\t\t\t\tON x": "account_links_pair_idx",
		`create index if not exists todos_user_idx on todos (user_id)`:                   "todos_user_idx",
	} {
		got, err := indexName(stmt)
		if err != nil || got != want {
			t.Errorf("indexName(%q) = %q, %v; want %q", stmt, got, err, want)
		}
	}
	for _, stmt := range []string{
		`CREATE INDEX todos_user_idx ON todos (user_id)`,
		`CREATE INDEX CONCURRENTLY IF NOT EXISTS x ON t (c)`,
		`ALTER TABLE t ADD COLUMN c INT`,
	} {
		if _, err := indexName(stmt); err == nil {
			t.Errorf("indexName(%q) accepted a statement createIndexes cannot gate", stmt)
		}
	}
}

// users.today_sections is a nullable JSONB column (NULL = the default order),
// created on an empty database and left so by a second run. A database of its
// own: the shared test database already has the column from earlier runs, so
// a missing migration step would go unnoticed there.
func TestTodaySectionsColumn(t *testing.T) {
	base := os.Getenv("TEST_DATABASE_URL")
	if base == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	admin, err := NewPool(ctx, base)
	if err != nil {
		t.Fatalf("NewPool failed: %v", err)
	}
	defer admin.Close()
	name := fmt.Sprintf("today_sections_mig_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("create database: %v", err)
	}
	defer func() {
		if _, err := admin.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)"); err != nil {
			t.Logf("drop database %s: %v", name, err)
		}
	}()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	pool, err := NewPool(ctx, u.String())
	if err != nil {
		t.Fatalf("NewPool (fresh) failed: %v", err)
	}
	defer pool.Close()
	for i := 0; i < 2; i++ {
		if err := runAllMigrations(ctx, pool); err != nil {
			t.Fatalf("runAllMigrations (run %d) failed: %v", i+1, err)
		}
	}
	var dataType, nullable string
	if err := pool.QueryRow(ctx, `
		SELECT data_type, is_nullable FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'users' AND column_name = 'today_sections'`).Scan(&dataType, &nullable); err != nil {
		t.Fatalf("users.today_sections missing: %v", err)
	}
	if dataType != "jsonb" || nullable != "YES" {
		t.Errorf("users.today_sections is %s nullable=%s, want jsonb nullable=YES", dataType, nullable)
	}
}
