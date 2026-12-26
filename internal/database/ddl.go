package database

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The helpers below make a re-run of the migrations take no ACCESS EXCLUSIVE
// lock on a table that already has what the migration adds.
//
// "IF NOT EXISTS" does not make DDL cheap. ALTER TABLE ... ADD COLUMN IF NOT
// EXISTS, ADD CONSTRAINT (caught as duplicate_object), ALTER COLUMN ... SET
// DEFAULT and DROP NOT NULL all lock the table ACCESS EXCLUSIVE before they
// find there is nothing to do, and the lock is held to the end of the
// migration's transaction. Migrations run on every pod start and, in the test
// suite, once per test package — and the packages run in parallel against one
// database. A migration step that locks weight_entries and then users, while
// another package's query holds users and waits for weight_entries, is a
// deadlock (CI run 50684876998: "migration body_fat: ERROR: deadlock detected
// (SQLSTATE 40P01)"). On a running server the same lock queues every request
// that touches the table behind it for as long as the step waits.
//
// So each helper asks the catalog first and issues the DDL only when it would
// change something. Migrations run one at a time under the migration advisory
// lock, so the check cannot race another migrator.

// columnExists reports whether table (in the current schema) has column.
func columnExists(ctx context.Context, tx pgx.Tx, table, column string) (bool, error) {
	var exists bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2
		)`, table, column).Scan(&exists)
	return exists, err
}

// addColumns adds every column of defs that table lacks, in one ALTER TABLE.
// Each def is a column definition as ADD COLUMN takes it ("name TYPE ..."); the
// name is its first word. Nothing is executed when all of them exist.
func addColumns(ctx context.Context, tx pgx.Tx, table string, defs ...string) error {
	var missing []string
	for _, def := range defs {
		name := strings.Fields(def)[0]
		exists, err := columnExists(ctx, tx, table, name)
		if err != nil {
			return err
		}
		if !exists {
			missing = append(missing, "ADD COLUMN IF NOT EXISTS "+def)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, fmt.Sprintf("ALTER TABLE %s %s", table, strings.Join(missing, ", ")))
	return err
}

// addConstraint adds the named constraint (def is what follows the name, e.g.
// "CHECK (x > 0)") unless table already has a constraint of that name.
func addConstraint(ctx context.Context, tx pgx.Tx, table, name, def string) error {
	var exists bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM pg_constraint
			WHERE conname = $1 AND conrelid = to_regclass($2)
		)`, name, table).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	_, err := tx.Exec(ctx, fmt.Sprintf("ALTER TABLE %s ADD CONSTRAINT %s %s", table, name, def))
	return err
}

// clampBeforeConstraint clamps table.col into [lo, hi] on every row outside
// it, but only while the range constraint name does not exist yet — call it
// right before the addConstraint that adds that CHECK.
//
// Adding a CHECK validates every existing row. A database holding one row out
// of range (the Node backend's auto-calc had no cap: 300 g protein + 999 g fat
// stored 10191 kcal) failed that with SQLSTATE 23514, the startup migration
// failed, and the pod crash-looped. Once the constraint exists no row can be
// out of range, so later boots skip the scan.
func clampBeforeConstraint(ctx context.Context, tx pgx.Tx, table, name, col string, lo, hi int) error {
	var exists bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM pg_constraint
			WHERE conname = $1 AND conrelid = to_regclass($2)
		)`, name, table).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	// table, col, lo and hi are compile-time values from migrations.go.
	tag, err := tx.Exec(ctx, fmt.Sprintf(
		`UPDATE %[1]s SET %[2]s = LEAST(GREATEST(%[2]s, %[3]d), %[4]d) WHERE %[2]s < %[3]d OR %[2]s > %[4]d`,
		table, col, lo, hi))
	if err != nil {
		return err
	}
	if n := tag.RowsAffected(); n > 0 {
		slog.Warn("clamped out-of-range values before adding their CHECK",
			"table", table, "constraint", name, "rows", n, "min", lo, "max", hi)
	}
	return nil
}

// execIf runs stmt only when the boolean query cond answers true.
func execIf(ctx context.Context, tx pgx.Tx, cond, stmt string, args ...any) error {
	var needed bool
	if err := tx.QueryRow(ctx, cond, args...).Scan(&needed); err != nil {
		return err
	}
	if !needed {
		return nil
	}
	_, err := tx.Exec(ctx, stmt)
	return err
}

// createIndexes runs each "CREATE [UNIQUE] INDEX IF NOT EXISTS <name> ON ..."
// statement whose index does not exist yet in the current schema.
//
// CREATE INDEX IF NOT EXISTS is no cheaper than ADD COLUMN IF NOT EXISTS: it
// locks the table SHARE — which conflicts with every INSERT, UPDATE and
// DELETE — before it finds the index already there, and holds the lock to the
// end of the migration's transaction. A step that indexes two tables (todos,
// then todo_completions) can then hold one and wait for the other while a
// cascading DELETE FROM users holds the second and waits for the first.
func createIndexes(ctx context.Context, tx pgx.Tx, stmts ...string) error {
	for _, stmt := range stmts {
		name, err := indexName(stmt)
		if err != nil {
			return fmt.Errorf("createIndexes: %w", err)
		}
		var exists bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
				WHERE n.nspname = current_schema() AND c.relname = $1 AND c.relkind IN ('i', 'I')
			)`, name).Scan(&exists); err != nil {
			return err
		}
		if exists {
			continue
		}
		if _, err := tx.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// indexName returns the catalog name of the index stmt creates: the word after
// "IF NOT EXISTS", unquoted, or folded to lower case when it is not quoted —
// as Postgres itself resolves the identifier.
func indexName(stmt string) (string, error) {
	return parseIndexName(stmt, false)
}

// parseIndexName is indexName for a statement with (concurrently) or without
// the CONCURRENTLY keyword; the other form is an error, because each kind is
// run by a helper that cannot run the other (a transaction cannot hold a
// CREATE INDEX CONCURRENTLY, and createIndexesConcurrently has no transaction).
func parseIndexName(stmt string, concurrently bool) (string, error) {
	want := "CREATE [UNIQUE] INDEX IF NOT EXISTS"
	if concurrently {
		want = "CREATE [UNIQUE] INDEX CONCURRENTLY IF NOT EXISTS"
	}
	f := strings.Fields(stmt)
	i := 0
	if i < len(f) && strings.EqualFold(f[i], "CREATE") {
		i++
	}
	if i < len(f) && strings.EqualFold(f[i], "UNIQUE") {
		i++
	}
	if i >= len(f) || !strings.EqualFold(f[i], "INDEX") {
		return "", fmt.Errorf("not a %s statement: %q", want, stmt)
	}
	i++
	if concurrently {
		if i >= len(f) || !strings.EqualFold(f[i], "CONCURRENTLY") {
			return "", fmt.Errorf("not a %s statement: %q", want, stmt)
		}
		i++
	}
	if i+3 >= len(f) || !strings.EqualFold(f[i], "IF") ||
		!strings.EqualFold(f[i+1], "NOT") || !strings.EqualFold(f[i+2], "EXISTS") {
		return "", fmt.Errorf("not a %s statement: %q", want, stmt)
	}
	name := f[i+3]
	if len(name) >= 2 && name[0] == '"' && name[len(name)-1] == '"' {
		return name[1 : len(name)-1], nil
	}
	return strings.ToLower(name), nil
}

// createIndexesConcurrently runs each "CREATE [UNIQUE] INDEX CONCURRENTLY IF
// NOT EXISTS <name> ON ..." statement whose index is missing or invalid, each
// in its own implicit transaction on the pool.
//
// It is for indexes added to tables that already hold production data. A plain
// CREATE INDEX (createIndexes) locks the table SHARE for the whole build, so
// every INSERT, UPDATE and DELETE on it waits until the index is done; CREATE
// INDEX CONCURRENTLY takes SHARE UPDATE EXCLUSIVE, which writers do not
// conflict with. It cannot run inside a transaction block, so the migration
// step that calls this must not open one.
//
// A concurrent build that fails or is interrupted (the pod is killed mid-build)
// leaves an INVALID index behind under the final name. IF NOT EXISTS would then
// skip it on every later boot and the index would never be used, so an invalid
// one is dropped (concurrently) and rebuilt. That is safe only because
// migrations run under the migration advisory lock (runAllMigrations): no
// other replica can be building the same index at that moment.
//
// The existence check comes first for the same reason as in createIndexes: a
// re-run on a finished schema must take no lock at all.
func createIndexesConcurrently(ctx context.Context, pool *pgxpool.Pool, stmts ...string) error {
	for _, stmt := range stmts {
		name, err := parseIndexName(stmt, true)
		if err != nil {
			return fmt.Errorf("createIndexesConcurrently: %w", err)
		}
		var exists, valid bool
		err = pool.QueryRow(ctx, `
			SELECT TRUE, i.indisvalid
			FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			JOIN pg_index i ON i.indexrelid = c.oid
			WHERE n.nspname = current_schema() AND c.relname = $1`, name).Scan(&exists, &valid)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if exists && valid {
			continue
		}
		if exists {
			slog.Warn("rebuilding an invalid index left by an interrupted concurrent build", "index", name)
			if _, err := pool.Exec(ctx, `DROP INDEX CONCURRENTLY IF EXISTS `+pgx.Identifier{name}.Sanitize()); err != nil {
				return err
			}
		}
		if _, err := pool.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// dropIndexesConcurrently drops each named index that exists, without taking
// a lock that blocks reads or writes of its table for longer than the catalog
// update. An index that is already gone costs one catalog lookup and no lock.
func dropIndexesConcurrently(ctx context.Context, pool *pgxpool.Pool, names ...string) error {
	for _, name := range names {
		var exists bool
		if err := pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
				WHERE n.nspname = current_schema() AND c.relname = $1 AND c.relkind IN ('i', 'I')
			)`, name).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			continue
		}
		if _, err := pool.Exec(ctx, `DROP INDEX CONCURRENTLY IF EXISTS `+pgx.Identifier{name}.Sanitize()); err != nil {
			return err
		}
	}
	return nil
}
