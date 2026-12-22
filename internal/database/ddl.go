package database

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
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
