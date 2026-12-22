package handler

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/service"
)

// errAtCap: the user already holds the maximum number of these rows.
var errAtCap = errors.New("per-user cap reached")

const (
	countActiveTodosSQL = "SELECT COUNT(*)::int FROM todos WHERE user_id = $1 AND archived = FALSE"
	countSavedFoodsSQL  = "SELECT COUNT(*)::int FROM saved_foods WHERE user_id = $1"
)

// withUserCap runs insert under a per-user cap: it locks the user's section,
// counts with countSQL ($1 = userID), answers errAtCap at max, and otherwise
// runs insert with the count — all in one transaction, which it commits.
//
// The count and the insert used to be two separate statements on the pool, so
// N parallel creates all read the same count below the cap and all inserted:
// 32 todos against a cap of 20, 219 saved foods against 200. The advisory lock
// makes the second create wait until the first has committed, so its count
// includes the first one's row. A failed count is an error, never "zero".
func withUserCap(ctx context.Context, pool *pgxpool.Pool, section service.UserLock, userID int,
	countSQL string, maxRows int, insert func(tx pgx.Tx, count int) error) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if err := service.LockUser(ctx, tx, section, userID); err != nil {
		return fmt.Errorf("locking for the cap check: %w", err)
	}
	var count int
	if err := tx.QueryRow(ctx, countSQL, userID).Scan(&count); err != nil {
		return fmt.Errorf("counting for the cap check: %w", err)
	}
	if count >= maxRows {
		return errAtCap
	}
	if err := insert(tx, count); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// toggleTodoCompletion flips userID's completion of todoID on date and reports
// the new state. pgx.ErrNoRows means the todo is not the user's, or archived.
//
// The todo's row is locked first, so two toggles of the same todo run one
// after the other: a double-tap checks and unchecks it. Unlocked, both could
// find nothing to delete and both insert, and the second hit the unique index
// on (todo_id, completion_date) with a 500. ON CONFLICT covers the one writer
// the lock does not order, v1's PUT completion, which takes no row lock.
func toggleTodoCompletion(ctx context.Context, pool *pgxpool.Pool, userID, todoID int, date string) (bool, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)

	var one int
	if err := tx.QueryRow(ctx,
		"SELECT 1 FROM todos WHERE id = $1 AND user_id = $2 AND archived = FALSE FOR UPDATE",
		todoID, userID).Scan(&one); err != nil {
		return false, err
	}

	tag, err := tx.Exec(ctx,
		"DELETE FROM todo_completions WHERE todo_id = $1 AND completion_date = $2", todoID, date)
	if err != nil {
		return false, err
	}
	completed := false
	if tag.RowsAffected() == 0 {
		if _, err := tx.Exec(ctx,
			`INSERT INTO todo_completions (todo_id, user_id, completion_date)
			 VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, todoID, userID, date); err != nil {
			return false, err
		}
		completed = true
	}
	return completed, tx.Commit(ctx)
}
