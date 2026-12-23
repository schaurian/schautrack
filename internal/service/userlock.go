package service

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// UserLock names one per-user critical section. Each value is the classid of a
// two-key pg_advisory_xact_lock(classid, userID), so two sections never block
// each other, and none of them collides with the link locks (linkLockNamespace).
type UserLock int32

const (
	// LockTodos serialises a user's todo creates, so the MaxTodos count and the
	// insert that follows it cannot interleave with another create ("todo").
	LockTodos UserLock = 0x746F646F
	// LockSavedFoods does the same for MaxSavedFoods ("food").
	LockSavedFoods UserLock = 0x666F6F64
	// LockWeightGoal serialises "abandon the active goal, insert the new one",
	// which otherwise races on weight_goals_one_active_idx ("goal").
	LockWeightGoal UserLock = 0x676F616C
	// LockLoginMethods serialises removing a passkey or SSO identity, so two
	// removals cannot both see the other's method and leave none ("auth").
	LockLoginMethods UserLock = 0x61757468
)

// LockUser takes the transaction-scoped advisory lock for one user's section.
// It is released by the transaction's commit or rollback, never by hand.
//
// Why an advisory lock rather than SELECT ... FROM users FOR UPDATE: a row lock
// on users would also queue every unrelated write to that row (a settings save,
// the last-login stamp) behind a todo create. The advisory key covers exactly
// the one check-then-insert it guards.
func LockUser(ctx context.Context, tx pgx.Tx, section UserLock, userID int) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1::int4, $2::int4)", int32(section), userID)
	return err
}
