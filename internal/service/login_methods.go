package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrLoginMethodNotFound: the passkey or SSO identity is not the user's (or is
// already gone). Nothing was removed.
var ErrLoginMethodNotFound = errors.New("login method not found")

// ErrLastLoginMethod: removing it would leave the account with no way to sign
// in. Nothing was removed.
var ErrLastLoginMethod = errors.New("last login method")

// LoginMethod names a removable sign-in method.
type LoginMethod int

const (
	LoginMethodPasskey LoginMethod = iota
	LoginMethodOIDC
)

var removeLoginMethodSQL = map[LoginMethod]string{
	LoginMethodPasskey: "DELETE FROM user_passkeys WHERE id = $1 AND user_id = $2",
	LoginMethodOIDC:    "DELETE FROM user_oidc_accounts WHERE id = $1 AND user_id = $2",
}

const countLoginMethodsSQL = `
	SELECT (COALESCE(u.password_hash, '') <> '')::int
	     + (SELECT COUNT(*)::int FROM user_passkeys p WHERE p.user_id = u.id)
	     + (SELECT COUNT(*)::int FROM user_oidc_accounts o WHERE o.user_id = u.id)
	FROM users u WHERE u.id = $1`

// RemoveLoginMethod deletes one passkey or SSO identity of userID, unless it
// is not theirs (ErrLoginMethodNotFound) or it is their last way to sign in
// (ErrLastLoginMethod).
//
// The delete and the count of what remains run in one transaction under the
// user's LockLoginMethods advisory lock. Counted outside a lock, two parallel
// removals of an account's last two methods each saw the other's row still
// there, both went through, and the account was left with none.
func RemoveLoginMethod(ctx context.Context, pool *pgxpool.Pool, method LoginMethod, id, userID int) error {
	deleteSQL, ok := removeLoginMethodSQL[method]
	if !ok {
		return fmt.Errorf("unknown login method %d", method)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if err := LockUser(ctx, tx, LockLoginMethods, userID); err != nil {
		return fmt.Errorf("locking login methods: %w", err)
	}
	tag, err := tx.Exec(ctx, deleteSQL, id, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrLoginMethodNotFound
	}
	var remaining int
	if err := tx.QueryRow(ctx, countLoginMethodsSQL, userID).Scan(&remaining); err != nil {
		return fmt.Errorf("counting the remaining login methods: %w", err)
	}
	if remaining == 0 {
		return ErrLastLoginMethod
	}
	return tx.Commit(ctx)
}
