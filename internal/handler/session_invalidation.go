package handler

import (
	"context"

	"github.com/jackc/pgx/v5/pgconn"
)

// sqlExecutor is the subset of pgxpool.Pool / pgx.Tx needed by helpers that
// must run either standalone or inside a transaction.
type sqlExecutor interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

// invalidateUserSessions deletes every session row belonging to userID except
// keepSID (the session the user is acting from). Pass keepSID == "" to delete
// ALL of the user's sessions — used by anonymous flows (email password reset,
// 2FA reset) where the actor isn't logged in on the affected account.
//
// Called after credential changes (password reset/change, 2FA disable/reset)
// so an attacker holding a stolen session cookie loses access the moment the
// victim rotates their credentials. Same SQL shape as admin.go's DeleteUser.
//
// keepSID == "" also revokes every API token of the user. Those flows are
// account recovery: whoever set the old credentials may have minted a token,
// and a token is a sign-in that survives any password, so recovery that left
// it working would not lock them out. (An in-session password change lets the
// user choose; see SettingsHandler.Password.)
func invalidateUserSessions(ctx context.Context, db sqlExecutor, userID int, keepSID string) error {
	if keepSID == "" {
		if _, err := db.Exec(ctx,
			`DELETE FROM "session" WHERE (sess::jsonb->>'userId')::int = $1`, userID); err != nil {
			return err
		}
		_, err := revokeAllAPITokens(ctx, db, userID)
		return err
	}
	_, err := db.Exec(ctx,
		`DELETE FROM "session" WHERE (sess::jsonb->>'userId')::int = $1 AND sid <> $2`, userID, keepSID)
	return err
}

// revokeAllAPITokens revokes every active API token of userID and reports how
// many it revoked. Revoked rather than deleted, like a manual revoke, so the
// digests stay burned. An open /api/v1 event stream re-checks its token and
// ends once it is revoked.
func revokeAllAPITokens(ctx context.Context, db sqlExecutor, userID int) (int64, error) {
	tag, err := db.Exec(ctx,
		`UPDATE api_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
