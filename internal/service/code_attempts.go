package service

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// One-time-code attempt caps.
//
// Every endpoint that accepts a short emailed or TOTP code claims an attempt
// here BEFORE it compares the code. The counter is one row per (account,
// purpose) and is bumped with a single INSERT ... ON CONFLICT DO UPDATE ...
// WHERE attempts < cap RETURNING: Postgres row-locks the conflicting row and
// re-checks the WHERE on its latest version, so N concurrent guesses can
// never all see "0 so far". A session-held counter could: every parallel
// request loaded the same snapshot and the last save won.
//
// A counter resets when its window has passed or when a new code is issued
// (ResetCodeAttempts), and issuing a code also invalidates the account's
// older unused codes of that purpose, so each code gets at most
// MaxCodeAttempts guesses. Code issuance is rate limited per IP.

// Code purposes. Password reset and 2FA reset keep their codes in one table
// (password_reset_tokens) but tell them apart by its purpose column, and each
// has its own counter, so requesting one kind of code never resets the
// guesses spent on the other.
const (
	CodePurposeVerifyEmail = "verify_email"
	CodePurposeEmailChange = "email_change"
	CodePurposeReset       = "reset"
	CodePurposeTOTPReset   = "totp_reset"
	CodePurposeLogin2FA    = "login_2fa"
)

// Values of password_reset_tokens.purpose.
const (
	ResetTokenPassword = "password"
	ResetTokenTOTP     = "totp_reset"
)

// MaxCodeAttempts is how many guesses one account gets per purpose and window.
const MaxCodeAttempts = 5

// CodeAttemptWindow bounds how long a counter lives without a new code. It
// matches the longest code lifetime (30 minutes), so a counter can never
// expire while the code it protects is still valid.
const CodeAttemptWindow = 30 * time.Minute

// Execer is the part of a pool or transaction these helpers need.
type Execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// ClaimCodeAttempt records one guess for (userID, purpose) and reports
// whether it is still within MaxCodeAttempts. Call it before checking the
// code; a false return means refuse without looking at the code.
func ClaimCodeAttempt(ctx context.Context, db Execer, userID int, purpose string) (bool, error) {
	var attempts int
	err := db.QueryRow(ctx, `
		INSERT INTO auth_code_attempts (user_id, purpose, attempts, window_start)
		VALUES ($1, $2, 1, NOW())
		ON CONFLICT (user_id, purpose) DO UPDATE SET
			attempts = CASE WHEN auth_code_attempts.window_start < NOW() - make_interval(secs => $4)
				THEN 1 ELSE auth_code_attempts.attempts + 1 END,
			window_start = CASE WHEN auth_code_attempts.window_start < NOW() - make_interval(secs => $4)
				THEN NOW() ELSE auth_code_attempts.window_start END
		WHERE auth_code_attempts.window_start < NOW() - make_interval(secs => $4)
			OR auth_code_attempts.attempts < $3
		RETURNING attempts`,
		userID, purpose, MaxCodeAttempts, CodeAttemptWindow.Seconds(),
	).Scan(&attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return attempts <= MaxCodeAttempts, nil
}

// ResetCodeAttempts clears the counter: after a successful verification, or
// when a new code is issued.
func ResetCodeAttempts(ctx context.Context, db Execer, userID int, purpose string) error {
	_, err := db.Exec(ctx, `DELETE FROM auth_code_attempts WHERE user_id = $1 AND purpose = $2`, userID, purpose)
	return err
}
