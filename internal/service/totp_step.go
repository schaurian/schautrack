package service

import (
	"context"
	"crypto/subtle"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// TOTP parameters: the authenticator-app defaults pquerna's totp.Validate
// uses (30-second period, six digits, SHA-1), with one step of clock skew
// either side.
const (
	totpPeriod = 30
	totpSkew   = 1
)

// MatchTOTPStep reports which 30-second time step code belongs to, checking
// the current step and one either side. totp.Validate only says yes or no;
// the step is what lets a used code be refused the second time.
//
// Surrounding whitespace is ignored, as totp.Validate did: a pasted code
// often carries a trailing space or newline.
func MatchTOTPStep(secret, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return 0, false
	}
	current := now.Unix() / totpPeriod
	for delta := int64(-totpSkew); delta <= totpSkew; delta++ {
		step := current + delta
		want, err := totp.GenerateCodeCustom(secret, time.Unix(step*totpPeriod, 0), totp.ValidateOpts{
			Period: totpPeriod, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
		})
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// totpExecer is the part of a pool or transaction ConsumeTOTP needs.
type totpExecer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// ConsumeTOTP checks code against the user's secret and spends it: the code's
// time step is recorded in users.totp_last_step, and a code whose step is not
// newer than the last one accepted is refused. Without this a code seen over
// someone's shoulder, or phished in real time, could be used again for the
// rest of its 30-90 second validity, even after its owner had used it.
//
// The compare-and-set is one UPDATE, so two concurrent requests with the same
// code cannot both win.
func ConsumeTOTP(ctx context.Context, db totpExecer, userID int, secret, code string) (bool, error) {
	step, ok := MatchTOTPStep(secret, code, time.Now())
	if !ok {
		return false, nil
	}
	tag, err := db.Exec(ctx,
		`UPDATE users SET totp_last_step = $2
		 WHERE id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)`,
		userID, step)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}
