package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// OIDC app handoff codes.
//
// A native app cannot receive the browser session the OIDC callback would
// normally establish: the IdP round-trip runs in a Custom Tab, whose cookies
// are the browser's, not the app's. So for an app-initiated flow the callback
// mints a one-time code instead and redirects it to the app's private-use
// scheme (RFC 8252 §7.1). The app trades the code for a session on its own
// cookie jar at POST /api/auth/oidc/exchange.
//
// The code is a bearer credential on its way through the OS, which any app
// that registered the same scheme could intercept. It is therefore bound to
// the PKCE challenge (RFC 7636, S256) the app sent when it started the flow:
// only the holder of the verifier can redeem it. It also lives 60 seconds and
// is single-use, and only its SHA-256 is stored.

// OIDCAppCodeTTLSeconds is how long a minted code may be redeemed. The
// expiry is computed by Postgres (NOW() + interval) on mint and compared
// against NOW() on redeem, so app-server clock skew cannot stretch it.
const OIDCAppCodeTTLSeconds = 60

// OIDC app handoff purposes. They decide what a redeemed code does to the
// redeeming session.
const (
	OIDCAppPurposeLogin  = "login"
	OIDCAppPurposeStepUp = "step-up"
	OIDCAppPurposeLink   = "link"
)

// ValidOIDCAppPurpose reports whether p is one of the three purposes.
func ValidOIDCAppPurpose(p string) bool {
	return p == OIDCAppPurposeLogin || p == OIDCAppPurposeStepUp || p == OIDCAppPurposeLink
}

// OIDCAppIdentity is the verified IdP identity a link code carries. It holds
// exactly what the browser link flow would have written to
// user_oidc_accounts.
type OIDCAppIdentity struct {
	Provider string `json:"provider"`
	Subject  string `json:"subject"`
	Email    string `json:"email"`
}

// OIDCAppCode is a redeemed code.
type OIDCAppCode struct {
	UserID    *int // set for login and step-up; nil for link
	Identity  *OIDCAppIdentity
	Challenge string
	State     string // the app's state the code was minted for
	Purpose   string
}

// pkceS256Pattern is a base64url-without-padding SHA-256: 43 characters.
var pkceS256Pattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// pkceVerifierPattern is RFC 7636 §4.1: 43–128 unreserved characters.
var pkceVerifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// oidcAppStatePattern is the app's state: 22–128 base64url characters (at
// least 128 bits from a 16-byte random value).
var oidcAppStatePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{22,128}$`)

// ValidOIDCAppState reports whether s has the shape of an app state.
func ValidOIDCAppState(s string) bool {
	return oidcAppStatePattern.MatchString(s)
}

// OIDCAppStateMatches reports whether got is the state a code was minted for,
// in constant time. An invalid stored state never matches.
func OIDCAppStateMatches(got, want string) bool {
	if !ValidOIDCAppState(want) || len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// ValidPKCEChallenge reports whether s has the shape of an S256 challenge.
func ValidPKCEChallenge(s string) bool {
	return pkceS256Pattern.MatchString(s)
}

// VerifyPKCES256 reports whether verifier hashes to challenge under the S256
// method, comparing in constant time. A malformed verifier never matches.
func VerifyPKCES256(verifier, challenge string) bool {
	if !pkceVerifierPattern.MatchString(verifier) || !ValidPKCEChallenge(challenge) {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	got := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(challenge)) == 1
}

// hashOIDCAppCode decodes a code as handed to the app and returns the hash it
// is stored under. A value that is not 32 base64url bytes cannot be a code.
func hashOIDCAppCode(code string) ([]byte, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(code)
	if err != nil || len(raw) != 32 {
		return nil, false
	}
	sum := sha256.Sum256(raw)
	return sum[:], true
}

// CreateOIDCAppCode mints a code for purpose, bound to the PKCE challenge and
// the app's state, and stores its hash. It returns the code to hand to the
// app (base64url, no padding).
func CreateOIDCAppCode(ctx context.Context, pool *pgxpool.Pool, userID *int, identity *OIDCAppIdentity, challenge, state, purpose string) (string, error) {
	if !ValidOIDCAppPurpose(purpose) {
		return "", errors.New("invalid oidc app purpose")
	}
	if !ValidPKCEChallenge(challenge) {
		return "", errors.New("invalid pkce challenge")
	}
	if !ValidOIDCAppState(state) {
		return "", errors.New("invalid oidc app state")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)

	var identityJSON []byte
	if identity != nil {
		b, err := json.Marshal(identity)
		if err != nil {
			return "", err
		}
		identityJSON = b
	}

	if _, err := pool.Exec(ctx, `
		INSERT INTO oidc_app_codes (code_hash, user_id, identity, challenge, app_state, purpose, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, NOW() + $7::int * interval '1 second')`,
		sum[:], userID, identityJSON, challenge, state, purpose, OIDCAppCodeTTLSeconds); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// PeekOIDCAppCodePurpose returns the purpose of a live (unused, unexpired)
// code without spending it, or "" when there is none. The exchange uses it to
// ask for step-up before a link code is burned.
func PeekOIDCAppCodePurpose(ctx context.Context, pool *pgxpool.Pool, code string) (string, error) {
	hash, ok := hashOIDCAppCode(code)
	if !ok {
		return "", nil
	}
	var purpose string
	err := pool.QueryRow(ctx, `
		SELECT purpose FROM oidc_app_codes
		WHERE code_hash = $1 AND used_at IS NULL AND expires_at > NOW()`, hash,
	).Scan(&purpose)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return purpose, err
}

// ConsumeOIDCAppCode redeems code: in one statement it marks the row used,
// provided it is unused and unexpired, and returns it. Any caller that loses
// a race, replays, or arrives late gets (nil, nil). The PKCE check is the
// caller's and happens AFTER this, so a wrong verifier burns the code too.
func ConsumeOIDCAppCode(ctx context.Context, pool *pgxpool.Pool, code string) (*OIDCAppCode, error) {
	hash, ok := hashOIDCAppCode(code)
	if !ok {
		return nil, nil
	}
	var c OIDCAppCode
	var identityJSON []byte
	err := pool.QueryRow(ctx, `
		UPDATE oidc_app_codes SET used_at = NOW()
		WHERE code_hash = $1 AND used_at IS NULL AND expires_at > NOW()
		RETURNING user_id, identity, challenge, app_state, purpose`, hash,
	).Scan(&c.UserID, &identityJSON, &c.Challenge, &c.State, &c.Purpose)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(identityJSON) > 0 {
		var id OIDCAppIdentity
		if err := json.Unmarshal(identityJSON, &id); err != nil {
			return nil, err
		}
		c.Identity = &id
	}
	return &c, nil
}

// CleanExpiredOIDCAppCodes deletes codes more than a day past their expiry.
// The day of slack keeps used and expired rows around long enough to read
// when investigating a failed sign-in.
func CleanExpiredOIDCAppCodes(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	tag, err := pool.Exec(ctx, `DELETE FROM oidc_app_codes WHERE expires_at < NOW() - interval '1 day'`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
