package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"

	"schautrack/internal/database"
)

// RFC 7636 appendix B.
const (
	rfcVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	rfcChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// testAppState is an app state as the app sends it (16 random bytes, base64url).
const testAppState = "q9Xb2Ww1kZt0cP3m8LrN4A"

// Finding 22: the state must match exactly, in length and content.
func TestOIDCAppStateMatches(t *testing.T) {
	if !OIDCAppStateMatches(testAppState, testAppState) {
		t.Fatal("the same state does not match")
	}
	for _, got := range []string{"", testAppState[:21], testAppState + "x", "r9Xb2Ww1kZt0cP3m8LrN4A"} {
		if OIDCAppStateMatches(got, testAppState) {
			t.Errorf("state %q matches %q", got, testAppState)
		}
	}
	if OIDCAppStateMatches("", "") {
		t.Error("an empty stored state matches")
	}
}

func TestVerifyPKCES256(t *testing.T) {
	if !VerifyPKCES256(rfcVerifier, rfcChallenge) {
		t.Fatal("RFC 7636 appendix B vector does not verify")
	}
	for name, v := range map[string]string{
		"other verifier":      strings.Repeat("a", 43),
		"plain method":        rfcChallenge, // verifier == challenge, as "plain" would send
		"too short":           rfcVerifier[:42],
		"too long":            strings.Repeat("a", 129),
		"reserved characters": rfcVerifier[:42] + "/",
		"empty":               "",
	} {
		if VerifyPKCES256(v, rfcChallenge) {
			t.Errorf("%s: verified, want rejected", name)
		}
	}
	if VerifyPKCES256(rfcVerifier, rfcChallenge+"=") {
		t.Error("padded challenge verified")
	}
}

func TestOIDCAppCodes(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool, err := database.NewPool(ctx, url)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()
	if err := database.InitSchemaWithRetry(ctx, pool, 1); err != nil {
		t.Fatalf("migrations: %v", err)
	}

	const email = "oidc-app-codes@service.test"
	cleanup := func() { pool.Exec(ctx, `DELETE FROM users WHERE email = $1`, email) }
	cleanup()
	t.Cleanup(cleanup)
	var userID int
	if err := pool.QueryRow(ctx, `INSERT INTO users (email, email_verified) VALUES ($1, true) RETURNING id`, email).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	hashOf := func(code string) []byte {
		raw, err := base64.RawURLEncoding.DecodeString(code)
		if err != nil || len(raw) != 32 {
			t.Fatalf("code %q is not 32 base64url bytes", code)
		}
		s := sha256.Sum256(raw)
		return s[:]
	}

	t.Run("redeems once, stores only the hash", func(t *testing.T) {
		code, err := CreateOIDCAppCode(ctx, pool, &userID, nil, rfcChallenge, testAppState, OIDCAppPurposeLogin)
		if err != nil {
			t.Fatal(err)
		}
		var n int
		pool.QueryRow(ctx, `SELECT COUNT(*) FROM oidc_app_codes WHERE code_hash = $1`, []byte(code)).Scan(&n)
		if n != 0 {
			t.Fatal("the raw code is stored")
		}
		c, err := ConsumeOIDCAppCode(ctx, pool, code)
		if err != nil || c == nil {
			t.Fatalf("first redeem = %+v, %v", c, err)
		}
		if c.UserID == nil || *c.UserID != userID || c.Challenge != rfcChallenge || c.State != testAppState || c.Purpose != "login" || c.Identity != nil {
			t.Fatalf("redeemed = %+v", c)
		}
		if again, err := ConsumeOIDCAppCode(ctx, pool, code); again != nil || err != nil {
			t.Fatalf("second redeem = %+v, %v; want nil, nil", again, err)
		}
	})

	t.Run("expires 60 s after minting", func(t *testing.T) {
		code, err := CreateOIDCAppCode(ctx, pool, &userID, nil, rfcChallenge, testAppState, OIDCAppPurposeStepUp)
		if err != nil {
			t.Fatal(err)
		}
		var secs float64
		pool.QueryRow(ctx, `SELECT EXTRACT(EPOCH FROM expires_at - NOW()) FROM oidc_app_codes WHERE code_hash = $1`, hashOf(code)).Scan(&secs)
		if secs > 60 || secs < 45 {
			t.Fatalf("lifetime = %.1fs, want 60s", secs)
		}
		pool.Exec(ctx, `UPDATE oidc_app_codes SET expires_at = NOW() - interval '1 millisecond' WHERE code_hash = $1`, hashOf(code))
		if c, err := ConsumeOIDCAppCode(ctx, pool, code); c != nil || err != nil {
			t.Fatalf("expired redeem = %+v, %v; want nil, nil", c, err)
		}
	})

	t.Run("link code carries the identity and no user", func(t *testing.T) {
		id := &OIDCAppIdentity{Provider: "p", Subject: "s", Email: "e@x.test"}
		code, err := CreateOIDCAppCode(ctx, pool, nil, id, rfcChallenge, testAppState, OIDCAppPurposeLink)
		if err != nil {
			t.Fatal(err)
		}
		c, err := ConsumeOIDCAppCode(ctx, pool, code)
		if err != nil || c == nil || c.UserID != nil || c.Identity == nil || *c.Identity != *id {
			t.Fatalf("redeemed = %+v, %v", c, err)
		}
	})

	t.Run("rejects bad purpose, challenge and code shapes", func(t *testing.T) {
		if _, err := CreateOIDCAppCode(ctx, pool, &userID, nil, rfcChallenge, testAppState, "admin"); err == nil {
			t.Error("purpose admin accepted")
		}
		if _, err := CreateOIDCAppCode(ctx, pool, &userID, nil, "short", testAppState, OIDCAppPurposeLogin); err == nil {
			t.Error("short challenge accepted")
		}
		for _, st := range []string{"", "short", "has space in it 0123456789", strings.Repeat("a", 129)} {
			if _, err := CreateOIDCAppCode(ctx, pool, &userID, nil, rfcChallenge, st, OIDCAppPurposeLogin); err == nil {
				t.Errorf("state %q accepted", st)
			}
		}
		for _, code := range []string{"", "x", base64.RawURLEncoding.EncodeToString(make([]byte, 31))} {
			if c, err := ConsumeOIDCAppCode(ctx, pool, code); c != nil || err != nil {
				t.Errorf("code %q = %+v, %v; want nil, nil", code, c, err)
			}
		}
	})

	t.Run("cleanup keeps a day of history", func(t *testing.T) {
		fresh, _ := CreateOIDCAppCode(ctx, pool, &userID, nil, rfcChallenge, testAppState, OIDCAppPurposeLogin)
		old, _ := CreateOIDCAppCode(ctx, pool, &userID, nil, rfcChallenge, testAppState, OIDCAppPurposeLogin)
		recent, _ := CreateOIDCAppCode(ctx, pool, &userID, nil, rfcChallenge, testAppState, OIDCAppPurposeLogin)
		pool.Exec(ctx, `UPDATE oidc_app_codes SET expires_at = NOW() - interval '25 hours' WHERE code_hash = $1`, hashOf(old))
		pool.Exec(ctx, `UPDATE oidc_app_codes SET expires_at = NOW() - interval '23 hours' WHERE code_hash = $1`, hashOf(recent))
		if _, err := CleanExpiredOIDCAppCodes(ctx, pool); err != nil {
			t.Fatal(err)
		}
		for code, want := range map[string]int{fresh: 1, recent: 1, old: 0} {
			var n int
			pool.QueryRow(ctx, `SELECT COUNT(*) FROM oidc_app_codes WHERE code_hash = $1`, hashOf(code)).Scan(&n)
			if n != want {
				t.Errorf("rows for code = %d, want %d", n, want)
			}
		}
	})

	t.Run("deleting the user deletes its codes", func(t *testing.T) {
		code, _ := CreateOIDCAppCode(ctx, pool, &userID, nil, rfcChallenge, testAppState, OIDCAppPurposeLogin)
		cleanup()
		var n int
		pool.QueryRow(ctx, `SELECT COUNT(*) FROM oidc_app_codes WHERE code_hash = $1`, hashOf(code)).Scan(&n)
		if n != 0 {
			t.Fatal("code survived its user")
		}
	})
}
