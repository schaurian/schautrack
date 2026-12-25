package handler

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/webauthn"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/service"
	"schautrack/internal/session"
)

// go-webauthn flags an assertion with CloneWarning when the authenticator's
// signature counter did not advance past the stored one (unless both are 0).
// Only a non-zero counter that went strictly backwards on a device-bound
// (not backup-eligible) key is refused, at login and at step-up; a counter
// reset to 0, a repeat of the same value and a lagging device of a synced key
// are accepted and audited, since a refusal never advances the stored counter
// and would lock that key out for good (judgeSignCounter).
func TestPasskeyCloneWarningIsRefused(t *testing.T) {
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	pool, err := database.NewPool(ctx, dbURL)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()
	if err := database.InitSchemaWithRetry(ctx, pool, 1); err != nil {
		t.Fatalf("migrations: %v", err)
	}

	emails := []string{"zero@passkey-clone.test", "counting@passkey-clone.test", "synced@passkey-clone.test"}
	cleanup := func() { pool.Exec(ctx, `DELETE FROM users WHERE email = ANY($1)`, emails) }
	cleanup()
	t.Cleanup(cleanup)
	keys := make([]*softPasskey, len(emails))
	for i, email := range emails {
		var uid int
		if err := pool.QueryRow(ctx, `INSERT INTO users (email, email_verified) VALUES ($1, true) RETURNING id`, email).Scan(&uid); err != nil {
			t.Fatal(err)
		}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = &softPasskey{key: key, credID: []byte("passkey-clone-cred-" + email), userID: uid}
		synced := strings.HasPrefix(email, "synced@")
		if err := service.CreatePasskey(ctx, pool, uid, keys[i].credID, keys[i].cose(), "none", "usb", "test", 0, make([]byte, 16), synced, synced); err != nil {
			t.Fatal(err)
		}
	}
	zero, counting, synced := keys[0], keys[1], keys[2]
	// UP|UV, plus BE|BS for the synced passkey (go-webauthn refuses an
	// assertion whose BE flag differs from the stored credential's).
	flagsOf := func(pk *softPasskey) byte {
		if pk == synced {
			return 0x1D
		}
		return 0x05
	}

	const rpID, origin = "localhost", "https://localhost"
	wa, err := webauthn.New(&webauthn.Config{RPID: rpID, RPDisplayName: "Schautrack", RPOrigins: []string{origin}})
	if err != nil {
		t.Fatal(err)
	}
	store := session.NewStore(pool)
	settings := database.NewSettingsCache(pool)
	ph := &PasskeyHandler{Pool: pool, WebAuthn: wa, SessionStore: store}
	sh := &StepUpHandler{Pool: pool, WebAuthn: wa, SessionStore: store}
	r := chi.NewRouter()
	r.Use(session.Middleware(store))
	r.Use(middleware.AttachUser(pool))
	r.Post("/passkeys/login/begin", ph.LoginBegin)
	r.Post("/passkeys/login/finish", ph.LoginFinish)
	r.With(middleware.RequireLogin).Post("/auth/step-up/passkey/begin", sh.PasskeyBegin)
	r.With(middleware.RequireLogin).Post("/auth/step-up/passkey/finish", sh.PasskeyFinish)
	r.Get("/api/me", Me(pool, "", settings, &config.Config{}))
	srv := httptest.NewServer(r)
	defer srv.Close()

	post := func(t *testing.T, c *http.Client, path string, body []byte) (int, string) {
		t.Helper()
		resp, err := c.Post(srv.URL+path, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	challenge := func(t *testing.T, c *http.Client, path string) string {
		t.Helper()
		st, b := post(t, c, path, nil)
		var o struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		if err := json.Unmarshal([]byte(b), &o); err != nil || st != 200 || o.PublicKey.Challenge == "" {
			t.Fatalf("%s = %d %s", path, st, b)
		}
		return o.PublicKey.Challenge
	}
	login := func(t *testing.T, c *http.Client, pk *softPasskey, counter uint32) (int, string) {
		t.Helper()
		ch := challenge(t, c, "/passkeys/login/begin")
		return post(t, c, "/passkeys/login/finish", pk.assertCounter(t, ch, rpID, origin, flagsOf(pk), counter))
	}
	signedIn := func(t *testing.T, c *http.Client) bool {
		t.Helper()
		resp, err := c.Get(srv.URL + "/api/me")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode == 200
	}
	auditsOf := func(t *testing.T, pk *softPasskey, action string) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT COUNT(*)::int FROM audit_log WHERE user_id = $1 AND action = $2`,
			pk.userID, action).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// stored is the stored counter and the number of refusals (clone audits).
	stored := func(t *testing.T, pk *softPasskey) (count, audits int) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT sign_count FROM user_passkeys WHERE credential_id = $1`, pk.credID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count, auditsOf(t, pk, service.AuditPasskeyCloneWarning)
	}
	anomalies := func(t *testing.T, pk *softPasskey) int {
		t.Helper()
		return auditsOf(t, pk, service.AuditPasskeyCounterAnomaly)
	}
	accepted := func(t *testing.T, pk *softPasskey, counter uint32) {
		t.Helper()
		c := newClient(t)
		if st, b := login(t, c, pk, counter); st != http.StatusOK || !signedIn(t, c) {
			t.Fatalf("login at %d = %d %s, want signed in", counter, st, b)
		}
	}

	t.Run("a passkey that always reports 0 keeps signing in", func(t *testing.T) {
		for i := 0; i < 3; i++ {
			c := newClient(t)
			if st, b := login(t, c, zero, 0); st != http.StatusOK || !signedIn(t, c) {
				t.Fatalf("login %d with counter 0 = %d %s, want signed in", i, st, b)
			}
		}
		if count, audits := stored(t, zero); count != 0 || audits != 0 {
			t.Fatalf("stored counter %d, %d clone audits; want 0, 0", count, audits)
		}
	})

	t.Run("a device-bound key: only a non-zero counter that went backwards is refused", func(t *testing.T) {
		accepted(t, counting, 5)

		// The same value again is not backwards: accepted, audited.
		accepted(t, counting, 5)
		if count, refusals := stored(t, counting); count != 5 || refusals != 0 || anomalies(t, counting) != 1 {
			t.Fatalf("after 5 again: stored %d, %d refusals, %d anomalies; want 5, 0, 1", count, refusals, anomalies(t, counting))
		}

		// Strictly backwards and non-zero: refused, audited, counter kept.
		c := newClient(t)
		st, b := login(t, c, counting, 3)
		if st != http.StatusForbidden || !strings.Contains(b, ErrPasskeyCloneWarning) {
			t.Fatalf("login at 3 after 5 = %d %s, want 403 %q", st, b, ErrPasskeyCloneWarning)
		}
		if signedIn(t, c) {
			t.Fatal("signed in by an assertion with counter 3 after 5")
		}
		if count, refusals := stored(t, counting); count != 5 || refusals != 1 {
			t.Fatalf("after 3: stored %d with %d refusals, want 5 and 1", count, refusals)
		}

		accepted(t, counting, 6)

		// A reset to 0 is the authenticator no longer counting: accepted,
		// audited once, and the stored counter follows it to 0 so later
		// zeros are ordinary.
		accepted(t, counting, 0)
		if count, refusals := stored(t, counting); count != 0 || refusals != 1 || anomalies(t, counting) != 2 {
			t.Fatalf("after reset to 0: stored %d, %d refusals, %d anomalies; want 0, 1, 2", count, refusals, anomalies(t, counting))
		}
		accepted(t, counting, 0)
		if n := anomalies(t, counting); n != 2 {
			t.Fatalf("a second 0 after the reset was audited again: %d anomalies, want 2", n)
		}
	})

	t.Run("a synced key's lagging device keeps signing in", func(t *testing.T) {
		accepted(t, synced, 10)
		// Another device's copy, with its own counter, is behind.
		accepted(t, synced, 4)
		accepted(t, synced, 5)
		if count, refusals := stored(t, synced); count != 10 || refusals != 0 || anomalies(t, synced) != 2 {
			t.Fatalf("stored %d, %d refusals, %d anomalies; want 10 (never pulled down), 0, 2", count, refusals, anomalies(t, synced))
		}
	})

	t.Run("step-up refuses a counter that went backwards", func(t *testing.T) {
		c := newClient(t)
		if st, b := login(t, c, counting, 10); st != http.StatusOK {
			t.Fatalf("login at 10 = %d %s", st, b)
		}
		_, before := stored(t, counting)
		ch := challenge(t, c, "/auth/step-up/passkey/begin")
		st, b := post(t, c, "/auth/step-up/passkey/finish", counting.assertCounter(t, ch, rpID, origin, 0x05, 8))
		if st != http.StatusForbidden || !strings.Contains(b, ErrPasskeyCloneWarning) {
			t.Fatalf("step-up at 8 after 10 = %d %s, want 403", st, b)
		}
		if _, after := stored(t, counting); after != before+1 {
			t.Fatalf("clone audits %d -> %d, want one more", before, after)
		}
		ch = challenge(t, c, "/auth/step-up/passkey/begin")
		if st, b := post(t, c, "/auth/step-up/passkey/finish", counting.assertCounter(t, ch, rpID, origin, 0x05, 11)); st != http.StatusOK {
			t.Fatalf("step-up at 11 after 10 = %d %s, want 200", st, b)
		}
	})
}

func TestJudgeSignCounter(t *testing.T) {
	cases := []struct {
		name             string
		stored, reported uint32
		backupEligible   bool
		want             counterVerdict
	}{
		{"advanced", 5, 6, false, counterOK},
		{"never counted", 0, 0, false, counterOK},
		{"reset to 0", 5, 0, false, counterAnomaly},
		{"same value again", 5, 5, false, counterAnomaly},
		{"backwards on a device-bound key", 5, 3, false, counterRegressed},
		{"backwards on a synced key", 5, 3, true, counterAnomaly},
		{"reset to 0 on a synced key", 5, 0, true, counterAnomaly},
	}
	for _, c := range cases {
		if got := judgeSignCounter(c.stored, c.reported, c.backupEligible); got != c.want {
			t.Errorf("%s: judgeSignCounter(%d, %d, %v) = %d, want %d", c.name, c.stored, c.reported, c.backupEligible, got, c.want)
		}
	}
}
