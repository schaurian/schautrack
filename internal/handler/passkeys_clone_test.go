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
// It was never read, so such an assertion signed in. It is refused and
// audited now, at login and at step-up, while a passkey that always reports 0
// (most synced passkeys) keeps working.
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

	emails := []string{"zero@passkey-clone.test", "counting@passkey-clone.test"}
	cleanup := func() { pool.Exec(ctx, `DELETE FROM users WHERE email = ANY($1)`, emails) }
	cleanup()
	t.Cleanup(cleanup)
	keys := make([]*softPasskey, 2)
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
		if err := service.CreatePasskey(ctx, pool, uid, keys[i].credID, keys[i].cose(), "none", "usb", "test", 0, make([]byte, 16), false, false); err != nil {
			t.Fatal(err)
		}
	}
	zero, counting := keys[0], keys[1]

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
		return post(t, c, "/passkeys/login/finish", pk.assertCounter(t, ch, rpID, origin, 0x05, counter))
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
	stored := func(t *testing.T, pk *softPasskey) (count, audits int) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT sign_count FROM user_passkeys WHERE credential_id = $1`, pk.credID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, `SELECT COUNT(*)::int FROM audit_log WHERE user_id = $1 AND action = $2`,
			pk.userID, service.AuditPasskeyCloneWarning).Scan(&audits); err != nil {
			t.Fatal(err)
		}
		return count, audits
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

	t.Run("a counter that does not advance is refused and audited", func(t *testing.T) {
		c := newClient(t)
		if st, b := login(t, c, counting, 5); st != http.StatusOK {
			t.Fatalf("first login at 5 = %d %s, want 200", st, b)
		}
		for i, counter := range []uint32{5, 3, 0} {
			c := newClient(t)
			st, b := login(t, c, counting, counter)
			if st != http.StatusForbidden || !strings.Contains(b, ErrPasskeyCloneWarning) {
				t.Fatalf("login at %d after 5 = %d %s, want 403 %q", counter, st, b, ErrPasskeyCloneWarning)
			}
			if signedIn(t, c) {
				t.Fatalf("signed in by an assertion with counter %d after 5", counter)
			}
			if count, audits := stored(t, counting); count != 5 || audits != i+1 {
				t.Fatalf("after counter %d: stored %d with %d clone audits, want 5 and %d", counter, count, audits, i+1)
			}
		}
		if st, b := login(t, newClient(t), counting, 6); st != http.StatusOK {
			t.Fatalf("login at 6 after 5 = %d %s, want 200", st, b)
		}
	})

	t.Run("step-up refuses a counter that does not advance", func(t *testing.T) {
		c := newClient(t)
		if st, b := login(t, c, counting, 10); st != http.StatusOK {
			t.Fatalf("login at 10 = %d %s", st, b)
		}
		_, before := stored(t, counting)
		ch := challenge(t, c, "/auth/step-up/passkey/begin")
		st, b := post(t, c, "/auth/step-up/passkey/finish", counting.assertCounter(t, ch, rpID, origin, 0x05, 10))
		if st != http.StatusForbidden || !strings.Contains(b, ErrPasskeyCloneWarning) {
			t.Fatalf("step-up at 10 after 10 = %d %s, want 403", st, b)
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
