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

// Passkey login skips the TOTP step and passkey step-up stands in for
// password+TOTP. Both are only sound when the authenticator verified the
// person (PIN or biometric); a presence-only assertion (a tap on a PIN-less
// security key) is one factor. The ceremonies must ask for user verification
// and refuse an assertion without the UV flag.
func TestPasskeyRequiresUserVerification(t *testing.T) {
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

	const email = "uv@passkey-uv.test"
	cleanup := func() { pool.Exec(ctx, `DELETE FROM users WHERE email = $1`, email) }
	cleanup()
	t.Cleanup(cleanup)
	var userID int
	if err := pool.QueryRow(ctx, `INSERT INTO users (email, email_verified) VALUES ($1, true) RETURNING id`, email).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk := &softPasskey{key: key, credID: []byte("passkey-uv-cred"), userID: userID}
	if err := service.CreatePasskey(ctx, pool, userID, pk.credID, pk.cose(), "none", "usb", "test", 0, make([]byte, 16), false, false); err != nil {
		t.Fatal(err)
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

	type options struct {
		PublicKey struct {
			Challenge        string `json:"challenge"`
			UserVerification string `json:"userVerification"`
		} `json:"publicKey"`
	}
	post := func(t *testing.T, c *http.Client, path string, body []byte) (int, []byte) {
		t.Helper()
		resp, err := c.Post(srv.URL+path, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	begin := func(t *testing.T, c *http.Client, path string) options {
		t.Helper()
		st, b := post(t, c, path, nil)
		var o options
		if err := json.Unmarshal(b, &o); err != nil || st != 200 || o.PublicKey.Challenge == "" {
			t.Fatalf("%s = %d %s", path, st, b)
		}
		return o
	}
	signedIn := func(t *testing.T, c *http.Client) bool {
		t.Helper()
		resp, err := c.Get(srv.URL + "/api/me")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode == 200 && strings.Contains(string(b), email)
	}
	login := func(t *testing.T, c *http.Client, flags byte) int {
		t.Helper()
		o := begin(t, c, "/passkeys/login/begin")
		if o.PublicKey.UserVerification != "required" {
			t.Errorf("login options userVerification = %q, want \"required\"", o.PublicKey.UserVerification)
		}
		st, _ := post(t, c, "/passkeys/login/finish", pk.assertFlags(t, o.PublicKey.Challenge, rpID, origin, flags))
		return st
	}

	t.Run("a presence-only assertion does not sign in", func(t *testing.T) {
		c := newClient(t)
		if st := login(t, c, 0x01); st != http.StatusUnauthorized {
			t.Fatalf("finish with UP only = %d, want 401", st)
		}
		if signedIn(t, c) {
			t.Fatal("signed in by a passkey assertion without user verification")
		}
	})

	// A challenge stored before user verification was required (a rolling
	// deploy) carries "preferred". Finish must still demand the UV flag.
	t.Run("a stored challenge without the UV requirement still needs UV at finish", func(t *testing.T) {
		c := newClient(t)
		o := begin(t, c, "/passkeys/login/begin")
		if _, err := pool.Exec(ctx, `UPDATE "session" SET sess = replace(sess::text, 'required', 'preferred')::json
			WHERE sess::text LIKE '%webauthn_login%'`); err != nil {
			t.Fatal(err)
		}
		if st, _ := post(t, c, "/passkeys/login/finish", pk.assertFlags(t, o.PublicKey.Challenge, rpID, origin, 0x01)); st != http.StatusUnauthorized {
			t.Fatalf("finish with UP only on a pre-change challenge = %d, want 401", st)
		}
		if signedIn(t, c) {
			t.Fatal("signed in by a presence-only assertion on a pre-change challenge")
		}
	})

	t.Run("a user-verified assertion signs in; presence-only step-up is refused", func(t *testing.T) {
		c := newClient(t)
		if st := login(t, c, 0x05); st != http.StatusOK {
			t.Fatalf("finish with UP|UV = %d, want 200", st)
		}
		if !signedIn(t, c) {
			t.Fatal("not signed in after a user-verified passkey login")
		}
		o := begin(t, c, "/auth/step-up/passkey/begin")
		if o.PublicKey.UserVerification != "required" {
			t.Errorf("step-up options userVerification = %q, want \"required\"", o.PublicKey.UserVerification)
		}
		st, b := post(t, c, "/auth/step-up/passkey/finish", pk.assertFlags(t, o.PublicKey.Challenge, rpID, origin, 0x01))
		if st == http.StatusOK {
			t.Fatalf("step-up with a presence-only assertion = 200 %s, want refused", b)
		}
		o = begin(t, c, "/auth/step-up/passkey/begin")
		if st, b := post(t, c, "/auth/step-up/passkey/finish", pk.assertFlags(t, o.PublicKey.Challenge, rpID, origin, 0x05)); st != http.StatusOK {
			t.Fatalf("step-up with a user-verified assertion = %d %s, want 200", st, b)
		}
	})
}
