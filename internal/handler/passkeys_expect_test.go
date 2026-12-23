package handler

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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

// softPasskey is a software authenticator holding one ES256 credential.
type softPasskey struct {
	key    *ecdsa.PrivateKey
	credID []byte
	userID int
	count  uint32 // the signature counter of the last assertion
}

// cose is the credential's public key as a COSE_Key (EC2, ES256, P-256).
func (p *softPasskey) cose() []byte {
	pad := func(b []byte) []byte { return append(make([]byte, 32-len(b)), b...) }
	out := []byte{0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	out = append(out, pad(p.key.X.Bytes())...)
	out = append(out, 0x22, 0x58, 0x20)
	return append(out, pad(p.key.Y.Bytes())...)
}

// assert answers a login challenge for rpID at origin, as Credential Manager
// or a browser would post it to /passkeys/login/finish.
func (p *softPasskey) assert(t *testing.T, challenge, rpID, origin string) []byte {
	t.Helper()
	return p.assertFlags(t, challenge, rpID, origin, 0x05) // UP|UV
}

// assertFlags is assert with explicit authenticator-data flags: 0x05 is a
// user-verified assertion (UP|UV), 0x01 a presence-only one (a tap on a key
// with no PIN). Like a counting hardware key, each assertion carries a
// signature counter one above the last.
func (p *softPasskey) assertFlags(t *testing.T, challenge, rpID, origin string, flags byte) []byte {
	t.Helper()
	p.count++
	return p.assertCounter(t, challenge, rpID, origin, flags, p.count)
}

// assertCounter is assertFlags with an explicit signature counter.
func (p *softPasskey) assertCounter(t *testing.T, challenge, rpID, origin string, flags byte, counter uint32) []byte {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	clientData, _ := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": challenge, "origin": origin})
	rpHash := sha256.Sum256([]byte(rpID))
	authData := binary.BigEndian.AppendUint32(append(rpHash[:], flags), counter)
	cdHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	handle := make([]byte, 8)
	binary.BigEndian.PutUint64(handle, uint64(p.userID))
	body, _ := json.Marshal(map[string]any{
		"id": b64(p.credID), "rawId": b64(p.credID), "type": "public-key",
		"response": map[string]string{
			"clientDataJSON": b64(clientData), "authenticatorData": b64(authData),
			"signature": b64(sig), "userHandle": b64(handle),
		},
	})
	return body
}

// Finding 23: the app's re-auth binds a passkey login to the account it
// holds (?expect_email= on begin). A passkey of another account is refused
// and signs nothing in; the right account, or an unbound login, signs in.
func TestPasskeyLogin_ExpectEmailBindsTheAccount(t *testing.T) {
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

	emails := []string{"a@passkey-expect.test", "b@passkey-expect.test"}
	cleanup := func() { pool.Exec(ctx, `DELETE FROM users WHERE email = ANY($1)`, emails) }
	cleanup()
	t.Cleanup(cleanup)
	var userA, userB int
	for i, p := range []*int{&userA, &userB} {
		if err := pool.QueryRow(ctx, `INSERT INTO users (email, email_verified) VALUES ($1, true) RETURNING id`, emails[i]).Scan(p); err != nil {
			t.Fatal(err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkB := &softPasskey{key: key, credID: []byte("passkey-expect-cred-b"), userID: userB}
	if err := service.CreatePasskey(ctx, pool, userB, pkB.credID, pkB.cose(), "none", "internal", "test", 0, make([]byte, 16), false, false); err != nil {
		t.Fatal(err)
	}

	const rpID, origin = "localhost", "https://localhost"
	wa, err := webauthn.New(&webauthn.Config{RPID: rpID, RPDisplayName: "Schautrack", RPOrigins: []string{origin}})
	if err != nil {
		t.Fatal(err)
	}
	store := session.NewStore(pool)
	settings := database.NewSettingsCache(pool)
	h := &PasskeyHandler{Pool: pool, WebAuthn: wa, SessionStore: store}
	r := chi.NewRouter()
	r.Use(session.Middleware(store))
	r.Use(middleware.AttachUser(pool))
	r.Post("/passkeys/login/begin", h.LoginBegin)
	r.Post("/passkeys/login/finish", h.LoginFinish)
	r.Get("/api/me", Me(pool, "", settings, &config.Config{}))
	srv := httptest.NewServer(r)
	defer srv.Close()

	// login runs begin (with expect, if any) and finish with B's passkey on
	// a fresh client, and reports finish's answer and who /api/me says.
	login := func(t *testing.T, expect string) (int, string, string) {
		t.Helper()
		c := newClient(t)
		path := "/passkeys/login/begin"
		if expect != "" {
			path += "?" + url.Values{"expect_email": {expect}}.Encode()
		}
		resp, err := c.Post(srv.URL+path, "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		var opts struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		err = json.NewDecoder(resp.Body).Decode(&opts)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || opts.PublicKey.Challenge == "" {
			t.Fatalf("begin = %d, %v", resp.StatusCode, err)
		}
		resp, err = c.Post(srv.URL+"/passkeys/login/finish", "application/json",
			bytes.NewReader(pkB.assert(t, opts.PublicKey.Challenge, rpID, origin)))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		me, err := c.Get(srv.URL + "/api/me")
		if err != nil {
			t.Fatal(err)
		}
		meBody, _ := io.ReadAll(me.Body)
		me.Body.Close()
		who := ""
		if me.StatusCode == 200 {
			who = string(meBody)
		}
		return resp.StatusCode, strings.TrimSpace(string(body)), who
	}

	t.Run("bound to A, B's passkey is refused and nobody is signed in", func(t *testing.T) {
		st, body, who := login(t, strings.ToUpper(emails[0]))
		if st != http.StatusForbidden || !strings.Contains(body, ErrPasskeyAccountMismatch) {
			t.Fatalf("finish = %d %s, want 403 %s", st, body, ErrPasskeyAccountMismatch)
		}
		if who != "" {
			t.Fatalf("signed in after a refused re-auth: %s", who)
		}
	})
	t.Run("bound to B, B's passkey signs B in", func(t *testing.T) {
		st, body, who := login(t, emails[1])
		if st != 200 || !strings.Contains(who, emails[1]) {
			t.Fatalf("finish = %d %s, /api/me = %q; want B signed in", st, body, who)
		}
	})
	t.Run("unbound, any account's passkey signs in (the web's login)", func(t *testing.T) {
		st, body, who := login(t, "")
		if st != 200 || !strings.Contains(who, emails[1]) {
			t.Fatalf("finish = %d %s, /api/me = %q; want B signed in", st, body, who)
		}
	})
	t.Run("a malformed expect_email is refused at begin", func(t *testing.T) {
		resp, err := newClient(t).Post(srv.URL+"/passkeys/login/begin?expect_email=nobody", "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("begin = %d, want 400", resp.StatusCode)
		}
	})
}
