// Command mock-oidc is a stub OpenID provider for end-to-end tests ONLY. It is
// never built into the server image and must never face the internet: it
// approves every authorization request at once, as whichever identity was
// last set through its control endpoint.
//
//	go run ./cmd/mock-oidc -addr 127.0.0.1:9400 -issuer http://localhost:9400
//
// Endpoints: OpenID discovery, /authorize (redirects straight back with a
// code and the caller's state), /token (RS256 ID token carrying the nonce),
// /jwks, and POST /control/identity {"sub","email","email_verified"} to pick
// who the next sign-in is. The Android SsoFlow e2e drives the app's SSO
// sign-in and link against it (android/CLAUDE.md, "e2e").
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type identity struct {
	Sub           string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
}

type provider struct {
	issuer   string
	clientID string
	// redirectPrefix is the only place /authorize sends a browser back to
	// (the server's callback), as a real provider allows only registered URIs.
	redirectPrefix string
	key            *rsa.PrivateKey

	mu    sync.Mutex
	next  identity
	codes map[string]grant
}

// grant is what an authorization code was issued for.
type grant struct {
	nonce string
	who   identity
	until time.Time
}

func randomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (p *provider) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                p.issuer,
		"authorization_endpoint":                p.issuer + "/authorize",
		"token_endpoint":                        p.issuer + "/token",
		"jwks_uri":                              p.issuer + "/jwks",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported":                      []string{"openid", "email", "profile"},
	})
}

func (p *provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	redirect, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || !strings.HasPrefix(q.Get("redirect_uri"), p.redirectPrefix) || q.Get("client_id") != p.clientID || q.Get("response_type") != "code" {
		http.Error(w, "bad authorization request", http.StatusBadRequest)
		return
	}
	code := randomString(24)
	p.mu.Lock()
	p.codes[code] = grant{nonce: q.Get("nonce"), who: p.next, until: time.Now().Add(time.Minute)}
	p.mu.Unlock()
	back := redirect.Query()
	back.Set("code", code)
	back.Set("state", q.Get("state"))
	redirect.RawQuery = back.Encode()
	// The target was checked against redirectPrefix above.
	http.Redirect(w, r, redirect.String(), http.StatusFound) //nolint:gosec // G710: redirect_uri must start with the registered prefix

}

func (p *provider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	code := r.PostForm.Get("code")
	p.mu.Lock()
	g, ok := p.codes[code]
	delete(p.codes, code)
	p.mu.Unlock()
	if !ok || time.Now().After(g.until) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	now := time.Now()
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": randomString(24),
		"token_type":   "Bearer",
		"expires_in":   300,
		"id_token": p.sign(map[string]any{
			"iss": p.issuer, "aud": p.clientID, "sub": g.who.Sub, "nonce": g.nonce,
			"email": g.who.Email, "email_verified": g.who.EmailVerified,
			// It approves at once, so every sign-in is a fresh one: auth_time
			// is now, which satisfies the server's step-up check.
			"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "auth_time": now.Unix(),
		}),
	})
}

func (p *provider) sign(claims map[string]any) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	signing := enc(map[string]string{"alg": "RS256", "kid": "mock", "typ": "JWT"}) + "." + enc(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (p *provider) jwks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "kid": "mock", "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(p.key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.key.E)).Bytes()),
	}}})
}

func (p *provider) setIdentity(w http.ResponseWriter, r *http.Request) {
	var id identity
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&id); err != nil || id.Sub == "" {
		http.Error(w, "want {sub, email, email_verified}", http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	p.next = id
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, id)
}

func main() {
	addr := flag.String("addr", "127.0.0.1:9400", "listen address")
	issuer := flag.String("issuer", "http://localhost:9400", "issuer URL, exactly as the server and the browser reach it")
	clientID := flag.String("client-id", "schautrack-e2e", "the only client_id accepted")
	redirectPrefix := flag.String("redirect-prefix", "http://localhost:3000/auth/oidc/callback", "the only redirect_uri accepted (prefix)")
	flag.Parse()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	p := &provider{
		issuer: *issuer, clientID: *clientID, redirectPrefix: *redirectPrefix, key: key, codes: map[string]grant{},
		next: identity{Sub: "e2e-user", Email: "e2e-sso@test.local", EmailVerified: true},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("POST /token", p.token)
	mux.HandleFunc("GET /jwks", p.jwks)
	mux.HandleFunc("POST /control/identity", p.setIdentity)
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("mock-oidc: issuer %s on %s (e2e only)", *issuer, *addr)
	log.Fatal(srv.ListenAndServe())
}
