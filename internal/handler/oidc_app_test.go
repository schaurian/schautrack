package handler

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/service"
	"schautrack/internal/session"
)

// The OIDC app handoff (oidc_app.go). The unit tests pin the start
// parameters; TestOIDCAppHandoff drives the whole thing over real HTTP:
// a browser client runs Login → fake IdP → Callback, and a separate app
// client (its own cookie jar, as on a phone) redeems the code.

const (
	testAppPkg      = "to.schauer.schautrack.staging"
	testAppPkgDebug = "to.schauer.schautrack.staging.debug"
	// RFC 7636 appendix B.
	rfcVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	rfcChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	// The app's state (finding 22): 16 random bytes, base64url.
	testAppState = "q9Xb2Ww1kZt0cP3m8LrN4A"
)

func appTestCfg() *config.Config {
	return &config.Config{AndroidPackageName: testAppPkg + ", " + testAppPkgDebug}
}

func appLoginQuery(mod func(url.Values)) string {
	q := url.Values{
		"client":                {"android"},
		"purpose":               {"login"},
		"code_challenge":        {rfcChallenge},
		"code_challenge_method": {"S256"},
		"redirect_uri":          {testAppPkg + ":/oidc-done"},
		"state":                 {testAppState},
	}
	if mod != nil {
		mod(q)
	}
	return "/auth/oidc/login?" + q.Encode()
}

// Test 4 (and M-B4-5): the only redirect target is <configured pkg>:/oidc-done,
// matched exactly; every other start parameter is validated too ("wrong
// client" at the start of the flow).
func TestOIDCAppLogin_RejectsBadParameters(t *testing.T) {
	tests := []struct {
		name string
		mod  func(url.Values)
	}{
		{"foreign scheme", func(q url.Values) { q.Set("redirect_uri", "evil:/oidc-done") }},
		{"https redirect", func(q url.Values) { q.Set("redirect_uri", "https://evil.example/oidc-done") }},
		{"other path", func(q url.Values) { q.Set("redirect_uri", testAppPkg+":/other") }},
		{"path suffix", func(q url.Values) { q.Set("redirect_uri", testAppPkg+":/oidc-done/x") }},
		{"query on redirect", func(q url.Values) { q.Set("redirect_uri", testAppPkg+":/oidc-done?x=1") }},
		{"package prefix", func(q url.Values) { q.Set("redirect_uri", "to.schauer.schautrack.stag:/oidc-done") }},
		{"missing redirect", func(q url.Values) { q.Del("redirect_uri") }},
		{"unknown client", func(q url.Values) { q.Set("client", "ios") }},
		{"empty client", func(q url.Values) { q.Set("client", "") }},
		{"unknown purpose", func(q url.Values) { q.Set("purpose", "admin") }},
		{"missing purpose", func(q url.Values) { q.Del("purpose") }},
		{"plain method", func(q url.Values) { q.Set("code_challenge_method", "plain") }},
		{"short challenge", func(q url.Values) { q.Set("code_challenge", "abc") }},
		{"challenge with padding", func(q url.Values) { q.Set("code_challenge", rfcChallenge[:42]+"=") }},
		{"missing challenge", func(q url.Values) { q.Del("code_challenge") }},
		// Finding 22: the app's state is required and has a fixed shape.
		{"missing state", func(q url.Values) { q.Del("state") }},
		{"short state", func(q url.Values) { q.Set("state", "abc") }},
		{"state with a space", func(q url.Values) { q.Set("state", "q9Xb2Ww1kZt0cP3m 8LrN4A") }},
		{"overlong state", func(q url.Values) { q.Set("state", strings.Repeat("a", 129)) }},
		// Finding 23: expect_email binds a login only.
		{"expect_email on step-up", func(q url.Values) { q.Set("purpose", "step-up"); q.Set("expect_email", "a@b.test") }},
		{"expect_email on link", func(q url.Values) { q.Set("purpose", "link"); q.Set("expect_email", "a@b.test") }},
		{"expect_email not an email", func(q url.Values) { q.Set("expect_email", "nobody") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &OIDCHandler{oauth2Config: testOAuthConfig(), Cfg: appTestCfg()}
			sess := newTestSession()
			w := httptest.NewRecorder()
			h.Login(w, reqWith(http.MethodGet, appLoginQuery(tt.mod), sess, nil))
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (Location %q)", w.Code, w.Header().Get("Location"))
			}
			if sess.GetString("oidc_state") != "" || sess.GetString(oidcAppSessionKey) != "" {
				t.Errorf("a rejected start must not store any OIDC state: %v", sess.Data)
			}
		})
	}
}

func TestOIDCAppLogin_ValidStartStoresAppState(t *testing.T) {
	for _, pkg := range []string{testAppPkg, testAppPkgDebug} {
		for _, purpose := range []string{"login", "step-up", "link"} {
			h := &OIDCHandler{oauth2Config: testOAuthConfig(), Cfg: appTestCfg()}
			sess := newTestSession()
			w := httptest.NewRecorder()
			// A logged-in browser session must not turn an app login into
			// the web's link flow.
			h.Login(w, reqWith(http.MethodGet, appLoginQuery(func(q url.Values) {
				q.Set("redirect_uri", pkg+":/oidc-done")
				q.Set("purpose", purpose)
			}), sess, testUser()))
			if w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), testAuthURL) {
				t.Fatalf("%s/%s: status %d Location %q, want 302 to the IdP", pkg, purpose, w.Code, w.Header().Get("Location"))
			}
			app := loadOIDCAppState(sess)
			if app == nil || app.Package != pkg || app.Purpose != purpose || app.Challenge != rfcChallenge || app.State != testAppState {
				t.Fatalf("%s/%s: stored app state = %+v", pkg, purpose, app)
			}
			if got := sess.GetString("oidc_intent"); got != "app" {
				t.Errorf("oidc_intent = %q, want app", got)
			}
		}
	}
}

// An abandoned app start must never turn the next web sign-in (or web
// step-up) in the same browser into an app-code redirect.
func TestOIDCAppLogin_WebFlowsClearAbandonedAppState(t *testing.T) {
	for _, web := range []string{"login", "step-up"} {
		h := &OIDCHandler{oauth2Config: testOAuthConfig(), Cfg: appTestCfg()}
		sess := newTestSession()
		h.Login(httptest.NewRecorder(), reqWith(http.MethodGet, appLoginQuery(nil), sess, nil))
		if loadOIDCAppState(sess) == nil {
			t.Fatal("precondition: app start stored no state")
		}
		if web == "login" {
			h.Login(httptest.NewRecorder(), reqWith(http.MethodGet, "/auth/oidc/login", sess, nil))
		} else {
			h.StepUpInit(httptest.NewRecorder(), reqWith(http.MethodGet, "/auth/oidc/step-up", sess, testUser()))
		}
		if v := sess.Get(oidcAppSessionKey); v != nil {
			t.Errorf("web %s left the app state behind: %v", web, v)
		}
	}
}

// --- full handoff over HTTP -------------------------------------------------

type idpIdentity struct {
	sub      string
	email    string
	verified bool
}

// fakeIdP is a minimal OpenID provider: discovery, an authorize endpoint
// that approves at once, a token endpoint issuing RS256 ID tokens, and JWKS.
type fakeIdP struct {
	srv  *httptest.Server
	key  *rsa.PrivateKey
	mu   sync.Mutex
	next idpIdentity
	// codes maps an authorization code to the nonce and PKCE challenge it
	// was issued for.
	codes map[string]fakeIdPCode
	// authTime is the auth_time claim: 0 means "now" (a fresh sign-in, as
	// an IdP that approves at once would report), -1 leaves it out.
	authTime int64
	// lastAuthorize is the query of the most recent /authorize request.
	lastAuthorize url.Values
}

type fakeIdPCode struct{ nonce, challenge string }

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: key, codes: map[string]fakeIdPCode{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		JSON(w, 200, map[string]any{
			"issuer":                                f.srv.URL,
			"authorization_endpoint":                f.srv.URL + "/authorize",
			"token_endpoint":                        f.srv.URL + "/token",
			"jwks_uri":                              f.srv.URL + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		// Strict PKCE, as a provider that requires it: no S256 challenge, no code.
		if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
			http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"error": {"invalid_request"}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
			return
		}
		code, _ := generateRandomString(16)
		f.mu.Lock()
		f.codes[code] = fakeIdPCode{nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
		f.lastAuthorize = q
		f.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		issued, ok := f.codes[r.Form.Get("code")]
		delete(f.codes, r.Form.Get("code"))
		id := f.next
		authTime := f.authTime
		f.mu.Unlock()
		if !ok || !service.VerifyPKCES256(r.Form.Get("code_verifier"), issued.challenge) {
			JSON(w, 400, map[string]any{"error": "invalid_grant"})
			return
		}
		claims := map[string]any{
			"iss": f.srv.URL, "aud": "test-client", "sub": id.sub, "nonce": issued.nonce,
			"email": id.email, "email_verified": id.verified,
			"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
		}
		switch {
		case authTime == 0:
			claims["auth_time"] = time.Now().Unix()
		case authTime > 0:
			claims["auth_time"] = authTime
		}
		JSON(w, 200, map[string]any{
			"access_token": "at", "token_type": "Bearer", "expires_in": 300,
			"id_token": f.sign(claims),
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		JSON(w, 200, map[string]any{"keys": []map[string]any{{
			"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(f.key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(f.key.E)).Bytes()),
		}}})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIdP) sign(claims map[string]any) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	signing := enc(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"}) + "." + enc(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (f *fakeIdP) as(id idpIdentity) {
	f.mu.Lock()
	f.next = id
	f.mu.Unlock()
}

type handoffEnv struct {
	t    *testing.T
	ctx  context.Context
	pool *pgxpool.Pool
	idp  *fakeIdP
	srv  *httptest.Server
}

// newHandoffServer serves the routes the handoff touches, wired as main.go
// wires them: session + AttachUser outside, MountAPIRoutes inside /api.
func newHandoffServer(t *testing.T, ctx context.Context, pool *pgxpool.Pool, idp *fakeIdP, limit int) *httptest.Server {
	t.Helper()
	var router http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { router.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)

	settings := database.NewSettingsCache(pool)
	store := session.NewStore(pool)
	cfg := &config.Config{
		BaseURL:            srv.URL,
		AndroidPackageName: testAppPkg + "," + testAppPkgDebug,
		OIDC:               &config.OIDCConfig{Issuer: idp.srv.URL, ClientID: "test-client", ClientSecret: "s", Slug: "testidp"},
	}
	h, err := NewOIDCHandler(ctx, pool, cfg, settings, store)
	if err != nil || h == nil {
		t.Fatalf("NewOIDCHandler: %v", err)
	}

	r := chi.NewRouter()
	r.Use(session.Middleware(store))
	r.Use(middleware.AttachUser(pool))
	r.Route("/api", func(r chi.Router) {
		r.Get("/csrf", CsrfToken)
		r.Get("/me", Me(pool, "", settings, cfg))
		h.MountAPIRoutes(r, middleware.NewRateLimiter(limit, time.Hour, false), middleware.NewRateLimiter(1000, time.Hour, false))
	})
	r.Get("/auth/oidc/login", h.Login)
	r.Get("/auth/oidc/callback", h.Callback)
	// The web link and step-up routes, gated as in main.go.
	r.With(middleware.RequireLogin, middleware.RequireLocalAuth, middleware.RequireStepUp(pool), session.CsrfProtection).Post("/auth/oidc/link", h.LinkInit)
	r.With(middleware.RequireLogin).Get("/auth/oidc/step-up", h.StepUpInit)
	r.Get(OIDCAppConfirmPath, h.AppConfirmPage)
	r.Post(OIDCAppConfirmPath, h.AppConfirm)
	r.With(middleware.RequireLogin, middleware.RequireStepUp(pool)).Get("/probe/step-up",
		func(w http.ResponseWriter, r *http.Request) { OkJSON(w) })
	router = r
	return srv
}

// newClient is a cookie-holding client that stops at the redirect to the
// app's private-use scheme, as the browser hands that one to the OS.
func newClient(t *testing.T) *http.Client {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar, Timeout: 20 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			return http.ErrUseLastResponse
		}
		return nil
	}}
}

// begin runs the browser half up to where the server stops: the confirm page
// (login, link) or the redirect to the app (step-up, refusals).
func (e *handoffEnv) begin(c *http.Client, id idpIdentity, purpose, pkg, challenge string, mods ...func(url.Values)) (*http.Response, string) {
	e.t.Helper()
	e.idp.as(id)
	resp, err := c.Get(e.srv.URL + appLoginQuery(func(q url.Values) {
		q.Set("purpose", purpose)
		q.Set("redirect_uri", pkg+":/oidc-done")
		q.Set("code_challenge", challenge)
		for _, m := range mods {
			m(q)
		}
	}))
	if err != nil {
		e.t.Fatalf("browser flow: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

var confirmTokenRe = regexp.MustCompile(`name="token" value="([^"]+)"`)

// confirmToken pulls the form token out of a confirm page.
func confirmToken(t *testing.T, page string) string {
	t.Helper()
	m := confirmTokenRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no confirm form in page: %.300s", page)
	}
	return m[1]
}

// confirm posts the confirm form as the browser c.
func (e *handoffEnv) confirm(c *http.Client, token, action string) *http.Response {
	e.t.Helper()
	resp, err := c.PostForm(e.srv.URL+OIDCAppConfirmPath, url.Values{"token": {token}, "action": {action}})
	if err != nil {
		e.t.Fatalf("confirm: %v", err)
	}
	resp.Body.Close()
	return resp
}

// start runs the browser half, pressing Continue when the confirm page
// shows, and returns the Location the browser was sent to.
func (e *handoffEnv) start(id idpIdentity, purpose, pkg, challenge string, mods ...func(url.Values)) string {
	e.t.Helper()
	c := newClient(e.t)
	resp, body := e.begin(c, id, purpose, pkg, challenge, mods...)
	if resp.StatusCode == http.StatusOK && resp.Request.URL.Path == OIDCAppConfirmPath {
		resp = e.confirm(c, confirmToken(e.t, body), "continue")
	}
	if resp.StatusCode != http.StatusFound {
		e.t.Fatalf("browser flow ended in %d at %s, want a 302 to the app", resp.StatusCode, resp.Request.URL)
	}
	return resp.Header.Get("Location")
}

func (e *handoffEnv) codeCount() int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(e.ctx, `SELECT COUNT(*) FROM oidc_app_codes`).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// mint runs the browser half and returns the code delivered to the app.
func (e *handoffEnv) mint(id idpIdentity, purpose string) string {
	e.t.Helper()
	return codeFrom(e.t, e.start(id, purpose, testAppPkg, rfcChallenge), testAppPkg)
}

// codeFrom reads the code out of a redirect to pkg, which must echo the
// app's state (finding 22).
func codeFrom(t *testing.T, loc, pkg string) string {
	t.Helper()
	prefix := pkg + ":/oidc-done?"
	if !strings.HasPrefix(loc, prefix) {
		t.Fatalf("callback Location = %q, want %s…", loc, prefix)
	}
	q, err := url.ParseQuery(strings.TrimPrefix(loc, prefix))
	if err != nil || q.Get("code") == "" {
		t.Fatalf("callback Location = %q has no code", loc)
	}
	if q.Get("state") != testAppState {
		t.Fatalf("callback Location = %q, want state=%s echoed", loc, testAppState)
	}
	return q.Get("code")
}

// errorRedirect is the Location of an error redirect to the app.
func errorRedirect(key string) string {
	return testAppPkg + ":/oidc-done?" + url.Values{"error": {key}, "state": {testAppState}}.Encode()
}

type appClient struct {
	e    *handoffEnv
	c    *http.Client
	csrf string
}

func (e *handoffEnv) app() *appClient {
	a := &appClient{e: e, c: newClient(e.t)}
	resp, err := a.c.Get(e.srv.URL + "/api/csrf")
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct{ Token string }
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || body.Token == "" {
		e.t.Fatalf("csrf: %v %+v", err, body)
	}
	a.csrf = body.Token
	return a
}

func (a *appClient) exchange(code, verifier string) (int, string) {
	a.e.t.Helper()
	return a.exchangeState(code, verifier, testAppState)
}

func (a *appClient) exchangeState(code, verifier, state string) (int, string) {
	a.e.t.Helper()
	b, _ := json.Marshal(map[string]string{"code": code, "code_verifier": verifier, "state": state})
	req, _ := http.NewRequest(http.MethodPost, a.e.srv.URL+"/api/auth/oidc/exchange", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", a.csrf)
	resp, err := a.c.Do(req)
	if err != nil {
		a.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(out))
}

func (a *appClient) get(path string) (int, string) {
	a.e.t.Helper()
	resp, err := a.c.Get(a.e.srv.URL + path)
	if err != nil {
		a.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

// login signs the app client in through the handoff itself.
func (a *appClient) login(id idpIdentity) {
	a.e.t.Helper()
	if st, body := a.exchange(a.e.mint(id, "login"), rfcVerifier); st != 200 {
		a.e.t.Fatalf("login exchange = %d %s", st, body)
	}
	// Regenerate rotated the session; the CSRF token is carried over.
}

// sid is the app client's current session cookie.
func (a *appClient) sid() string {
	a.e.t.Helper()
	u, _ := url.Parse(a.e.srv.URL)
	for _, c := range a.c.Jar.Cookies(u) {
		if c.Name == session.CookieName {
			return c.Value
		}
	}
	a.e.t.Fatal("app client has no session cookie")
	return ""
}

// dropStepUp removes the step-up that signing in grants (SetUserID marks
// it), so a step-up test starts from a session that genuinely lacks one.
func (a *appClient) dropStepUp() {
	a.e.t.Helper()
	if _, err := a.e.pool.Exec(a.e.ctx,
		`UPDATE "session" SET sess = (sess::jsonb - 'step_up_at')::json WHERE sid = $1`, a.sid()); err != nil {
		a.e.t.Fatal(err)
	}
	if st, _ := a.get("/probe/step-up"); st != http.StatusForbidden {
		a.e.t.Fatalf("precondition: step-up probe = %d after dropping step-up, want 403", st)
	}
}

func codeHash(t *testing.T, code string) []byte {
	raw, err := base64.RawURLEncoding.DecodeString(code)
	if err != nil {
		t.Fatalf("code %q is not base64url: %v", code, err)
	}
	sum := sha256.Sum256(raw)
	return sum[:]
}

const invalidCodeBody = `{"error":"invalid_code","ok":false}`

func TestOIDCAppHandoff(t *testing.T) {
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

	emails := []string{"a@oidc-app.test", "b@oidc-app.test"}
	cleanup := func() {
		pool.Exec(ctx, `DELETE FROM users WHERE email = ANY($1)`, emails)
		pool.Exec(ctx, `DELETE FROM user_oidc_accounts WHERE provider = 'testidp'`)
	}
	cleanup()
	t.Cleanup(cleanup)
	ids := map[string]int{}
	for _, em := range emails {
		var id int
		if err := pool.QueryRow(ctx, `INSERT INTO users (email, email_verified) VALUES ($1, true) RETURNING id`, em).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids[em] = id
	}
	userA, userB := ids[emails[0]], ids[emails[1]]
	if _, err := pool.Exec(ctx, `INSERT INTO user_oidc_accounts (user_id, provider, subject, email) VALUES
		($1, 'testidp', 'sub-a', $2), ($3, 'testidp', 'sub-b', $4)`, userA, emails[0], userB, emails[1]); err != nil {
		t.Fatal(err)
	}
	idA := idpIdentity{"sub-a", emails[0], true}
	idB := idpIdentity{"sub-b", emails[1], true}
	idNew := idpIdentity{"sub-new", "new@idp.example", true}

	idp := newFakeIdP(t)
	e := &handoffEnv{t: t, ctx: ctx, pool: pool, idp: idp, srv: newHandoffServer(t, ctx, pool, idp, 1000)}

	// Test 5: the right verifier signs the APP's session in; /api/me answers.
	t.Run("login exchange signs the app session in", func(t *testing.T) {
		e.t = t
		loc := e.start(idA, "login", testAppPkgDebug, rfcChallenge)
		code := codeFrom(t, loc, testAppPkgDebug)
		if len(code) != 43 {
			t.Fatalf("Location = %q, want a 43-char code", loc)
		}
		app := e.app()
		if st, _ := app.get("/api/me"); st != http.StatusUnauthorized {
			t.Fatalf("precondition: /api/me = %d before the exchange", st)
		}
		if st, body := app.exchange(code, rfcVerifier); st != 200 || body != `{"ok":true}` {
			t.Fatalf("exchange = %d %s, want 200 {\"ok\":true}", st, body)
		}
		st, body := app.get("/api/me")
		if st != 200 || !strings.Contains(body, emails[0]) {
			t.Fatalf("/api/me after exchange = %d %s, want 200 as %s", st, body, emails[0])
		}
	})

	// Test 6: single use.
	t.Run("replayed code is rejected", func(t *testing.T) {
		e.t = t
		code := e.mint(idA, "login")
		if st, body := e.app().exchange(code, rfcVerifier); st != 200 {
			t.Fatalf("first exchange = %d %s", st, body)
		}
		app := e.app()
		if st, body := app.exchange(code, rfcVerifier); st != 400 || body != invalidCodeBody {
			t.Fatalf("replay = %d %s, want 400 %s", st, body, invalidCodeBody)
		}
		if st, _ := app.get("/api/me"); st != http.StatusUnauthorized {
			t.Fatalf("replaying client is signed in (/api/me = %d)", st)
		}
	})

	// Test 7: 60 s, measured by the database.
	t.Run("code expires after 60 seconds", func(t *testing.T) {
		e.t = t
		code := e.mint(idA, "login")
		var secs float64
		if err := pool.QueryRow(ctx, `SELECT EXTRACT(EPOCH FROM expires_at - NOW()) FROM oidc_app_codes WHERE code_hash = $1`,
			codeHash(t, code)).Scan(&secs); err != nil {
			t.Fatal(err)
		}
		if secs > 60 || secs < 45 {
			t.Fatalf("code lifetime = %.1fs, want 60s", secs)
		}
		if _, err := pool.Exec(ctx, `UPDATE oidc_app_codes SET expires_at = NOW() - interval '1 second' WHERE code_hash = $1`,
			codeHash(t, code)); err != nil {
			t.Fatal(err)
		}
		if st, body := e.app().exchange(code, rfcVerifier); st != 400 || body != invalidCodeBody {
			t.Fatalf("expired code = %d %s, want 400 %s", st, body, invalidCodeBody)
		}
	})

	// Test 8: a wrong verifier fails AND burns the code.
	t.Run("wrong verifier fails and consumes the code", func(t *testing.T) {
		e.t = t
		code := e.mint(idA, "login")
		app := e.app()
		wrong := strings.Repeat("x", 43)
		if st, body := app.exchange(code, wrong); st != 400 || body != invalidCodeBody {
			t.Fatalf("wrong verifier = %d %s, want 400 %s", st, body, invalidCodeBody)
		}
		if st, body := app.exchange(code, rfcVerifier); st != 400 || body != invalidCodeBody {
			t.Fatalf("retry with the right verifier = %d %s, want 400 (code consumed)", st, body)
		}
		if st, _ := app.get("/api/me"); st != http.StatusUnauthorized {
			t.Fatalf("client is signed in after a failed exchange (/api/me = %d)", st)
		}
	})

	t.Run("unknown and malformed codes get the same answer", func(t *testing.T) {
		e.t = t
		app := e.app()
		for _, code := range []string{base64.RawURLEncoding.EncodeToString(make([]byte, 32)), "short", ""} {
			if st, body := app.exchange(code, rfcVerifier); st != 400 || body != invalidCodeBody {
				t.Errorf("code %q = %d %s, want 400 %s", code, st, body, invalidCodeBody)
			}
		}
	})

	// The PKCE binding: a code minted for one challenge is useless with the
	// verifier of another (an interceptor's own).
	t.Run("code is bound to its challenge", func(t *testing.T) {
		e.t = t
		other := "otherverifier-otherverifier-otherverifier-0"
		sum := sha256.Sum256([]byte(other))
		loc := e.start(idA, "login", testAppPkg, base64.RawURLEncoding.EncodeToString(sum[:]))
		code := codeFrom(t, loc, testAppPkg)
		if st, body := e.app().exchange(code, rfcVerifier); st != 400 || body != invalidCodeBody {
			t.Fatalf("exchange with another challenge's verifier = %d %s, want 400", st, body)
		}
	})

	// Finding 22: a code is bound to the app's state. Presented with another
	// state (a forged or crossed redirect), it is refused and burned.
	t.Run("code is bound to the app's state", func(t *testing.T) {
		e.t = t
		for _, st := range []string{"", "r9Xb2Ww1kZt0cP3m8LrN4A", testAppState + "x"} {
			code := e.mint(idA, "login")
			app := e.app()
			if status, body := app.exchangeState(code, rfcVerifier, st); status != 400 || body != invalidCodeBody {
				t.Fatalf("exchange with state %q = %d %s, want 400 %s", st, status, body, invalidCodeBody)
			}
			if status, body := app.exchange(code, rfcVerifier); status != 400 || body != invalidCodeBody {
				t.Fatalf("the right state after a wrong one = %d %s, want 400 (burned)", status, body)
			}
			if status, _ := app.get("/api/me"); status != http.StatusUnauthorized {
				t.Fatalf("signed in after a wrong state (/api/me = %d)", status)
			}
		}
	})

	// Finding 23: a re-auth login bound to A (expect_email) never mints a
	// code for B; bound to A, A still signs in.
	t.Run("re-auth login bound to an account refuses another account", func(t *testing.T) {
		e.t = t
		before := e.codeCount()
		loc := e.start(idB, "login", testAppPkg, rfcChallenge, func(q url.Values) { q.Set("expect_email", strings.ToUpper(emails[0])) })
		if want := errorRedirect("oidc_account_mismatch"); loc != want {
			t.Fatalf("Location = %q, want %q", loc, want)
		}
		if e.codeCount() != before {
			t.Fatal("a code was minted for the other account")
		}
		code := codeFrom(t, e.start(idA, "login", testAppPkg, rfcChallenge, func(q url.Values) { q.Set("expect_email", " "+emails[0]+" ") }), testAppPkg)
		app := e.app()
		if st, body := app.exchange(code, rfcVerifier); st != 200 {
			t.Fatalf("bound re-auth as the right account = %d %s", st, body)
		}
		if st, body := app.get("/api/me"); st != 200 || !strings.Contains(body, emails[0]) {
			t.Fatalf("/api/me = %d %s, want %s", st, body, emails[0])
		}
	})

	// Test 9 (wrong user): a step-up code proves A's identity; it must not
	// elevate B's session.
	t.Run("step-up code for A does not elevate B", func(t *testing.T) {
		e.t = t
		appB := e.app()
		appB.login(idB)
		appB.dropStepUp()
		if st, body := appB.exchange(e.mint(idA, "step-up"), rfcVerifier); st != 400 || body != invalidCodeBody {
			t.Fatalf("A's step-up code on B's session = %d %s, want 400 %s", st, body, invalidCodeBody)
		}
		if st, _ := appB.get("/probe/step-up"); st != http.StatusForbidden {
			t.Fatalf("B is stepped up after A's code (probe = %d)", st)
		}
		// Control: B's own step-up code elevates B.
		if st, body := appB.exchange(e.mint(idB, "step-up"), rfcVerifier); st != 200 {
			t.Fatalf("B's own step-up code = %d %s, want 200", st, body)
		}
		if st, _ := appB.get("/probe/step-up"); st != http.StatusOK {
			t.Fatalf("B not stepped up after its own code (probe = %d)", st)
		}
	})

	t.Run("step-up code without a session is rejected", func(t *testing.T) {
		e.t = t
		if st, body := e.app().exchange(e.mint(idA, "step-up"), rfcVerifier); st != 400 || body != invalidCodeBody {
			t.Fatalf("step-up without session = %d %s, want 400", st, body)
		}
	})

	t.Run("step-up for an unlinked identity is refused at the callback", func(t *testing.T) {
		e.t = t
		loc := e.start(idNew, "step-up", testAppPkg, rfcChallenge)
		if want := errorRedirect("oidc_step_up_mismatch"); loc != want {
			t.Fatalf("Location = %q, want %q", loc, want)
		}
	})

	// Test 9b: link.
	t.Run("link code needs a session", func(t *testing.T) {
		e.t = t
		if st, body := e.app().exchange(e.mint(idNew, "link"), rfcVerifier); st != 400 || body != invalidCodeBody {
			t.Fatalf("link without session = %d %s, want 400", st, body)
		}
		var n int
		pool.QueryRow(ctx, `SELECT COUNT(*) FROM user_oidc_accounts WHERE provider = 'testidp' AND subject = 'sub-new'`).Scan(&n)
		if n != 0 {
			t.Fatalf("identity linked without a session (%d rows)", n)
		}
	})

	t.Run("link code links the identity to the session user", func(t *testing.T) {
		e.t = t
		appA := e.app()
		appA.login(idA)
		if st, body := appA.exchange(e.mint(idNew, "link"), rfcVerifier); st != 200 {
			t.Fatalf("link = %d %s, want 200", st, body)
		}
		var owner int
		if err := pool.QueryRow(ctx, `SELECT user_id FROM user_oidc_accounts WHERE provider = 'testidp' AND subject = 'sub-new'`).Scan(&owner); err != nil || owner != userA {
			t.Fatalf("sub-new owner = %d (%v), want A (%d)", owner, err, userA)
		}
	})

	t.Run("link of an identity linked to someone else is refused", func(t *testing.T) {
		e.t = t
		appA := e.app()
		appA.login(idA)
		st, body := appA.exchange(e.mint(idB, "link"), rfcVerifier)
		if st != 400 || body != `{"error":"oidc_already_linked","ok":false}` {
			t.Fatalf("link of B's identity on A = %d %s, want 400 oidc_already_linked", st, body)
		}
		var owner int
		if err := pool.QueryRow(ctx, `SELECT user_id FROM user_oidc_accounts WHERE provider = 'testidp' AND subject = 'sub-b'`).Scan(&owner); err != nil || owner != userB {
			t.Fatalf("sub-b owner = %d (%v), want B (%d) unchanged", owner, err, userB)
		}
	})

	t.Run("link of an unverified email is refused at the callback", func(t *testing.T) {
		e.t = t
		loc := e.start(idpIdentity{"sub-unverified", "u@idp.example", false}, "link", testAppPkg, rfcChallenge)
		if want := errorRedirect("oidc_email_unverified"); loc != want {
			t.Fatalf("Location = %q, want %q", loc, want)
		}
	})

	// Adversary B4-1: an app that opens the start URL itself must not get a
	// code from a silent IdP session. Login and link stop at the confirm page.
	for _, purpose := range []string{"login", "link"} {
		t.Run(purpose+" mints nothing until the user presses Continue", func(t *testing.T) {
			e.t = t
			before := e.codeCount()
			c := newClient(t)
			resp, page := e.begin(c, idA, purpose, testAppPkg, rfcChallenge)
			if resp.StatusCode != http.StatusOK || resp.Request.URL.Path != OIDCAppConfirmPath {
				t.Fatalf("flow ended in %d at %s (Location %q), want the confirm page", resp.StatusCode, resp.Request.URL, resp.Header.Get("Location"))
			}
			if !strings.Contains(page, emails[0]) || !strings.Contains(page, "Continue") {
				t.Fatalf("confirm page does not name the account: %.400s", page)
			}
			if n := e.codeCount(); n != before {
				t.Fatalf("%d code(s) minted before Continue", n-before)
			}
			loc := e.confirm(c, confirmToken(t, page), "continue").Header.Get("Location")
			if !strings.HasPrefix(loc, testAppPkg+":/oidc-done?code=") || e.codeCount() != before+1 {
				t.Fatalf("after Continue: Location %q, codes %d (want one more than %d)", loc, e.codeCount(), before)
			}
		})
	}

	t.Run("Cancel answers access_denied and mints nothing", func(t *testing.T) {
		e.t = t
		before := e.codeCount()
		c := newClient(t)
		_, page := e.begin(c, idA, "login", testAppPkg, rfcChallenge)
		resp := e.confirm(c, confirmToken(t, page), "cancel")
		if want := errorRedirect("access_denied"); resp.Header.Get("Location") != want {
			t.Fatalf("Cancel: %d Location %q, want %q", resp.StatusCode, resp.Header.Get("Location"), want)
		}
		if e.codeCount() != before {
			t.Fatal("Cancel minted a code")
		}
	})

	t.Run("a forged, foreign or replayed confirm mints nothing", func(t *testing.T) {
		e.t = t
		before := e.codeCount()
		c := newClient(t)
		_, page := e.begin(c, idA, "login", testAppPkg, rfcChallenge)
		token := confirmToken(t, page)
		// Another browser (no pending flow) posting the right token.
		if resp := e.confirm(newClient(t), token, "continue"); resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
			t.Fatalf("foreign browser: %d Location %q, want 400", resp.StatusCode, resp.Header.Get("Location"))
		}
		// The right browser with a wrong token burns the pending flow.
		if resp := e.confirm(c, strings.Repeat("A", len(token)), "continue"); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("wrong token: %d, want 403", resp.StatusCode)
		}
		if resp := e.confirm(c, token, "continue"); resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
			t.Fatalf("replay after a failed confirm: %d Location %q, want 400", resp.StatusCode, resp.Header.Get("Location"))
		}
		if e.codeCount() != before {
			t.Fatalf("%d code(s) minted", e.codeCount()-before)
		}
	})

	t.Run("step-up needs no confirm", func(t *testing.T) {
		e.t = t
		resp, _ := e.begin(newClient(t), idA, "step-up", testAppPkg, rfcChallenge)
		if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), testAppPkg+":/oidc-done?code=") {
			t.Fatalf("step-up: %d Location %q, want a 302 with a code", resp.StatusCode, resp.Header.Get("Location"))
		}
	})

	// Adversary B4-2/3 (X1, X3): a login exchange is a fresh sign-in — a new
	// session id, and no pre-auth counters carried into it.
	t.Run("login exchange rotates the session and drops pre-auth counters", func(t *testing.T) {
		e.t = t
		app := e.app()
		oldSid := app.sid()
		if _, err := pool.Exec(ctx, `UPDATE "session" SET sess = (sess::jsonb || '{"loginFailedAttempts":4,"login2faFailures":2,"pendingUserId":`+
			`999,"step_up_failures":3}'::jsonb)::json WHERE sid = $1`, oldSid); err != nil {
			t.Fatal(err)
		}
		if st, body := app.exchange(e.mint(idA, "login"), rfcVerifier); st != 200 {
			t.Fatalf("exchange = %d %s", st, body)
		}
		newSid := app.sid()
		if newSid == oldSid {
			t.Fatal("session id was not regenerated on app login")
		}
		var sess string
		if err := pool.QueryRow(ctx, `SELECT sess::text FROM "session" WHERE sid = $1`, newSid).Scan(&sess); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"loginFailedAttempts", "login2faFailures", "pendingUserId", "step_up_failures"} {
			if strings.Contains(sess, `"`+k+`"`) {
				t.Errorf("new session still carries %s: %s", k, sess)
			}
		}
	})

	// The browser that ran the app flow is never signed in itself.
	t.Run("the browser session stays anonymous", func(t *testing.T) {
		e.t = t
		e.idp.as(idA)
		browser := newClient(t)
		resp, err := browser.Get(e.srv.URL + appLoginQuery(nil))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		resp, err = browser.Get(e.srv.URL + "/api/me")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("browser /api/me = %d after an app flow, want 401", resp.StatusCode)
		}
	})

	// Test 10: the exchange sits behind the login rate limiter.
	t.Run("exchange is rate limited", func(t *testing.T) {
		e.t = t
		limited := &handoffEnv{t: t, ctx: ctx, pool: pool, idp: idp, srv: newHandoffServer(t, ctx, pool, idp, 3)}
		app := limited.app()
		for i := 0; i < 3; i++ {
			if st, _ := app.exchange("nope", rfcVerifier); st != 400 {
				t.Fatalf("attempt %d = %d, want 400", i+1, st)
			}
		}
		if st, body := app.exchange("nope", rfcVerifier); st != http.StatusTooManyRequests {
			t.Fatalf("attempt 4 = %d %s, want 429", st, body)
		}
	})

	t.Run("exchange requires the CSRF token", func(t *testing.T) {
		e.t = t
		app := e.app()
		app.csrf = strings.Repeat("0", len(app.csrf))
		if st, _ := app.exchange(e.mint(idA, "login"), rfcVerifier); st != http.StatusForbidden {
			t.Fatalf("exchange without a valid CSRF token = %d, want 403", st)
		}
	})
}
