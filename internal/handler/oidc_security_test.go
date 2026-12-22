package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/session"
)

// newOIDCSecurityEnv is the handoff test server (real router wiring, real
// session store, a fake IdP) for the web link and step-up flows.
func newOIDCSecurityEnv(t *testing.T) *handoffEnv {
	t.Helper()
	ctx, pool := inviteTestPool(t)
	cleanup := func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM user_oidc_accounts WHERE provider = 'testidp'`)
		_, _ = pool.Exec(context.Background(), `DELETE FROM users WHERE email LIKE '%@oidc-sec.test'`)
	}
	cleanup()
	t.Cleanup(cleanup)
	idp := newFakeIdP(t)
	return &handoffEnv{t: t, ctx: ctx, pool: pool, idp: idp, srv: newHandoffServer(t, ctx, pool, idp, 1000)}
}

func seedOIDCSecUser(t *testing.T, e *handoffEnv, email string) int {
	t.Helper()
	var id int
	if err := e.pool.QueryRow(e.ctx, `INSERT INTO users (email, password_hash, email_verified) VALUES ($1, 'x', TRUE) RETURNING id`, email).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// passwordSession turns the app client's anonymous session into a password
// sign-in for userID, with or without a recent step-up.
func (a *appClient) passwordSession(userID int, steppedUp bool) {
	a.e.t.Helper()
	patch := map[string]any{"userId": userID, "auth_method": "password"}
	if steppedUp {
		patch["step_up_at"] = time.Now().Unix()
	}
	b, _ := json.Marshal(patch)
	q := `UPDATE "session" SET sess = ((sess::jsonb - 'step_up_at') || $2::jsonb)::json WHERE sid = $1`
	if _, err := a.e.pool.Exec(a.e.ctx, q, a.sid(), string(b)); err != nil {
		a.e.t.Fatal(err)
	}
}

func (a *appClient) postJSON(path, body string, csrf bool) (int, string) {
	a.e.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, a.e.srv.URL+path, bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	if csrf {
		req.Header.Set("X-CSRF-Token", a.csrf)
	}
	resp, err := a.c.Do(req)
	if err != nil {
		a.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(out))
}

// follow GETs url with the client and returns the final URL it lands on.
func (a *appClient) follow(u string) string {
	a.e.t.Helper()
	resp, err := a.c.Get(u)
	if err != nil {
		a.e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.Request.URL.RequestURI()
}

func (e *handoffEnv) oidcRows(subject string) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(e.ctx, `SELECT COUNT(*) FROM user_oidc_accounts WHERE provider = 'testidp' AND subject = $1`, subject).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// TestOIDCWebLinkRequiresStepUp covers AUTH-1 on the web: linking an SSO
// identity adds a sign-in method, so a stolen session past its step-up
// window must not be able to do it, and a cross-site GET must not start it.
func TestOIDCWebLinkRequiresStepUp(t *testing.T) {
	e := newOIDCSecurityEnv(t)
	uid := seedOIDCSecUser(t, e, "victim@oidc-sec.test")
	attacker := idpIdentity{"sub-attacker", "attacker@oidc-sec.test", true}
	e.idp.as(attacker)

	t.Run("GET /auth/oidc/login while signed in never links", func(t *testing.T) {
		e.t = t
		a := e.app()
		a.passwordSession(uid, false)
		if got := a.follow(e.srv.URL + "/auth/oidc/login"); got != "/account" {
			t.Fatalf("signed-in GET /auth/oidc/login landed on %q, want /account", got)
		}
		if n := e.oidcRows("sub-attacker"); n != 0 {
			t.Fatalf("GET linked an identity (%d rows)", n)
		}
	})

	t.Run("POST /auth/oidc/link without step-up is refused", func(t *testing.T) {
		e.t = t
		a := e.app()
		a.passwordSession(uid, false)
		st, body := a.postJSON("/auth/oidc/link", `{"next":"/account"}`, true)
		if st != http.StatusForbidden || !strings.Contains(body, `"requireStepUp":true`) {
			t.Fatalf("link without step-up = %d %s, want 403 requireStepUp", st, body)
		}
	})

	t.Run("POST /auth/oidc/link without CSRF is refused", func(t *testing.T) {
		e.t = t
		a := e.app()
		a.passwordSession(uid, true)
		if st, body := a.postJSON("/auth/oidc/link", `{}`, false); st != http.StatusForbidden || !strings.Contains(body, "CSRF") {
			t.Fatalf("link without CSRF = %d %s, want 403 CSRF", st, body)
		}
	})

	t.Run("a link whose step-up lapsed before the callback is refused", func(t *testing.T) {
		e.t = t
		a := e.app()
		a.passwordSession(uid, true)
		st, body := a.postJSON("/auth/oidc/link", `{"next":"/account"}`, true)
		if st != http.StatusOK {
			t.Fatalf("link init = %d %s", st, body)
		}
		var res struct{ URL string }
		_ = json.Unmarshal([]byte(body), &res)
		if _, err := e.pool.Exec(e.ctx, `UPDATE "session" SET sess = (sess::jsonb - 'step_up_at')::json WHERE sid = $1`, a.sid()); err != nil {
			t.Fatal(err)
		}
		if got := a.follow(res.URL); got != "/account?error=oidc_link_failed" {
			t.Fatalf("callback landed on %q, want /account?error=oidc_link_failed", got)
		}
		if n := e.oidcRows("sub-attacker"); n != 0 {
			t.Fatalf("identity linked without a live step-up (%d rows)", n)
		}
	})

	t.Run("an elevated session links", func(t *testing.T) {
		e.t = t
		a := e.app()
		a.passwordSession(uid, true)
		st, body := a.postJSON("/auth/oidc/link", `{"next":"/account"}`, true)
		var res struct{ URL string }
		if err := json.Unmarshal([]byte(body), &res); st != http.StatusOK || err != nil || res.URL == "" {
			t.Fatalf("link init = %d %s", st, body)
		}
		if got := a.follow(res.URL); got != "/account?success=oidc_linked" {
			t.Fatalf("callback landed on %q, want /account?success=oidc_linked", got)
		}
		var owner int
		if err := e.pool.QueryRow(e.ctx, `SELECT user_id FROM user_oidc_accounts WHERE provider = 'testidp' AND subject = 'sub-attacker'`).Scan(&owner); err != nil || owner != uid {
			t.Fatalf("owner = %d (%v), want %d", owner, err, uid)
		}
	})
}

// TestOIDCStepUpRequiresFreshAuthentication covers AUTH-8: an OIDC step-up
// must make the IdP authenticate again (max_age=0, prompt=login) and must
// prove it did (auth_time after the step-up began). A live IdP session that
// answers silently must not elevate.
func TestOIDCStepUpRequiresFreshAuthentication(t *testing.T) {
	e := newOIDCSecurityEnv(t)
	uid := seedOIDCSecUser(t, e, "stepper@oidc-sec.test")
	if _, err := e.pool.Exec(e.ctx, `INSERT INTO user_oidc_accounts (user_id, provider, subject, email) VALUES ($1, 'testidp', 'sub-stepper', 'stepper@oidc-sec.test')`, uid); err != nil {
		t.Fatal(err)
	}
	e.idp.as(idpIdentity{"sub-stepper", "stepper@oidc-sec.test", true})

	cases := []struct {
		name     string
		authTime int64
		wantURL  string
		wantUp   bool
	}{
		{"auth_time before the step-up began", time.Now().Add(-time.Hour).Unix(), "/settings?error=oidc_reauth_required", false},
		{"no auth_time", -1, "/settings?error=oidc_reauth_required", false},
		{"fresh auth_time", 0, "/settings?success=stepped_up", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e.t = t
			e.idp.mu.Lock()
			e.idp.authTime = tc.authTime
			e.idp.mu.Unlock()
			a := e.app()
			a.passwordSession(uid, false)
			if got := a.follow(e.srv.URL + "/auth/oidc/step-up?next=/settings"); got != tc.wantURL {
				t.Fatalf("step-up landed on %q, want %q", got, tc.wantURL)
			}
			e.idp.mu.Lock()
			q := e.idp.lastAuthorize
			e.idp.mu.Unlock()
			if q.Get("max_age") != "0" || q.Get("prompt") != "login" || !strings.Contains(q.Get("claims"), "auth_time") {
				t.Errorf("authorize query = %v, want max_age=0, prompt=login and an auth_time claims request", q)
			}
			st, _ := a.get("/probe/step-up")
			if up := st == http.StatusOK; up != tc.wantUp {
				t.Fatalf("stepped up = %v, want %v", up, tc.wantUp)
			}
		})
	}

	t.Run("app step-up with a stale auth_time mints nothing", func(t *testing.T) {
		e.t = t
		e.idp.mu.Lock()
		e.idp.authTime = time.Now().Add(-time.Hour).Unix()
		e.idp.mu.Unlock()
		t.Cleanup(func() { e.idp.mu.Lock(); e.idp.authTime = 0; e.idp.mu.Unlock() })
		before := e.codeCount()
		loc := e.start(idpIdentity{"sub-stepper", "stepper@oidc-sec.test", true}, "step-up", testAppPkg, rfcChallenge)
		if want := errorRedirect("oidc_reauth_required"); loc != want {
			t.Fatalf("Location = %q, want %q", loc, want)
		}
		if e.codeCount() != before {
			t.Fatal("a step-up code was minted without a fresh sign-in")
		}
	})
}

// TestOIDCAppLinkRequiresStepUp covers AUTH-1 for the app handoff: a link
// code redeemed on a session past its step-up window asks for step-up and is
// not spent, so the app can step up and retry with it.
func TestOIDCAppLinkRequiresStepUp(t *testing.T) {
	e := newOIDCSecurityEnv(t)
	uid := seedOIDCSecUser(t, e, "holder@oidc-sec.test")
	holder := idpIdentity{"sub-holder", "holder@oidc-sec.test", true}
	if _, err := e.pool.Exec(e.ctx, `INSERT INTO user_oidc_accounts (user_id, provider, subject, email) VALUES ($1, 'testidp', 'sub-holder', 'holder@oidc-sec.test')`, uid); err != nil {
		t.Fatal(err)
	}

	app := e.app()
	app.login(holder)
	app.dropStepUp()

	code := e.mint(idpIdentity{"sub-extra", "extra@oidc-sec.test", true}, "link")
	st, body := app.exchange(code, rfcVerifier)
	if st != http.StatusForbidden || !strings.Contains(body, `"requireStepUp":true`) {
		t.Fatalf("link exchange without step-up = %d %s, want 403 requireStepUp", st, body)
	}
	if n := e.oidcRows("sub-extra"); n != 0 {
		t.Fatalf("identity linked without step-up (%d rows)", n)
	}

	if st, body := app.exchange(e.mint(holder, "step-up"), rfcVerifier); st != http.StatusOK {
		t.Fatalf("step-up exchange = %d %s", st, body)
	}
	if st, body := app.exchange(code, rfcVerifier); st != http.StatusOK {
		t.Fatalf("the same link code after step-up = %d %s, want 200 (not burned by the refusal)", st, body)
	}
	if n := e.oidcRows("sub-extra"); n != 1 {
		t.Fatalf("identity not linked after step-up (%d rows)", n)
	}
}

// oidcLoginHandler is an OIDCHandler on a fresh schema for handleLogin tests.
func oidcLoginHandler(t *testing.T, adminEmail string) (*OIDCHandler, context.Context, *pgxpool.Pool) {
	t.Helper()
	ctx, pool := inviteTestPool(t)
	cleanup := func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM user_oidc_accounts WHERE provider = 'sec-idp'`)
		_, _ = pool.Exec(context.Background(), `DELETE FROM users WHERE email LIKE '%@oidc-login.test'`)
	}
	cleanup()
	t.Cleanup(cleanup)
	cfg := &config.Config{EnableRegistration: "open", AdminEmail: adminEmail}
	return &OIDCHandler{Pool: pool, Cfg: cfg, Settings: database.NewSettingsCache(pool), SessionStore: session.NewStore(pool)}, ctx, pool
}

func oidcLogin(h *OIDCHandler, sub, email string, verified bool) string {
	r := reqWith(http.MethodGet, "/auth/oidc/callback", newTestSession(), nil)
	w := httptest.NewRecorder()
	h.handleLogin(w, r, session.GetSession(r), "sec-idp", sub, email, verified)
	return w.Header().Get("Location")
}

func userIDByEmail(t *testing.T, ctx context.Context, pool *pgxpool.Pool, email string) int {
	t.Helper()
	var id int
	_ = pool.QueryRow(ctx, `SELECT id FROM users WHERE email = $1`, email).Scan(&id)
	return id
}

// TestOIDCLoginNeverCreatesFromUnverifiedEmail covers AUTH-5 and the SSO
// half of AUTH-2: an IdP identity whose email is unverified creates no
// account (so it cannot squat the address, or the admin address), and the
// real owner's later verified sign-in gets an account of their own.
func TestOIDCLoginNeverCreatesFromUnverifiedEmail(t *testing.T) {
	const victim = "victim@oidc-login.test"
	h, ctx, pool := oidcLoginHandler(t, victim)

	if loc := oidcLogin(h, "attacker-sub", victim, false); loc != "/login?error=email_unverified" {
		t.Fatalf("unverified sign-in → %q, want /login?error=email_unverified", loc)
	}
	if id := userIDByEmail(t, ctx, pool, victim); id != 0 {
		t.Fatalf("an account (id %d) was created from an unverified IdP email", id)
	}

	if loc := oidcLogin(h, "victim-sub", victim, true); loc != "/dashboard" {
		t.Fatalf("verified sign-in → %q, want /dashboard", loc)
	}
	var owner int
	if err := pool.QueryRow(ctx, `SELECT user_id FROM user_oidc_accounts WHERE provider = 'sec-idp' AND subject = 'attacker-sub'`).Scan(&owner); err == nil {
		t.Fatalf("attacker-sub is linked to account %d", owner)
	}
	u, err := middleware.GetUserByID(ctx, pool, userIDByEmail(t, ctx, pool, victim))
	if err != nil {
		t.Fatal(err)
	}
	if !u.EmailVerified || !middleware.IsAdmin(u, victim) {
		t.Fatalf("an account created from a verified IdP email: email_verified=%v admin=%v, want both true", u.EmailVerified, middleware.IsAdmin(u, victim))
	}
	var proven bool
	if err := pool.QueryRow(ctx, `SELECT email_proven FROM users WHERE id = $1`, u.ID).Scan(&proven); err != nil || !proven {
		t.Fatalf("email_proven = %v (%v), want true for an IdP-verified creation", proven, err)
	}
}

// TestOIDCLoginAutoLinksOnlyProvenAccounts covers AUTH-10 and the auto-link
// half of AUTH-5: a verified SSO sign-in joins an existing account only when
// that account has proven its address and has no identity from this provider.
func TestOIDCLoginAutoLinksOnlyProvenAccounts(t *testing.T) {
	h, ctx, pool := oidcLoginHandler(t, "")
	seed := func(email string, proven bool) int {
		t.Helper()
		var id int
		if err := pool.QueryRow(ctx, `INSERT INTO users (email, password_hash, email_verified, email_proven) VALUES ($1, 'x', TRUE, $2) RETURNING id`,
			email, proven).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}

	// A sign-up without SMTP is marked verified with no proof.
	unproven := seed("unproven@oidc-login.test", false)
	if loc := oidcLogin(h, "victim-sub", "unproven@oidc-login.test", true); loc != "/login?error=account_exists" {
		t.Fatalf("sign-in for an unproven account → %q, want /login?error=account_exists", loc)
	}
	var n int
	_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM user_oidc_accounts WHERE user_id = $1`, unproven).Scan(&n)
	if n != 0 {
		t.Fatalf("identity auto-linked into an account that never proved its address (%d rows)", n)
	}

	// Proven: auto-link works.
	proven := seed("proven@oidc-login.test", true)
	if loc := oidcLogin(h, "proven-sub", "proven@oidc-login.test", true); loc != "/dashboard" {
		t.Fatalf("sign-in for a proven account → %q, want /dashboard", loc)
	}
	_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM user_oidc_accounts WHERE user_id = $1 AND subject = 'proven-sub'`, proven).Scan(&n)
	if n != 1 {
		t.Fatalf("proven account not auto-linked (%d rows)", n)
	}

	// A second subject from the same provider never joins it silently.
	if loc := oidcLogin(h, "other-sub", "proven@oidc-login.test", true); loc != "/login?error=account_exists" {
		t.Fatalf("second subject → %q, want /login?error=account_exists", loc)
	}
	_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM user_oidc_accounts WHERE subject = 'other-sub'`).Scan(&n)
	if n != 0 {
		t.Fatalf("a second subject was linked into the account (%d rows)", n)
	}
}

// TestUnverifiedAccountIsNotAdmin covers AUTH-2 end to end through
// GetUserByID: an account holding ADMIN_EMAIL is admin only once its email
// is verified.
func TestUnverifiedAccountIsNotAdmin(t *testing.T) {
	const admin = "admin@oidc-login.test"
	_, ctx, pool := oidcLoginHandler(t, admin)
	var id int
	if err := pool.QueryRow(ctx, `INSERT INTO users (email, email_verified) VALUES ($1, FALSE) RETURNING id`, admin).Scan(&id); err != nil {
		t.Fatal(err)
	}
	for _, verified := range []bool{false, true} {
		if _, err := pool.Exec(ctx, `UPDATE users SET email_verified = $2 WHERE id = $1`, id, verified); err != nil {
			t.Fatal(err)
		}
		u, err := middleware.GetUserByID(ctx, pool, id)
		if err != nil {
			t.Fatal(err)
		}
		if got := middleware.IsAdmin(u, admin); got != verified {
			t.Errorf("email_verified=%v: IsAdmin = %v, want %v", verified, got, verified)
		}
	}
	// A legacy NULL must load (as unverified), not fail and sign the user out.
	if _, err := pool.Exec(ctx, `UPDATE users SET email_verified = NULL WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if u, err := middleware.GetUserByID(ctx, pool, id); err != nil || middleware.IsAdmin(u, admin) {
		t.Errorf("email_verified NULL: err=%v admin=%v, want a loaded non-admin user", err, u != nil && middleware.IsAdmin(u, admin))
	}
}

// TestEmailedCodesProveTheAddress: entering a code that was mailed to the
// account's address marks it proven, which is what lets a later SSO sign-in
// auto-link (TestOIDCLoginAutoLinksOnlyProvenAccounts). Without SMTP there is
// no such code, so a sign-up there is never proven.
func TestEmailedCodesProveTheAddress(t *testing.T) {
	_, ctx, pool := oidcLoginHandler(t, "")
	ah := &AuthHandler{Pool: pool}
	proven := func(id int) bool {
		t.Helper()
		var p bool
		if err := pool.QueryRow(ctx, `SELECT email_proven FROM users WHERE id = $1`, id).Scan(&p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	newUser := func(email string) int {
		t.Helper()
		var id int
		if err := pool.QueryRow(ctx, `INSERT INTO users (email, password_hash, email_verified) VALUES ($1, 'x', FALSE) RETURNING id`, email).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}

	verify := newUser("verify@oidc-login.test")
	code, err := issueVerificationCode(ctx, pool, verify)
	if err != nil {
		t.Fatal(err)
	}
	if proven(verify) {
		t.Fatal("precondition: a new account is not proven")
	}
	if msg, _ := ah.consumeVerificationCode(ctx, verify, code); msg != "" {
		t.Fatalf("verification refused: %s", msg)
	}
	if !proven(verify) {
		t.Error("a registration code did not mark the address proven")
	}

	change := newUser("change@oidc-login.test")
	if _, err := pool.Exec(ctx, `INSERT INTO email_verification_tokens (user_id, token, expires_at, new_email) VALUES ($1, '864201', NOW() + interval '30 min', 'changed@oidc-login.test')`, change); err != nil {
		t.Fatal(err)
	}
	if _, msg, _ := ah.consumeEmailChangeCode(ctx, change, "864201"); msg != "" {
		t.Fatalf("email change refused: %s", msg)
	}
	if !proven(change) {
		t.Error("an email-change code did not mark the new address proven")
	}

	// Password reset and 2FA reset codes go to users.email as well.
	resetToken := func(id int) int {
		t.Helper()
		var tok int
		if err := pool.QueryRow(ctx, `INSERT INTO password_reset_tokens (user_id, token, expires_at) VALUES ($1, $2, NOW() + interval '15 min') RETURNING id`,
			id, fmt.Sprintf("%06d", 300000+id%600000)).Scan(&tok); err != nil {
			t.Fatal(err)
		}
		return tok
	}
	twofa := newUser("twofa@oidc-login.test")
	if err := ah.disable2FAWithResetCode(ctx, twofa, resetToken(twofa)); err != nil {
		t.Fatal(err)
	}
	if !proven(twofa) {
		t.Error("a 2FA reset code did not mark the address proven")
	}

	reset := newUser("reset@oidc-login.test")
	tok := resetToken(reset)
	body := `{"password":"a-new-password-123","confirm_password":"a-new-password-123"}`
	r, _ := newRequestWithSessionData("/api/auth/reset-password", body, map[string]any{
		"resetEmail": "reset@oidc-login.test", "resetCodeVerified": true, "resetUserId": reset, "resetTokenId": tok,
	})
	w := httptest.NewRecorder()
	ah.ResetPassword(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("reset-password = %d %s", w.Code, w.Body.String())
	}
	if !proven(reset) {
		t.Error("a password reset code did not mark the address proven")
	}
}
