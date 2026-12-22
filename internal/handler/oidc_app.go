package handler

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/middleware"
	"schautrack/internal/service"
	"schautrack/internal/session"
)

// OIDC app handoff (native Android sign-in, step-up and SSO linking).
//
//  1. The app opens a Custom Tab at
//     GET /auth/oidc/login?client=android&purpose=login|step-up|link
//     &code_challenge=<S256>&code_challenge_method=S256
//     &redirect_uri=<applicationId>:/oidc-done&state=<random>
//     [&expect_email=<email>]  (also served at /api/auth/oidc/login).
//  2. The IdP round-trip runs in the browser exactly as for the web, with the
//     usual state and nonce in the browser's session.
//  3. For login and link, the callback first shows a confirm page
//     (oidc_app_confirm.go): the user must tap Continue before anything is
//     minted, so an app that starts this flow on its own cannot ride a
//     silent IdP session (RFC 8252 §8.6). Step-up skips it (its code only
//     elevates a session already signed in as the same account).
//  4. The callback does NOT sign the browser in. It mints a one-time code
//     (60 s, single use, bound to the challenge and the app's state) and
//     redirects to <applicationId>:/oidc-done?code=<code>&state=<state>, or
//     ?error=<web error key>&state=<state>.
//  5. The app posts {code, code_verifier, state} to
//     POST /api/auth/oidc/exchange on its own session (CSRF-protected, login
//     rate limiter). By purpose, that signs the session in, marks step-up for
//     the same user, or links the IdP identity to the session's user.
//
// The state (RFC 6749 §10.12, RFC 8252 §8.9) is the app's own random value,
// echoed on every redirect. Any app or web page can fire a look-alike
// <applicationId>:/oidc-done intent; without the state the app could not tell
// it from the real one and would spend its pending verifier on it, so a forged
// redirect would cancel the user's sign-in. The app ignores a redirect whose
// state is not the one it sent, and the exchange refuses a code presented
// with any other state than the one it was minted for.
//
// expect_email binds an app LOGIN to one account (the app's re-auth: sign in
// again as the account it already holds). The callback refuses to mint a code
// for any other account, so a re-auth with SSO cannot switch accounts.
//
// RFC 8252 §7.1 private-use scheme with PKCE: an intercepted code is useless
// without the verifier, which never leaves the app.

// oidcAppSessionKey holds the pending app flow in the BROWSER session, as one
// value that every web Login / StepUpInit and every Callback deletes. An
// abandoned app start therefore can never turn a later web sign-in in the same
// browser into an app-code redirect.
const oidcAppSessionKey = "oidc_app"

// oidcAppRedirectPath is the only redirect path the handoff delivers to.
const oidcAppRedirectPath = ":/oidc-done"

// errInvalidOIDCAppCode is the one answer the exchange gives for every code
// problem — unknown, used, expired, wrong verifier, wrong user, malformed —
// so a caller learns nothing about why.
const errInvalidOIDCAppCode = "invalid_code"

type oidcAppState struct {
	Package   string `json:"package"`
	Challenge string `json:"challenge"`
	Purpose   string `json:"purpose"`
	// State is the app's value, echoed on every redirect to it.
	State string `json:"state"`
	// ExpectEmail, for a login, is the only account the code may sign in
	// (lower-cased). Empty means any account.
	ExpectEmail string `json:"expect_email,omitempty"`
}

func loadOIDCAppState(sess *session.Session) *oidcAppState {
	raw := sess.GetString(oidcAppSessionKey)
	if raw == "" {
		return nil
	}
	var st oidcAppState
	if err := json.Unmarshal([]byte(raw), &st); err != nil || st.Package == "" || !service.ValidOIDCAppState(st.State) {
		return nil
	}
	return &st
}

// appPackageForRedirect returns the configured package whose redirect URI is
// exactly redirectURI. Nothing else is accepted: no other path, no query, no
// other scheme, no prefix match.
func (h *OIDCHandler) appPackageForRedirect(redirectURI string) (string, bool) {
	if redirectURI == "" {
		return "", false
	}
	for _, pkg := range androidPackages(h.Cfg) {
		if redirectURI == pkg+oidcAppRedirectPath {
			return pkg, true
		}
	}
	return "", false
}

// appLogin starts an app-initiated flow (Login with a client parameter).
func (h *OIDCHandler) appLogin(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client") != "android" {
		http.Error(w, "Unsupported client.", http.StatusBadRequest)
		return
	}
	purpose := q.Get("purpose")
	if !service.ValidOIDCAppPurpose(purpose) {
		http.Error(w, "Invalid purpose.", http.StatusBadRequest)
		return
	}
	challenge := q.Get("code_challenge")
	if !service.ValidPKCEChallenge(challenge) {
		http.Error(w, "Invalid code_challenge.", http.StatusBadRequest)
		return
	}
	if m := q.Get("code_challenge_method"); m != "" && m != "S256" {
		http.Error(w, "Only S256 is supported.", http.StatusBadRequest)
		return
	}
	pkg, ok := h.appPackageForRedirect(q.Get("redirect_uri"))
	if !ok {
		http.Error(w, "Invalid redirect_uri.", http.StatusBadRequest)
		return
	}
	appState := q.Get("state")
	if !service.ValidOIDCAppState(appState) {
		http.Error(w, "Invalid state.", http.StatusBadRequest)
		return
	}
	expectEmail := strings.ToLower(strings.TrimSpace(q.Get("expect_email")))
	if expectEmail != "" && (purpose != service.OIDCAppPurposeLogin || len(expectEmail) > 254 || !strings.Contains(expectEmail, "@")) {
		http.Error(w, "Invalid expect_email.", http.StatusBadRequest)
		return
	}

	state, err := generateRandomString(32)
	if err != nil {
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	nonce, err := generateRandomString(32)
	if err != nil {
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}
	stJSON, err := json.Marshal(oidcAppState{Package: pkg, Challenge: challenge, Purpose: purpose, State: appState, ExpectEmail: expectEmail})
	if err != nil {
		http.Error(w, "Internal error", http.StatusInternalServerError)
		return
	}

	sess := session.GetSession(r)
	sess.Set("oidc_state", state)
	sess.Set("oidc_nonce", nonce)
	sess.Set("oidc_intent", "app")
	sess.Delete("oidc_step_up_next")
	sess.Delete(oidcAppPendingKey)
	sess.Delete("oidc_link_user")
	sess.Set(oidcAppSessionKey, string(stJSON))

	// A step-up must show a fresh sign-in at the IdP, as on the web.
	if purpose == service.OIDCAppPurposeStepUp {
		sess.Set("oidc_reauth_at", int(time.Now().Unix()))
		http.Redirect(w, r, h.reauthAuthCodeURL(sess, state, nonce), http.StatusFound)
		return
	}
	sess.Delete("oidc_reauth_at")
	http.Redirect(w, r, h.idpAuthURL(sess, state, nonce), http.StatusFound)
}

// appRedirect sends the browser to the app. The Location is built from the
// configured package and the app's state stored at start, never from request
// input. Every redirect, code or error, carries the state.
func (h *OIDCHandler) appRedirect(w http.ResponseWriter, _ *http.Request, app *oidcAppState, params url.Values) {
	params.Set("state", app.State)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", app.Package+oidcAppRedirectPath+"?"+params.Encode())
	w.WriteHeader(http.StatusFound)
}

// handleAppCallback finishes the IdP round-trip of an app flow: it resolves
// what the code will grant, mints it, and hands it to the app. The browser
// session is never signed in.
// appIdentityMayBeAccount reports, without writing anything, whether an IdP
// identity could sign in as the account with expectEmail: it is linked to
// that account already, or it is not linked yet and carries that address.
func (h *OIDCHandler) appIdentityMayBeAccount(ctx context.Context, provider, subject, email, expectEmail string) bool {
	account, err := service.FindOIDCAccount(ctx, h.Pool, provider, subject)
	if err == nil && account != nil {
		var accountEmail string
		if err := h.Pool.QueryRow(ctx, `SELECT LOWER(email) FROM users WHERE id = $1`, account.UserID).Scan(&accountEmail); err != nil {
			return false
		}
		return accountEmail == expectEmail
	}
	return strings.EqualFold(strings.TrimSpace(email), expectEmail)
}

func (h *OIDCHandler) handleAppCallback(w http.ResponseWriter, r *http.Request, app *oidcAppState, provider, subject, email string, emailVerified bool) {
	ctx := r.Context()
	var userID *int
	var identity *service.OIDCAppIdentity

	switch app.Purpose {
	case service.OIDCAppPurposeLogin:
		// Exactly the web's account rules: auto-link on a verified email,
		// auto-create only under open registration, never under
		// OIDC_REQUIRE_INVITE.
		// A re-auth bound to one account is refused BEFORE the account
		// rules run: resolveLoginUser may create an account or link this
		// identity to another one, and a refused re-auth must leave nothing
		// behind. The identity can only resolve to the expected account if
		// it is already linked to it, or if its email is that account's (the
		// auto-link case).
		if app.ExpectEmail != "" && !h.appIdentityMayBeAccount(ctx, provider, subject, email, app.ExpectEmail) {
			slog.Warn("OIDC app re-auth rejected: identity belongs to another account", "provider", provider, "subject", subject)
			h.appRedirect(w, r, app, url.Values{"error": {"oidc_account_mismatch"}})
			return
		}
		id, errCode := h.resolveLoginUser(r, provider, subject, email, emailVerified)
		if errCode != "" {
			h.appRedirect(w, r, app, url.Values{"error": {errCode}})
			return
		}
		// A re-auth signs in again as the account the app holds, and only
		// as that one.
		if app.ExpectEmail != "" {
			var accountEmail string
			if err := h.Pool.QueryRow(ctx, `SELECT LOWER(email) FROM users WHERE id = $1`, id).Scan(&accountEmail); err != nil || accountEmail != app.ExpectEmail {
				slog.Warn("OIDC app re-auth rejected: identity belongs to another account", "provider", provider, "subject", subject)
				h.appRedirect(w, r, app, url.Values{"error": {"oidc_account_mismatch"}})
				return
			}
		}
		userID = &id
	case service.OIDCAppPurposeStepUp:
		// Only an identity already linked to an account can step up — no
		// auto-link, no auto-create. Which account must match the redeeming
		// session is checked at exchange.
		account, err := service.FindOIDCAccount(ctx, h.Pool, provider, subject)
		if err != nil || account == nil {
			slog.Warn("OIDC app step-up rejected: subject not linked", "provider", provider, "subject", subject)
			h.appRedirect(w, r, app, url.Values{"error": {"oidc_step_up_mismatch"}})
			return
		}
		userID = &account.UserID
	case service.OIDCAppPurposeLink:
		// The web link flow's rule: never link an unverified email.
		if email == "" || !emailVerified {
			slog.Warn("OIDC app link rejected: email missing or unverified",
				"provider", provider, "subject", subject, "email", email, "verified", emailVerified)
			h.appRedirect(w, r, app, url.Values{"error": {"oidc_email_unverified"}})
			return
		}
		identity = &service.OIDCAppIdentity{Provider: provider, Subject: subject, Email: email}
	default:
		h.appRedirect(w, r, app, url.Values{"error": {"invalid_state"}})
		return
	}

	code, err := service.CreateOIDCAppCode(ctx, h.Pool, userID, identity, app.Challenge, app.State, app.Purpose)
	if err != nil {
		slog.Error("OIDC app code mint failed", "error", err)
		h.appRedirect(w, r, app, url.Values{"error": {"internal"}})
		return
	}
	h.appRedirect(w, r, app, url.Values{"code": {code}})
}

// Exchange handles POST /api/auth/oidc/exchange {code, code_verifier, state}.
//
// The code is consumed BEFORE the verifier and the state are checked, so any
// attempt — including one with a wrong verifier or state — burns it. Every code failure answers
// the same 400 {ok:false, error:"invalid_code"}.
func (h *OIDCHandler) Exchange(w http.ResponseWriter, r *http.Request) {
	invalid := func() {
		JSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": errInvalidOIDCAppCode})
	}

	var body struct {
		Code     string `json:"code"`
		Verifier string `json:"code_verifier"`
		State    string `json:"state"`
	}
	if err := ReadJSONLimit(w, r, &body, 4<<10); err != nil || body.Code == "" {
		invalid()
		return
	}

	ctx := r.Context()
	sess := session.GetSession(r)
	user := middleware.GetCurrentUser(r)

	// Linking adds a way to sign in, so it needs a recent step-up on the
	// app's session, as the web link does. Ask for it before the code is
	// spent, so the app can step up and retry with the same code.
	purpose, err := service.PeekOIDCAppCodePurpose(ctx, h.Pool, body.Code)
	if err != nil {
		slog.Error("OIDC app code lookup failed", "error", err)
		invalid()
		return
	}
	if purpose == service.OIDCAppPurposeLink && user != nil && !sess.HasRecentStepUp() {
		middleware.RequireStepUp(h.Pool)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(w, r)
		return
	}

	c, err := service.ConsumeOIDCAppCode(ctx, h.Pool, body.Code)
	if err != nil {
		slog.Error("OIDC app code redeem failed", "error", err)
		invalid()
		return
	}
	if c == nil || !service.VerifyPKCES256(body.Verifier, c.Challenge) || !service.OIDCAppStateMatches(body.State, c.State) {
		invalid()
		return
	}

	switch c.Purpose {
	case service.OIDCAppPurposeLogin:
		if c.UserID == nil {
			invalid()
			return
		}
		// As a successful password login: new session id (Regenerate copies
		// the data, so clear the pre-auth counters first), last_login, and
		// SetUserID, which also counts as fresh primary auth.
		for _, k := range []string{"pendingUserId", "login2faFailures", "loginFailedAttempts", "step_up_failures"} {
			sess.Delete(k)
		}
		newSess, err := h.SessionStore.Regenerate(r, sess)
		if err != nil {
			ErrorJSON(w, http.StatusInternalServerError, "Session error.")
			return
		}
		newSess.SetUserID(*c.UserID)
		recordLogin(ctx, h.Pool, *c.UserID)
		newSess.Set("auth_method", "oidc")
		session.SetSession(r, newSess)
		OkJSON(w)

	case service.OIDCAppPurposeStepUp:
		// The code proves the IdP identity of ONE account; it elevates only
		// a session already signed in as that account.
		if user == nil || c.UserID == nil || *c.UserID != user.ID {
			if user != nil {
				service.WriteAudit(ctx, h.Pool, h.Cfg.TrustProxy, &user.ID, service.AuditStepUpFailed, r,
					map[string]any{"reason": "oidc_subject_mismatch", "method": "oidc_app"})
			}
			invalid()
			return
		}
		sess.MarkStepUp()
		sess.Delete("step_up_failures")
		service.WriteAudit(ctx, h.Pool, h.Cfg.TrustProxy, &user.ID, service.AuditStepUpSuccess, r,
			map[string]any{"method": "oidc_app"})
		OkJSON(w)

	case service.OIDCAppPurposeLink:
		if user == nil || c.Identity == nil || !sess.HasRecentStepUp() {
			invalid()
			return
		}
		id := c.Identity
		// The web link flow's rules (handleLink): an identity linked to
		// someone else is refused with the web's error key.
		existing, err := service.FindOIDCAccount(ctx, h.Pool, id.Provider, id.Subject)
		if err == nil && existing != nil && existing.UserID != user.ID {
			ErrorJSON(w, http.StatusBadRequest, "oidc_already_linked")
			return
		}
		if err := service.CreateOIDCAccount(ctx, h.Pool, user.ID, id.Provider, id.Subject, id.Email); err != nil {
			slog.Error("OIDC app link failed", "user_id", user.ID, "error", err)
			ErrorJSON(w, http.StatusBadRequest, "oidc_link_failed")
			return
		}
		service.WriteAudit(ctx, h.Pool, h.Cfg.TrustProxy, &user.ID, service.AuditOIDCLinked, r,
			map[string]any{"provider": id.Provider, "subject": id.Subject, "email": id.Email, "via": "app"})
		OkJSON(w)

	default:
		invalid()
	}
}

// MountAPIRoutes registers the handoff's /api routes on the /api sub-router:
// the exchange, behind the login rate limiter and CSRF like
// POST /api/auth/login, and /api/auth/oidc/login as an alias of
// /auth/oidc/login for app clients, behind the same startLimiter as the web
// route (each start writes a session row).
func (h *OIDCHandler) MountAPIRoutes(r chi.Router, loginLimiter, startLimiter *middleware.RateLimiter) {
	r.With(startLimiter.Middleware).Get("/auth/oidc/login", h.Login)
	r.With(loginLimiter.Middleware, session.CsrfProtection).Post("/auth/oidc/exchange", h.Exchange)
}

// CleanExpiredOIDCAppCodes runs on the periodic cleanup tick.
func CleanExpiredOIDCAppCodes(pool *pgxpool.Pool) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := service.CleanExpiredOIDCAppCodes(ctx, pool); err != nil {
		slogWarn("failed to prune expired OIDC app codes", err)
	}
}
