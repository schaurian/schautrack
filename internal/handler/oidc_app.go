package handler

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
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
//     &redirect_uri=<applicationId>:/oidc-done
//     (also served at /api/auth/oidc/login).
//  2. The IdP round-trip runs in the browser exactly as for the web, with the
//     usual state and nonce in the browser's session.
//  3. For login and link, the callback first shows a confirm page
//     (oidc_app_confirm.go): the user must tap Continue before anything is
//     minted, so an app that starts this flow on its own cannot ride a
//     silent IdP session (RFC 8252 §8.6). Step-up skips it (its code only
//     elevates a session already signed in as the same account).
//  4. The callback does NOT sign the browser in. It mints a one-time code
//     (60 s, single use, bound to the challenge) and redirects to
//     <applicationId>:/oidc-done?code=<code>, or ?error=<web error key>.
//  5. The app posts {code, code_verifier} to POST /api/auth/oidc/exchange on
//     its own session (CSRF-protected, login rate limiter). By purpose, that
//     signs the session in, marks step-up for the same user, or links the
//     IdP identity to the session's user.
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
}

func loadOIDCAppState(sess *session.Session) *oidcAppState {
	raw := sess.GetString(oidcAppSessionKey)
	if raw == "" {
		return nil
	}
	var st oidcAppState
	if err := json.Unmarshal([]byte(raw), &st); err != nil || st.Package == "" {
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
	stJSON, err := json.Marshal(oidcAppState{Package: pkg, Challenge: challenge, Purpose: purpose})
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
	sess.Set(oidcAppSessionKey, string(stJSON))

	http.Redirect(w, r, h.oauth2Config.AuthCodeURL(state, oidc.Nonce(nonce)), http.StatusFound)
}

// appRedirect sends the browser to the app. The Location is built from the
// configured package stored at start, never from request input.
func (h *OIDCHandler) appRedirect(w http.ResponseWriter, _ *http.Request, app *oidcAppState, params url.Values) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", app.Package+oidcAppRedirectPath+"?"+params.Encode())
	w.WriteHeader(http.StatusFound)
}

// handleAppCallback finishes the IdP round-trip of an app flow: it resolves
// what the code will grant, mints it, and hands it to the app. The browser
// session is never signed in.
func (h *OIDCHandler) handleAppCallback(w http.ResponseWriter, r *http.Request, app *oidcAppState, provider, subject, email string, emailVerified bool) {
	ctx := r.Context()
	var userID *int
	var identity *service.OIDCAppIdentity

	switch app.Purpose {
	case service.OIDCAppPurposeLogin:
		// Exactly the web's account rules: auto-link on a verified email,
		// auto-create only under open registration, never under
		// OIDC_REQUIRE_INVITE.
		id, errCode := h.resolveLoginUser(r, provider, subject, email, emailVerified)
		if errCode != "" {
			h.appRedirect(w, r, app, url.Values{"error": {errCode}})
			return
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

	code, err := service.CreateOIDCAppCode(ctx, h.Pool, userID, identity, app.Challenge, app.Purpose)
	if err != nil {
		slog.Error("OIDC app code mint failed", "error", err)
		h.appRedirect(w, r, app, url.Values{"error": {"internal"}})
		return
	}
	h.appRedirect(w, r, app, url.Values{"code": {code}})
}

// Exchange handles POST /api/auth/oidc/exchange {code, code_verifier}.
//
// The code is consumed BEFORE the verifier is checked, so any attempt —
// including one with a wrong verifier — burns it. Every code failure answers
// the same 400 {ok:false, error:"invalid_code"}.
func (h *OIDCHandler) Exchange(w http.ResponseWriter, r *http.Request) {
	invalid := func() {
		JSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": errInvalidOIDCAppCode})
	}

	var body struct {
		Code     string `json:"code"`
		Verifier string `json:"code_verifier"`
	}
	if err := ReadJSONLimit(w, r, &body, 4<<10); err != nil || body.Code == "" {
		invalid()
		return
	}

	ctx := r.Context()
	c, err := service.ConsumeOIDCAppCode(ctx, h.Pool, body.Code)
	if err != nil {
		slog.Error("OIDC app code redeem failed", "error", err)
		invalid()
		return
	}
	if c == nil || !service.VerifyPKCES256(body.Verifier, c.Challenge) {
		invalid()
		return
	}

	sess := session.GetSession(r)
	user := middleware.GetCurrentUser(r)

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
		if user == nil || c.Identity == nil {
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
// /auth/oidc/login for app clients.
func (h *OIDCHandler) MountAPIRoutes(r chi.Router, loginLimiter *middleware.RateLimiter) {
	r.Get("/auth/oidc/login", h.Login)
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
