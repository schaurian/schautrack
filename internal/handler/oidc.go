package handler

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/oauth2"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/service"
	"schautrack/internal/session"
)

type OIDCHandler struct {
	Pool         *pgxpool.Pool
	Cfg          *config.Config
	Settings     *database.SettingsCache
	SessionStore *session.Store
	verifier     *oidc.IDTokenVerifier
	oauth2Config *oauth2.Config
	providerSlug string
}

func NewOIDCHandler(ctx context.Context, pool *pgxpool.Pool, cfg *config.Config, settings *database.SettingsCache, store *session.Store) (*OIDCHandler, error) {
	if cfg.OIDC == nil {
		return nil, nil
	}
	c := cfg.OIDC
	provider, err := oidc.NewProvider(ctx, c.Issuer)
	if err != nil {
		return nil, err
	}
	redirectURL := cfg.OIDCRedirectURL
	if redirectURL == "" && cfg.BaseURL != "" {
		redirectURL = strings.TrimRight(cfg.BaseURL, "/") + "/auth/oidc/callback"
	}
	return &OIDCHandler{
		Pool:         pool,
		Cfg:          cfg,
		Settings:     settings,
		SessionStore: store,
		verifier:     provider.Verifier(&oidc.Config{ClientID: c.ClientID}),
		oauth2Config: &oauth2.Config{
			ClientID:     c.ClientID,
			ClientSecret: c.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  redirectURL,
			Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
		},
		providerSlug: c.Slug,
	}, nil
}

func (h *OIDCHandler) Login(w http.ResponseWriter, r *http.Request) {
	// An app-initiated flow (client=android) is decided by its own query
	// parameters only — never by whether the Custom Tab's browser happens to
	// hold a logged-in web session. See oidc_app.go.
	if r.URL.Query().Has("client") {
		h.appLogin(w, r)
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

	// Signed in already: this GET never links an identity (that is
	// POST /auth/oidc/link, step-up and CSRF gated) and never switches the
	// browser to another account. A top-level GET can be triggered by any
	// site, so it must not do either.
	if middleware.GetCurrentUser(r) != nil {
		http.Redirect(w, r, "/account", http.StatusFound)
		return
	}

	sess := session.GetSession(r)
	sess.Set("oidc_state", state)
	sess.Set("oidc_nonce", nonce)
	sess.Set("oidc_intent", "login")
	sess.Delete("oidc_link_user")
	// A web flow supersedes any abandoned app flow in this browser, so its
	// callback can never turn into an app-code redirect.
	clearOIDCAppState(sess)

	http.Redirect(w, r, h.idpAuthURL(sess, state, nonce), http.StatusFound)
}

// LinkInit handles POST /auth/oidc/link {next}: it starts the IdP round-trip
// that links an SSO identity to the signed-in account and answers
// {ok, url} for the client to navigate to.
//
// Linking adds a way to sign in, so it is gated like every other credential
// change: RequireLogin, RequireLocalAuth, RequireStepUp and CSRF on the route
// (cmd/server/main.go). The state is bound to this session and to this user,
// and the callback checks the step-up again (handleLink).
func (h *OIDCHandler) LinkInit(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	if user == nil {
		ErrorJSON(w, http.StatusUnauthorized, "Not authenticated")
		return
	}
	var body struct {
		Next string `json:"next"`
	}
	if err := ReadOptionalJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}
	state, err := generateRandomString(32)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Internal error")
		return
	}
	nonce, err := generateRandomString(32)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Internal error")
		return
	}

	sess := session.GetSession(r)
	sess.Set("oidc_state", state)
	sess.Set("oidc_nonce", nonce)
	sess.Set("oidc_intent", "link")
	sess.Set("oidc_link_user", user.ID)
	sess.Set("oidc_link_next", safeNextPath(body.Next, "/settings"))
	clearOIDCAppState(sess)

	JSON(w, http.StatusOK, map[string]any{"ok": true, "url": h.idpAuthURL(sess, state, nonce)})
}

// oidcReauthSkew tolerates clock drift between the IdP and this server when
// comparing auth_time with the moment the re-authentication started.
const oidcReauthSkew = 30 * time.Second

// reauthAuthCodeURL is the IdP URL for a step-up: it demands a fresh
// credential (max_age=0, and prompt=login where the provider supports it) and
// asks for the auth_time claim, which the callback checks (freshReauth).
func (h *OIDCHandler) reauthAuthCodeURL(sess *session.Session, state, nonce string) string {
	opts := []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("max_age", "0"),
		// Google requires the claim to be requested explicitly; for other
		// providers max_age alone makes it mandatory (OIDC Core 3.1.2.1).
		oauth2.SetAuthURLParam("claims", `{"id_token":{"auth_time":{"essential":true}}}`),
	}
	// Google documents only none, consent and select_account for prompt,
	// and neither max_age nor reauth requests ("Google does not support
	// Google Account reauth requests"); see #882 before relying on this
	// check with Google.
	if h.providerSlug != "google" {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"))
	}
	return h.idpAuthURL(sess, state, nonce, opts...)
}

// freshReauth reports whether the IdP says the user authenticated after the
// step-up started. A missing auth_time fails closed: max_age was sent, so a
// conforming provider must include it.
func freshReauth(authTime int64, startedAt int) bool {
	if authTime <= 0 || startedAt <= 0 {
		return false
	}
	return !time.Unix(authTime, 0).Add(oidcReauthSkew).Before(time.Unix(int64(startedAt), 0))
}

// safeNextPath returns next if it is a safe same-origin path to redirect the
// user back to, otherwise fallback. It defends against open redirects: values
// browsers normalise into a different origin — protocol-relative ("//host"),
// backslash-obfuscated ("/\host", which browsers treat as "//host") and
// absolute or scheme-bearing URLs — are rejected, as are values containing
// control characters that could split the Location header.
func safeNextPath(next, fallback string) string {
	if next == "" {
		return fallback
	}
	// Browsers treat "\" as "/", so a lone leading "/" followed by "\" becomes
	// protocol-relative. Reject backslashes and header-splitting control chars.
	if strings.ContainsAny(next, "\\\x00\r\n\t") {
		return fallback
	}
	// Must be a rooted path and not protocol-relative ("//host").
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return fallback
	}
	// Final guard: no scheme or host component may survive parsing.
	if u, err := url.Parse(next); err != nil || u.Scheme != "" || u.Host != "" || !strings.HasPrefix(u.Path, "/") {
		return fallback
	}
	return next
}

// StepUpInit handles GET /auth/oidc/step-up — initiates an OIDC redirect
// whose only purpose is to elevate the existing session for sensitive
// auth-method changes. After the IdP returns the user, the callback
// verifies the subject belongs to the current user and marks step-up.
//
// The "next" query param is the path the user was on when the modal
// opened; we redirect them back there after step-up so they can retry
// their action. Restricted to relative paths to prevent open redirect.
func (h *OIDCHandler) StepUpInit(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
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

	next := safeNextPath(r.URL.Query().Get("next"), "/settings")

	sess := session.GetSession(r)
	sess.Set("oidc_state", state)
	sess.Set("oidc_nonce", nonce)
	sess.Set("oidc_intent", "step_up")
	sess.Set("oidc_step_up_next", next)
	sess.Set("oidc_reauth_at", int(time.Now().Unix()))
	sess.Delete("oidc_link_user")
	clearOIDCAppState(sess)

	http.Redirect(w, r, h.reauthAuthCodeURL(sess, state, nonce), http.StatusFound)
}

// oidcPKCEKey is the session key of the PKCE code_verifier (RFC 7636) for the
// IdP round trip in flight.
const oidcPKCEKey = "oidc_pkce_verifier"

// idpAuthURL is the IdP authorize URL for every flow this server starts (web
// login, link, step-up and the app's server-to-IdP leg). It binds the
// authorization code to this session with PKCE S256: the verifier stays in
// the session and only its hash goes to the IdP, so a code intercepted or
// injected elsewhere cannot be redeemed (Callback sends the verifier).
func (h *OIDCHandler) idpAuthURL(sess *session.Session, state, nonce string, extra ...oauth2.AuthCodeOption) string {
	verifier := oauth2.GenerateVerifier()
	sess.Set(oidcPKCEKey, verifier)
	opts := append([]oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}, extra...)
	return h.oauth2Config.AuthCodeURL(state, opts...)
}

func (h *OIDCHandler) Callback(w http.ResponseWriter, r *http.Request) {
	sess := session.GetSession(r)
	savedState := sess.GetString("oidc_state")
	savedNonce := sess.GetString("oidc_nonce")
	intent := sess.GetString("oidc_intent")
	app := loadOIDCAppState(sess)
	reauthAt, _ := sess.GetInt("oidc_reauth_at")
	linkUser, _ := sess.GetInt("oidc_link_user")
	linkNext := safeNextPath(sess.GetString("oidc_link_next"), "/settings")
	verifier := sess.GetString(oidcPKCEKey)

	// Clean up session
	sess.Delete(oidcPKCEKey)
	sess.Delete("oidc_state")
	sess.Delete("oidc_nonce")
	sess.Delete("oidc_intent")
	sess.Delete("oidc_reauth_at")
	sess.Delete("oidc_link_user")
	sess.Delete("oidc_link_next")
	clearOIDCAppState(sess)

	// No verifier means the flow was not started by idpAuthURL in this
	// session; refuse rather than redeem a code without PKCE.
	if r.URL.Query().Get("state") != savedState || savedState == "" || verifier == "" {
		http.Redirect(w, r, "/login?error=invalid_state", http.StatusFound)
		return
	}

	// fail sends an error code back where the flow started: the web login
	// page, or — for an app flow whose state just verified — the app.
	fail := func(code string) {
		if app != nil {
			h.appRedirect(w, r, app, url.Values{"error": {code}})
			return
		}
		http.Redirect(w, r, "/login?error="+code, http.StatusFound)
	}

	token, err := h.oauth2Config.Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		slog.Error("OIDC code exchange failed", "error", err)
		fail("exchange_failed")
		return
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		fail("no_id_token")
		return
	}

	idToken, err := h.verifier.Verify(r.Context(), rawIDToken)
	if err != nil {
		slog.Error("OIDC token verification failed", "error", err)
		fail("verification_failed")
		return
	}

	if idToken.Nonce != savedNonce {
		fail("invalid_nonce")
		return
	}

	var claims struct {
		Email         string  `json:"email"`
		EmailVerified bool    `json:"email_verified"`
		Sub           string  `json:"sub"`
		AuthTime      float64 `json:"auth_time"`
	}
	if err := idToken.Claims(&claims); err != nil {
		fail("invalid_claims")
		return
	}
	claims.Email = strings.ToLower(strings.TrimSpace(claims.Email))
	authTime := int64(claims.AuthTime)

	if app != nil {
		// An app step-up code elevates a session, so it needs the same
		// proof of a fresh sign-in as the web step-up.
		if app.Purpose == service.OIDCAppPurposeStepUp && !freshReauth(authTime, reauthAt) {
			slog.Warn("OIDC app step-up rejected: no fresh authentication at the IdP", "subject", claims.Sub)
			h.appRedirect(w, r, app, url.Values{"error": {"oidc_reauth_required"}})
			return
		}
		h.appCallbackConfirm(w, r, sess, app, h.providerSlug, claims.Sub, claims.Email, claims.EmailVerified)
		return
	}

	if intent == "link" {
		h.handleLink(w, r, sess, linkUser, linkNext, h.providerSlug, claims.Sub, claims.Email, claims.EmailVerified)
		return
	}
	if intent == "step_up" {
		h.handleStepUp(w, r, sess, h.providerSlug, claims.Sub, authTime, reauthAt)
		return
	}

	h.handleLogin(w, r, sess, h.providerSlug, claims.Sub, claims.Email, claims.EmailVerified)
}

// handleStepUp completes an OIDC redirect that was kicked off purely to
// elevate the current session. We require: (a) the user is still logged in
// in this session, and (b) the OIDC subject from the IdP matches one of
// the user's linked OIDC accounts. The latter prevents an attacker who
// has session access from "stepping up" by signing in as a different
// Google account they control.
//
// It also requires (c) proof that the IdP authenticated the user after the
// step-up began (auth_time, requested with max_age=0). Otherwise a live IdP
// session answers silently and step-up passes with no credential entered.
func (h *OIDCHandler) handleStepUp(w http.ResponseWriter, r *http.Request, sess *session.Session, provider, subject string, authTime int64, reauthAt int) {
	user := middleware.GetCurrentUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}

	// Re-validate on use as defence in depth; also normalises an empty value
	// (e.g. a dropped session) to a safe default so the redirect target below
	// is never a bare "?..." relative to the callback path.
	next := safeNextPath(sess.GetString("oidc_step_up_next"), "/settings")
	sess.Delete("oidc_step_up_next")

	account, err := service.FindOIDCAccount(r.Context(), h.Pool, provider, subject)
	if err != nil || account == nil || account.UserID != user.ID {
		slog.Warn("OIDC step-up rejected: subject does not match current user",
			"user_id", user.ID, "provider", provider, "subject", subject)
		service.WriteAudit(r.Context(), h.Pool, h.Cfg.TrustProxy, &user.ID, service.AuditStepUpFailed, r,
			map[string]any{"reason": "oidc_subject_mismatch", "method": "oidc"})
		// next is safeNextPath-validated above (same-origin rooted path).
		// gosec's G710 taint tracking does not recognise that sanitizer; it
		// began reporting these two redirects once the OIDC app handoff
		// stored request-derived values (the PKCE challenge) in the session.
		http.Redirect(w, r, next+"?error=oidc_step_up_mismatch", http.StatusFound) //nolint:gosec // G710: next is safeNextPath-validated
		return
	}

	if !freshReauth(authTime, reauthAt) {
		slog.Warn("OIDC step-up rejected: no fresh authentication at the IdP",
			"user_id", user.ID, "provider", provider, "auth_time", authTime)
		service.WriteAudit(r.Context(), h.Pool, h.Cfg.TrustProxy, &user.ID, service.AuditStepUpFailed, r,
			map[string]any{"reason": "oidc_not_fresh", "method": "oidc"})
		http.Redirect(w, r, next+"?error=oidc_reauth_required", http.StatusFound) //nolint:gosec // G710: next is safeNextPath-validated
		return
	}

	sess.MarkStepUp()
	sess.Delete("step_up_failures")
	http.Redirect(w, r, next+"?success=stepped_up", http.StatusFound) //nolint:gosec // G710: next is safeNextPath-validated
}

func (h *OIDCHandler) handleLogin(w http.ResponseWriter, r *http.Request, sess *session.Session, provider, subject, email string, emailVerified bool) {
	userID, errCode := h.resolveLoginUser(r, provider, subject, email, emailVerified)
	if errCode != "" {
		http.Redirect(w, r, loginErrorPath(errCode), http.StatusFound)
		return
	}
	newSess, _ := h.SessionStore.Regenerate(r, sess)
	session.SetSession(r, newSess)
	newSess.SetUserID(userID)
	recordLogin(r.Context(), h.Pool, userID)
	newSess.Set("auth_method", "oidc")
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

// loginErrorPath is the /login?error= target for a resolveLoginUser error
// code. Each target is a literal, so no request-derived text can reach the
// Location header.
func loginErrorPath(code string) string {
	switch code {
	case "link_failed":
		return "/login?error=link_failed"
	case "registration_disabled":
		return "/login?error=registration_disabled"
	case "no_email":
		return "/login?error=no_email"
	case "invalid_claims":
		return "/login?error=invalid_claims"
	case "create_failed":
		return "/login?error=create_failed"
	case "account_exists":
		return "/login?error=account_exists"
	case "email_unverified":
		return "/login?error=email_unverified"
	default:
		return "/login?error=internal"
	}
}

// resolveLoginUser maps a verified IdP identity to the account it signs in
// as, linking or creating one under today's rules. It returns the user id, or
// the /login?error= code to show. Shared by the web callback and the app
// handoff, so both follow exactly the same account rules.
func (h *OIDCHandler) resolveLoginUser(r *http.Request, provider, subject, email string, emailVerified bool) (int, string) {
	ctx := r.Context()

	// 1. Look up by OIDC account (provider + subject is the canonical identity).
	account, err := service.FindOIDCAccount(ctx, h.Pool, provider, subject)
	if err == nil && account != nil {
		return account.UserID, ""
	}

	// 2. Look up by email → auto-link existing account.
	//
	// SECURITY: only when BOTH sides have proven the address. The IdP must
	// assert email_verified=true, or an attacker registers at the IdP with a
	// victim's address and is linked into the victim's account. And the local
	// account must have proven it too (email_proven: an emailed code was
	// entered, or an IdP verified it at creation), or an attacker
	// pre-registers the victim's address (no SMTP means no proof) and the
	// victim's first SSO sign-in lands in the attacker's account. An account
	// that already has an identity from this provider is never joined by a
	// different subject either. When the address exists but cannot be
	// auto-linked, refuse: the owner signs in and links from settings.
	if email != "" {
		var userID int
		var proven, hasProviderIdentity bool
		err := h.Pool.QueryRow(ctx, `
			SELECT u.id, u.email_proven,
				EXISTS (SELECT 1 FROM user_oidc_accounts o WHERE o.user_id = u.id AND o.provider = $2)
			FROM users u WHERE u.email = $1`, email, provider).Scan(&userID, &proven, &hasProviderIdentity)
		switch {
		case err == nil && emailVerified && proven && !hasProviderIdentity:
			if err := service.CreateOIDCAccount(ctx, h.Pool, userID, provider, subject, email); err != nil {
				slog.Error("OIDC auto-link failed", "email", email, "error", err)
				return 0, "link_failed"
			}
			return userID, ""
		case err == nil:
			slog.Warn("OIDC: not auto-linking to an existing account",
				"provider", provider, "subject", subject, "idp_email_verified", emailVerified,
				"account_email_proven", proven, "account_has_provider_identity", hasProviderIdentity)
			return 0, "account_exists"
		case !errors.Is(err, pgx.ErrNoRows):
			slog.Error("OIDC account lookup failed", "error", err)
			return 0, "internal"
		}
	}

	// 3. Auto-create new user.
	if !h.canAutoCreate(r) {
		return 0, "registration_disabled"
	}

	// A new account is keyed by its email, so the IdP must vouch for it.
	// An unverified address would squat it: the real owner could then never
	// register or sign in with it, and admin rights follow the address.
	if email != "" && !emailVerified {
		slog.Warn("OIDC auto-create refused: email_verified=false",
			"provider", provider, "subject", subject)
		return 0, "email_unverified"
	}

	if email == "" {
		return 0, "no_email"
	}

	// Auto-provisioning is a user-creating write, so it goes through the same
	// gate as credential registration: an IdP that asserts a malformed or
	// absurdly long address must not be able to plant it in users.email.
	//
	// Note this is deliberately below the auto-link lookup above. That lookup
	// is a read against an existing account, and an account created before
	// this validator existed must keep being able to sign in.
	emailClean, verr := validateEmail(email)
	if verr != nil {
		slog.Warn("OIDC auto-create rejected: invalid email from IdP",
			"provider", provider, "subject", subject, "error", verr)
		// Reuse the existing invalid_claims code rather than minting a new
		// one: it already means "the IdP returned invalid information", and
		// it is already translated in every locale.
		return 0, "invalid_claims"
	}
	email = emailClean

	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		return 0, "internal"
	}
	defer tx.Rollback(ctx)

	var userID int
	defaultMacros, _ := json.Marshal(map[string]bool{"calories": true})
	clientTz := middleware.GetClientTimezone(r)
	var tzArg any
	if clientTz != "" {
		tzArg = clientTz
	}
	// Only reached with email_verified=true from the IdP (checked above), so
	// the address is both verified and proven.
	err = tx.QueryRow(ctx,
		`INSERT INTO users (email, email_verified, email_proven, macros_enabled, timezone) VALUES ($1, TRUE, TRUE, $2, $3) RETURNING id`,
		email, defaultMacros, tzArg).Scan(&userID)
	if err != nil {
		slog.Error("OIDC auto-create user failed", "email", email, "error", err)
		return 0, "create_failed"
	}

	_, err = tx.Exec(ctx,
		"INSERT INTO user_oidc_accounts (user_id, provider, subject, email) VALUES ($1, $2, $3, $4)",
		userID, provider, subject, email)
	if err != nil {
		return 0, "create_failed"
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, "create_failed"
	}

	service.WriteAudit(ctx, h.Pool, h.Cfg.TrustProxy, &userID, service.AuditOIDCAutoCreated, r,
		map[string]any{"provider": provider, "subject": subject, "email": email, "email_verified": emailVerified})

	return userID, ""
}

// handleLink finishes POST /auth/oidc/link. linkUser is the account that
// started the flow and next where it returns to (both from the session).
func (h *OIDCHandler) handleLink(w http.ResponseWriter, r *http.Request, sess *session.Session, linkUser int, next, provider, subject, email string, emailVerified bool) {
	user := middleware.GetCurrentUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}

	// The route that starts a link is step-up gated; check again here, so
	// the callback can only finish a link that this same signed-in user
	// began while elevated.
	if linkUser != user.ID || !sess.HasRecentStepUp() {
		slog.Warn("OIDC link rejected: not started by this elevated session",
			"user_id", user.ID, "link_user", linkUser, "provider", provider)
		http.Redirect(w, r, next+"?error=oidc_link_failed", http.StatusFound) //nolint:gosec // G710: next is safeNextPath-validated
		return
	}

	// Reject linking an OIDC identity whose email isn't verified at the IdP.
	// Linking is the user's explicit action, but we still don't want them
	// associating an unproven email with their account — and if the IdP
	// later verifies a different email for the same subject, our local
	// records would silently disagree with reality.
	if email == "" || !emailVerified {
		slog.Warn("OIDC link rejected: email missing or unverified",
			"provider", provider, "subject", subject,
			"email", email, "verified", emailVerified)
		http.Redirect(w, r, next+"?error=oidc_email_unverified", http.StatusFound) //nolint:gosec // G710: next is safeNextPath-validated
		return
	}

	// Check if already linked by another user.
	existing, err := service.FindOIDCAccount(r.Context(), h.Pool, provider, subject)
	if err == nil && existing != nil && existing.UserID != user.ID {
		http.Redirect(w, r, next+"?error=oidc_already_linked", http.StatusFound) //nolint:gosec // G710: next is safeNextPath-validated
		return
	}

	if err := service.CreateOIDCAccount(r.Context(), h.Pool, user.ID, provider, subject, email); err != nil {
		slog.Error("OIDC link failed", "user_id", user.ID, "error", err)
		http.Redirect(w, r, next+"?error=oidc_link_failed", http.StatusFound) //nolint:gosec // G710: next is safeNextPath-validated
		return
	}
	service.WriteAudit(r.Context(), h.Pool, h.Cfg.TrustProxy, &user.ID, service.AuditOIDCLinked, r,
		map[string]any{"provider": provider, "subject": subject, "email": email})
	http.Redirect(w, r, next+"?success=oidc_linked", http.StatusFound) //nolint:gosec // G710: next is safeNextPath-validated
}

func (h *OIDCHandler) Unlink(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	if user == nil {
		ErrorJSON(w, http.StatusUnauthorized, "Not authenticated")
		return
	}

	var body struct {
		ID int `json:"id"`
	}
	if err := ReadJSON(r, &body); err != nil || body.ID == 0 {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	// The account keeps at least one login method; see RemoveLoginMethod.
	switch err := service.RemoveLoginMethod(r.Context(), h.Pool, service.LoginMethodOIDC, body.ID, user.ID); {
	case errors.Is(err, service.ErrLoginMethodNotFound):
		// Nothing was removed, so no session ends and nothing is audited.
		ErrorJSON(w, http.StatusNotFound, "Linked account not found.")
		return
	case errors.Is(err, service.ErrLastLoginMethod):
		ErrorJSON(w, http.StatusBadRequest, "Cannot unlink — you need at least one login method.")
		return
	case err != nil:
		slog.Error("SSO unlink failed", "error", err, "user_id", user.ID)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to unlink.")
		return
	}
	// A session opened through the unlinked identity must not outlive it.
	// Which session it opened is not recorded, so every other session of the
	// account ends; the one the user is acting from stays.
	if err := invalidateUserSessions(r.Context(), h.Pool, user.ID, session.GetSession(r).ID); err != nil {
		slog.Error("failed to sign out other sessions after SSO unlink", "error", err, "user_id", user.ID)
	}

	service.WriteAudit(r.Context(), h.Pool, h.Cfg.TrustProxy, &user.ID, service.AuditOIDCUnlinked, r,
		map[string]any{"oidc_account_id": body.ID})
	OkJSON(w)
}

// canAutoCreate reports whether an OIDC login for an unknown subject/email may
// auto-provision a brand-new account. It fails closed for anything other than
// open registration: the OIDC auto-create flow has no way to collect or
// validate an invite code, so allowing it in invite-only mode would bypass the
// invite gate, and "closed" means no new accounts at all.
func (h *OIDCHandler) canAutoCreate(r *http.Request) bool {
	if h.Cfg.OIDCRequireInvite {
		return false
	}
	switch effectiveRegistrationMode(r.Context(), h.Settings, h.Cfg) {
	case regModeClosed:
		// Sign-up fully disabled — never auto-create from SSO.
		return false
	case regModeInvite:
		// Invite-only: SSO auto-provisioning would bypass the invite gate.
		return false
	default: // open
		return true
	}
}

func generateRandomString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	// RawURLEncoding drops '=' padding — the value goes into a URL query
	// parameter and into the session, both of which are happier without it.
	return base64.RawURLEncoding.EncodeToString(b), nil
}
