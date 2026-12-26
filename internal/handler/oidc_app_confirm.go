package handler

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"schautrack/internal/middleware"
	"schautrack/internal/service"
	"schautrack/internal/session"
)

// The confirm step of the OIDC app handoff.
//
// A private-use redirect scheme can be registered by any app on the phone, and
// any app can open a Custom Tab at /auth/oidc/login?client=android. If the
// user's IdP session is still alive the IdP answers at once, so without a user
// gesture an app could start a login (or a link) itself and receive the code
// for the victim's account. PKCE does not help: the attacker brings its own
// challenge. RFC 8252 §8.6 calls for user interaction, so for login and link
// the callback stores what it learned and shows this page; only the POST of
// its Continue button resolves the account and mints the code. The page lives
// in the browser that ran the flow; an app's WebView has no IdP session and
// no way to press the button in a Custom Tab.

// oidcAppPendingKey holds a finished IdP round-trip awaiting confirmation.
const oidcAppPendingKey = "oidc_app_pending"

// OIDCAppConfirmPath serves the confirm page (GET) and its form (POST).
const OIDCAppConfirmPath = "/auth/oidc/app-confirm"

// oidcAppConfirmTTL bounds how long the page may sit before Continue.
const oidcAppConfirmTTL = 5 * time.Minute

type oidcAppPending struct {
	App           oidcAppState `json:"app"`
	Provider      string       `json:"provider"`
	Subject       string       `json:"subject"`
	Email         string       `json:"email"`
	EmailVerified bool         `json:"email_verified"`
	Token         string       `json:"token"`
	Expires       int64        `json:"expires"`
}

// clearOIDCAppState drops every trace of an app flow from a browser session.
func clearOIDCAppState(sess *session.Session) {
	sess.Delete(oidcAppSessionKey)
	sess.Delete(oidcAppPendingKey)
}

func loadOIDCAppPending(sess *session.Session) *oidcAppPending {
	raw := sess.GetString(oidcAppPendingKey)
	if raw == "" {
		return nil
	}
	var p oidcAppPending
	if err := json.Unmarshal([]byte(raw), &p); err != nil || p.App.Package == "" || p.Token == "" {
		return nil
	}
	if time.Now().Unix() > p.Expires {
		return nil
	}
	return &p
}

// oidcAppNeedsConfirm says which purposes wait for the user's Continue.
func oidcAppNeedsConfirm(purpose string) bool {
	return purpose == service.OIDCAppPurposeLogin || purpose == service.OIDCAppPurposeLink
}

// appCallbackConfirm is the callback's app branch: step-up goes straight to
// the code; login and link stop at the confirm page.
func (h *OIDCHandler) appCallbackConfirm(w http.ResponseWriter, r *http.Request, sess *session.Session, app *oidcAppState, provider, subject, email string, emailVerified bool) {
	if !oidcAppNeedsConfirm(app.Purpose) {
		h.handleAppCallback(w, r, app, provider, subject, email, emailVerified)
		return
	}
	// Refusals that create nothing are answered at once, as before.
	if app.Purpose == service.OIDCAppPurposeLink && (email == "" || !emailVerified) {
		h.handleAppCallback(w, r, app, provider, subject, email, emailVerified)
		return
	}
	token, err := generateRandomString(32)
	if err != nil {
		h.appRedirect(w, r, app, url.Values{"error": {"internal"}})
		return
	}
	raw, err := json.Marshal(oidcAppPending{
		App: *app, Provider: provider, Subject: subject, Email: email, EmailVerified: emailVerified,
		Token: token, Expires: time.Now().Add(oidcAppConfirmTTL).Unix(),
	})
	if err != nil {
		h.appRedirect(w, r, app, url.Values{"error": {"internal"}})
		return
	}
	sess.Set(oidcAppPendingKey, string(raw))
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, OIDCAppConfirmPath, http.StatusFound)
}

var oidcAppConfirmTmpl = template.Must(template.New("confirm").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Schautrack</title>
<style>
/* The redesign's tokens (client/src/styles/global.css): sky primary, zinc neutrals, dark grey base. */
body{font-family:system-ui,sans-serif;margin:0;padding:24px;background:#ffffff;color:#18181b}
main{max-width:420px;margin:48px auto;background:#ffffff;border:1px solid #e4e4e7;border-radius:12px;padding:24px}
h1{font-size:20px;margin:0 0 12px}p{line-height:1.5;margin:0 0 12px}
.warn{color:#52525b;font-size:14px}
form{display:flex;gap:12px;margin-top:20px}
button{flex:1;height:44px;border-radius:8px;font-size:16px;border:1px solid #d4d4d8;background:#ffffff;color:#18181b}
button.primary{background:#0369a1;color:#ffffff;border-color:#0369a1}
@media (prefers-color-scheme:dark){body{background:#1a1a1a;color:#fafafa}main{background:#252525;border-color:#3a3a3a}
.warn{color:#a3a3a3}button{background:#252525;color:#fafafa;border-color:#3a3a3a}button.primary{background:#38bdf8;color:#082f49;border-color:#38bdf8}}
</style></head><body><main>
{{if .Expired}}<h1>This request has expired</h1><p>Start again in the Schautrack app.</p>{{else}}
<h1>Continue in the Schautrack app?</h1>
{{if .Link}}<p>Link this sign-in{{if .Email}} ({{.Email}}){{end}} to the account that is signed in to the Schautrack app.</p>
{{else}}<p>Sign in to the Schautrack app{{if .Email}} as {{.Email}}{{end}}.</p>{{end}}
<p class="warn">Only continue if you just started this in the Schautrack app on this device. If you did not, choose Cancel.</p>
<form method="post" action="{{.Action}}"><input type="hidden" name="token" value="{{.Token}}">
<button type="submit" name="action" value="cancel">Cancel</button>
<button type="submit" name="action" value="continue" class="primary" data-testid="oidc-app-continue">Continue</button></form>
{{end}}</main></body></html>`))

type oidcAppConfirmView struct {
	Expired bool
	Link    bool
	Email   string
	Token   string
	Action  string
}

func renderOIDCAppConfirm(w http.ResponseWriter, status int, v oidcAppConfirmView) {
	v.Action = OIDCAppConfirmPath
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := oidcAppConfirmTmpl.Execute(w, v); err != nil {
		slog.Error("OIDC app confirm page render failed", "error", err)
	}
}

// claimAppConfirm records the confirm token as used and reports whether this
// call was the first to do so. INSERT ... ON CONFLICT DO NOTHING is the
// atomic test-and-set: of any number of concurrent claims exactly one inserts
// the row. Rows past their flow's expiry are swept on the way.
func (h *OIDCHandler) claimAppConfirm(ctx context.Context, token string, expires int64) (bool, error) {
	if _, err := h.Pool.Exec(ctx, `DELETE FROM oidc_app_confirms WHERE expires_at < NOW()`); err != nil {
		return false, err
	}
	sum := sha256.Sum256([]byte(token))
	tag, err := h.Pool.Exec(ctx,
		`INSERT INTO oidc_app_confirms (token_hash, expires_at) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
		sum[:], time.Unix(expires, 0))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// AppConfirmPage handles GET /auth/oidc/app-confirm.
func (h *OIDCHandler) AppConfirmPage(w http.ResponseWriter, r *http.Request) {
	p := loadOIDCAppPending(session.GetSession(r))
	if p == nil {
		renderOIDCAppConfirm(w, http.StatusBadRequest, oidcAppConfirmView{Expired: true})
		return
	}
	// Continue and Cancel are both answered with a redirect to the app's own
	// scheme, and browsers hold that redirect to this page's form-action.
	w.Header().Set("Content-Security-Policy", middleware.ContentSecurityPolicy(p.App.Package))
	renderOIDCAppConfirm(w, http.StatusOK, oidcAppConfirmView{
		Link: p.App.Purpose == service.OIDCAppPurposeLink, Email: p.Email, Token: p.Token,
	})
}

// AppConfirm handles POST /auth/oidc/app-confirm (form: token, action). The
// pending flow is single use: it is gone after the first POST, whatever the
// outcome.
func (h *OIDCHandler) AppConfirm(w http.ResponseWriter, r *http.Request) {
	sess := session.GetSession(r)
	p := loadOIDCAppPending(sess)
	sess.Delete(oidcAppPendingKey)
	if p == nil {
		renderOIDCAppConfirm(w, http.StatusBadRequest, oidcAppConfirmView{Expired: true})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil {
		renderOIDCAppConfirm(w, http.StatusBadRequest, oidcAppConfirmView{Expired: true})
		return
	}
	token := r.PostForm.Get("token")
	if len(token) != len(p.Token) || subtle.ConstantTimeCompare([]byte(token), []byte(p.Token)) != 1 {
		renderOIDCAppConfirm(w, http.StatusForbidden, oidcAppConfirmView{Expired: true})
		return
	}
	// Spend the token in the database. The session copy is not enough:
	// parallel POSTs on one browser session each loaded the pending flow
	// before any saved its deletion, and each minted a code.
	if claimed, err := h.claimAppConfirm(r.Context(), p.Token, p.Expires); err != nil || !claimed {
		if err != nil {
			slog.Error("OIDC app confirm claim failed", "error", err)
		}
		renderOIDCAppConfirm(w, http.StatusBadRequest, oidcAppConfirmView{Expired: true})
		return
	}
	if r.PostForm.Get("action") != "continue" {
		h.appRedirect(w, r, &p.App, url.Values{"error": {"access_denied"}})
		return
	}
	h.handleAppCallback(w, r, &p.App, p.Provider, p.Subject, p.Email, p.EmailVerified)
}
