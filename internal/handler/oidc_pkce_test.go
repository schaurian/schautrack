package handler

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// Every authorization request this server sends to the IdP carries a PKCE
// S256 challenge (RFC 7636) whose verifier stays in the session: web login,
// link, step-up, and the app flow's server-to-IdP leg. The token-endpoint
// half (the verifier sent on Exchange) is proven end to end by the fake IdP
// in oidc_app_test.go, which refuses a code without a matching verifier.
func TestOIDCAuthorizeRequestsUsePKCES256(t *testing.T) {
	type start = func(h *OIDCHandler, w *httptest.ResponseRecorder) (*url.URL, map[string]any)
	starts := map[string]start{}
	redirect := func(w *httptest.ResponseRecorder) *url.URL {
		u, _ := url.Parse(w.Header().Get("Location"))
		return u
	}
	starts["web login"] = func(h *OIDCHandler, w *httptest.ResponseRecorder) (*url.URL, map[string]any) {
		sess := newTestSession()
		h.Login(w, reqWith(http.MethodGet, "/auth/oidc/login", sess, nil))
		return redirect(w), sess.Data
	}
	starts["web step-up"] = func(h *OIDCHandler, w *httptest.ResponseRecorder) (*url.URL, map[string]any) {
		sess := newTestSession()
		h.StepUpInit(w, reqWith(http.MethodGet, "/auth/oidc/step-up", sess, testUser()))
		return redirect(w), sess.Data
	}
	starts["web link"] = func(h *OIDCHandler, w *httptest.ResponseRecorder) (*url.URL, map[string]any) {
		sess := newTestSession()
		r := reqWith(http.MethodPost, "/auth/oidc/link", sess, testUser())
		r.Body = http.NoBody
		h.LinkInit(w, r)
		var body struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		u, _ := url.Parse(body.URL)
		return u, sess.Data
	}
	for _, purpose := range []string{"login", "step-up", "link"} {
		starts["app "+purpose] = func(h *OIDCHandler, w *httptest.ResponseRecorder) (*url.URL, map[string]any) {
			sess := newTestSession()
			h.Login(w, reqWith(http.MethodGet, appLoginQuery(func(q url.Values) { q.Set("purpose", purpose) }), sess, nil))
			return redirect(w), sess.Data
		}
	}

	for name, run := range starts {
		t.Run(name, func(t *testing.T) {
			h := &OIDCHandler{oauth2Config: testOAuthConfig(), Cfg: appTestCfg()}
			w := httptest.NewRecorder()
			u, data := run(h, w)
			if u == nil || !strings.HasPrefix(u.String(), testAuthURL) {
				t.Fatalf("no IdP authorize URL (status %d, body %q)", w.Code, w.Body.String())
			}
			q := u.Query()
			if got := q.Get("code_challenge_method"); got != "S256" {
				t.Fatalf("code_challenge_method = %q, want S256 (URL %s)", got, u)
			}
			verifier, _ := data[oidcPKCEKey].(string)
			if len(verifier) < 43 {
				t.Fatalf("session PKCE verifier = %q, want an RFC 7636 verifier", verifier)
			}
			sum := sha256.Sum256([]byte(verifier))
			if want := base64.RawURLEncoding.EncodeToString(sum[:]); q.Get("code_challenge") != want {
				t.Fatalf("code_challenge = %q, want S256(session verifier) = %q", q.Get("code_challenge"), want)
			}
		})
	}
}

// A callback whose state matches but whose session holds no PKCE verifier
// was not started by idpAuthURL; it is refused before any code exchange.
func TestOIDCCallback_RefusesWithoutPKCEVerifier(t *testing.T) {
	// The refusal must come before the exchange; with no token endpoint an
	// exchange would answer exchange_failed instead.
	h := &OIDCHandler{oauth2Config: testOAuthConfig()}
	sess := newTestSession()
	sess.Set("oidc_state", "abc123")
	sess.Set("oidc_nonce", "n")
	sess.Set("oidc_intent", "login")
	w := httptest.NewRecorder()
	h.Callback(w, reqWith(http.MethodGet, "/auth/oidc/callback?state=abc123&code=c", sess, nil))
	if loc := w.Header().Get("Location"); w.Code != http.StatusFound || loc != "/login?error=invalid_state" {
		t.Fatalf("status %d Location %q, want 302 to /login?error=invalid_state", w.Code, loc)
	}
}
