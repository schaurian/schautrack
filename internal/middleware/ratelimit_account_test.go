package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"schautrack/internal/model"
)

// sessionReq builds a request as RequireLogin leaves it: a logged-in user in
// the context and no API token.
func sessionReq(userID int, ip string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/settings/link/request", nil)
	r.RemoteAddr = ip + ":12345"
	return r.WithContext(WithTestUser(r.Context(), &model.User{ID: userID}))
}

// tokenReq builds a request as RequireAPIToken leaves it: the token AND its
// user in the context.
func tokenReq(tokenID, userID int, ip string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/api/v1/link-requests", nil)
	r.RemoteAddr = ip + ":12345"
	ctx := WithTestUser(r.Context(), &model.User{ID: userID})
	ctx = context.WithValue(ctx, apiTokenContextKey, &model.APIToken{ID: tokenID, UserID: userID})
	return r.WithContext(ctx)
}

func serve(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// TestAccountRateLimiterBucketsSessionUsersByAccount — the link-request form
// was an unthrottled "does this email have an account" oracle. The budget
// must follow the logged-in account, so changing IP does not refill it and a
// shared NAT does not let one user exhaust another's.
func TestAccountRateLimiterBucketsSessionUsersByAccount(t *testing.T) {
	h := NewAccountRateLimiter(2, time.Hour, false).Middleware(okNext())

	if w := serve(h, sessionReq(7, "203.0.113.1")); w.Code != http.StatusOK {
		t.Fatalf("first request: status = %d, want 200", w.Code)
	}
	if w := serve(h, sessionReq(7, "198.51.100.2")); w.Code != http.StatusOK {
		t.Fatalf("second request: status = %d, want 200", w.Code)
	}
	if w := serve(h, sessionReq(7, "192.0.2.3")); w.Code != http.StatusTooManyRequests {
		t.Errorf("third request from a fresh IP: status = %d, want 429 — the bucket must be the account, not the address", w.Code)
	}
	if w := serve(h, sessionReq(8, "203.0.113.1")); w.Code != http.StatusOK {
		t.Errorf("other account behind the same IP: status = %d, want 200", w.Code)
	}
}

// TestAccountRateLimiterSharesBudgetAcrossSurfaces — the session form and
// POST /api/v1/link-requests answer the same question. Separate budgets would
// let one account probe at the sum of both, so a token of user 7 must find the
// bucket the session of user 7 emptied.
func TestAccountRateLimiterSharesBudgetAcrossSurfaces(t *testing.T) {
	h := NewAccountRateLimiter(1, time.Hour, false).Middleware(okNext())

	if w := serve(h, sessionReq(7, "203.0.113.1")); w.Code != http.StatusOK {
		t.Fatalf("session request: status = %d, want 200", w.Code)
	}
	if w := serve(h, tokenReq(1, 7, "203.0.113.1")); w.Code != http.StatusTooManyRequests {
		t.Errorf("token of the same account: status = %d, want 429 — the API must not be a second budget", w.Code)
	}
}

// TestAccountRateLimiterRejectsInTheSurfacesShape — the session 429 is the
// legacy {"error": ...} body the SPA displays; the /api/v1 429 is problem+json
// (invariant #3). Both carry Retry-After.
func TestAccountRateLimiterRejectsInTheSurfacesShape(t *testing.T) {
	rl := NewAccountRateLimiter(1, time.Hour, false)
	h := rl.Middleware(okNext())

	serve(h, sessionReq(7, "203.0.113.1"))
	w := serve(h, sessionReq(7, "203.0.113.1"))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("session: status = %d, want 429", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("session 429 Content-Type = %q, want application/json", ct)
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body["error"] == nil {
		t.Errorf("session 429 body = %s, want {\"error\": ...}", w.Body.String())
	}
	if w.Header().Get("Retry-After") == "" {
		t.Error("session 429 has no Retry-After")
	}

	serve(h, tokenReq(1, 9, "203.0.113.1"))
	w = serve(h, tokenReq(1, 9, "203.0.113.1"))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("token: status = %d, want 429", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("token 429 Content-Type = %q, want application/problem+json", ct)
	}
	if w.Header().Get("Retry-After") == "" {
		t.Error("token 429 has no Retry-After")
	}
}

// TestAccountRateLimiterFallsBackToIP — mounted above authentication by
// mistake, it must still throttle per address, not pass everyone through on
// one shared empty key or lump every caller together.
func TestAccountRateLimiterFallsBackToIP(t *testing.T) {
	h := NewAccountRateLimiter(1, time.Hour, false).Middleware(okNext())
	anon := func(ip string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/settings/link/request", nil)
		r.RemoteAddr = ip + ":12345"
		return r
	}
	serve(h, anon("203.0.113.1"))
	if w := serve(h, anon("203.0.113.1")); w.Code != http.StatusTooManyRequests {
		t.Errorf("same IP, no user: status = %d, want 429", w.Code)
	}
	if w := serve(h, anon("198.51.100.2")); w.Code != http.StatusOK {
		t.Errorf("other IP, no user: status = %d, want 200", w.Code)
	}
}
