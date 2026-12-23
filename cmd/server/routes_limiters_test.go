package main

import (
	"os"
	"strings"
	"testing"
)

// TestLimiterWiring reads main.go (the router is assembled inside main(), as
// the CSRF and admin guards also note) and fails when:
//
//   - /api/ai/estimate goes back to sharing strictLimiter, whose per-IP budget
//     also gates password reset, 2FA reset and email change, so one spent the
//     other;
//   - a cookie-less route that writes a session row (CSRF token, captcha,
//     passkey login challenge) loses its sessionStartLimiter, which is what
//     stops a client inflating the session table at line rate.
func TestLimiterWiring(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		`Post("/api/ai/estimate"`:       "aiEstimateLimiter.Middleware",
		`Get("/csrf"`:                   "sessionStartLimiter.Middleware",
		`Get("/auth/captcha"`:           "sessionStartLimiter.Middleware",
		`Post("/passkeys/login/begin"`:  "sessionStartLimiter.Middleware",
		`Post("/passkeys/login/finish"`: "sessionStartLimiter.Middleware",
		// The SSO redirects write a session row too, for a caller that may
		// have no cookie yet.
		`Get("/auth/oidc/login"`:    "oidcStartLimiter.Middleware",
		`Get("/auth/oidc/callback"`: "oidcStartLimiter.Middleware",
	}
	found := map[string]bool{}
	for i, line := range strings.Split(string(src), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		for route, limiter := range want {
			if !strings.Contains(line, route) {
				continue
			}
			found[route] = true
			if !strings.Contains(line, limiter) {
				t.Errorf("main.go:%d: %s is registered without %s", i+1, route, limiter)
			}
			if route == `Post("/api/ai/estimate"` && strings.Contains(line, "strictLimiter") {
				t.Errorf("main.go:%d: /api/ai/estimate shares strictLimiter with the reset flows", i+1)
			}
		}
	}
	for route := range want {
		if !found[route] {
			t.Errorf("route %s not found in main.go; the scan no longer matches the source", route)
		}
	}
	if !strings.Contains(string(src), "aiEstimateLimiter := middleware.NewAccountRateLimiter(cfg.RateLimitStrict,") {
		t.Error("aiEstimateLimiter must be its own per-account limiter sized by RATE_LIMIT_STRICT")
	}
}

// TestOIDCStartLimiterWiring pins the rest of the SSO start limit: its
// constructor (RATE_LIMIT_API per minute, plain-text rejections for a browser
// navigation) and the /api/auth/oidc/login alias, which MountAPIRoutes
// registers in the handler package and must sit behind the same instance.
func TestOIDCStartLimiterWiring(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "oidcStartLimiter := middleware.NewPageRateLimiter(cfg.RateLimitAPI, time.Minute,") {
		t.Error("oidcStartLimiter must be a page limiter sized by RATE_LIMIT_API per minute")
	}
	if !strings.Contains(string(src), "oidcHandler.MountAPIRoutes(r, loginLimiter, oidcStartLimiter)") {
		t.Error("MountAPIRoutes must get loginLimiter for the exchange and oidcStartLimiter for the /api/auth/oidc/login alias")
	}
	app, err := os.ReadFile("../../internal/handler/oidc_app.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(app), `r.With(startLimiter.Middleware).Get("/auth/oidc/login", h.Login)`) {
		t.Error("handler/oidc_app.go: the /api/auth/oidc/login alias is registered without startLimiter")
	}
}

// TestAuthLimitersAreSplit fails when login, registration and step-up share a
// limiter instance again. One instance meant spending its budget on any of
// them (a guessing run on login, a signup burst) locked the same address out
// of the other two. Each keeps RATE_LIMIT_AUTH per 15 minutes.
func TestAuthLimitersAreSplit(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, name := range []string{"loginLimiter", "registerLimiter", "stepUpLimiter"} {
		if !strings.Contains(text, name+" := middleware.NewRateLimiter(cfg.RateLimitAuth, 15*time.Minute, cfg.TrustProxy)") {
			t.Errorf("%s must be its own NewRateLimiter(cfg.RateLimitAuth, 15*time.Minute, ...)", name)
		}
	}
	want := map[string]string{
		`Post("/auth/login"`:                  "loginLimiter.Middleware",
		`Post("/auth/register"`:               "registerLimiter.Middleware",
		`Post("/auth/step-up"`:                "stepUpLimiter.Middleware",
		`Post("/auth/step-up/passkey/begin"`:  "stepUpLimiter.Middleware",
		`Post("/auth/step-up/passkey/finish"`: "stepUpLimiter.Middleware",
	}
	found := map[string]bool{}
	for i, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		if strings.Contains(line, "authLimiter") {
			t.Errorf("main.go:%d: the shared authLimiter is back", i+1)
		}
		for route, limiter := range want {
			if strings.Contains(line, route) {
				found[route] = true
				if !strings.Contains(line, limiter) {
					t.Errorf("main.go:%d: %s must use %s", i+1, route, limiter)
				}
			}
		}
	}
	for route := range want {
		if !found[route] {
			t.Errorf("route %s not found in main.go; the scan no longer matches the source", route)
		}
	}
}
