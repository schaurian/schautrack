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
