package main

import (
	"os"
	"strings"
	"testing"
)

// TestCodeEntryRoutesAreRateLimited fails when an endpoint that accepts a
// short emailed or TOTP code (or mails a new one) is registered without a
// per-IP rate limiter.
//
// /auth/verify-email, its resend and /settings/email/verify had none, so a
// client could send guesses as fast as the server answered. The per-account
// attempt cap in the database bounds guesses per code; the limiter bounds
// requests per client. Like the other route guards, this reads the source
// because the router is assembled inside main().
func TestCodeEntryRoutesAreRateLimited(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	routes := map[string]bool{
		`Post("/auth/login"`:               false,
		`Post("/auth/reset-password"`:      false,
		`Post("/auth/reset-2fa"`:           false,
		`Post("/auth/verify-email"`:        false,
		`Post("/auth/verify-email/resend"`: false,
		`Post("/settings/email/verify"`:    false,
		`Post("/settings/email/request"`:   false,
		`Post("/auth/forgot-password"`:     false,
	}
	for i, line := range strings.Split(string(src), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		for route := range routes {
			if !strings.Contains(line, route) {
				continue
			}
			routes[route] = true
			if !strings.Contains(line, "Limiter.Middleware") {
				t.Errorf("main.go:%d: %s is registered without a rate limiter", i+1, route)
			}
		}
	}
	for route, found := range routes {
		if !found {
			t.Errorf("main.go no longer registers %s; update this test", route)
		}
	}
}
