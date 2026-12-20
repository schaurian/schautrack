package main

import (
	"os"
	"strings"
	"testing"
)

// TestLinkRequestRoutesShareTheAccountLimiter fails when POST
// /settings/link/request loses its rate limiter, or when /api/v1's
// link-request route gets a limiter of its own instead of the same instance.
//
// The session route answered "No account found for that email" with no limit
// at all, so any logged-in user could test addresses as fast as they could
// send requests. The v1 twin answers the same question; two limiters would
// give every account the sum of both budgets. Like the CSRF and admin guards,
// this reads the source because the router is assembled inside main().
func TestLinkRequestRoutesShareTheAccountLimiter(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(src), "\n")

	var sessionRoute, v1Field, ctor int
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		switch {
		case strings.Contains(line, `Post("/settings/link/request"`):
			sessionRoute = i + 1
			if !strings.Contains(line, "linkRequestLimiter.Middleware") {
				t.Errorf("main.go:%d: POST /settings/link/request is registered without linkRequestLimiter.Middleware", i+1)
			}
		case strings.HasPrefix(trimmed, "LinkRequestLimiter:"):
			v1Field = i + 1
			if !strings.HasPrefix(trimmed, "LinkRequestLimiter: linkRequestLimiter,") {
				t.Errorf("main.go:%d: V1Handler.LinkRequestLimiter must be the shared linkRequestLimiter, got %q", i+1, trimmed)
			}
		case strings.HasPrefix(trimmed, "linkRequestLimiter :="):
			ctor = i + 1
			if !strings.Contains(line, "middleware.NewAccountRateLimiter(cfg.RateLimitLinkRequest,") {
				t.Errorf("main.go:%d: linkRequestLimiter must bucket by account and honour RATE_LIMIT_LINK_REQUEST (middleware.NewAccountRateLimiter(cfg.RateLimitLinkRequest, ...)), got %q", i+1, trimmed)
			}
		}
	}
	// Guard the guard: each of the three must have been found, or the scan
	// passes vacuously after a refactor.
	if sessionRoute == 0 || v1Field == 0 || ctor == 0 {
		t.Fatalf("scan found route=%d v1 field=%d constructor=%d; main.go no longer matches what this test reads", sessionRoute, v1Field, ctor)
	}
}
