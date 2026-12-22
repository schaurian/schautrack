package main

import (
	"os"
	"strings"
	"testing"
)

// TestOIDCLinkRouteIsStepUpGated fails when the route that links an SSO
// identity loses any of its guards, or when linking becomes reachable by a
// GET again.
//
// Linking adds a way to sign in. It used to start from GET /auth/oidc/login
// whenever a session was signed in, with no step-up and no CSRF, so a stolen
// session past its step-up window could add the attacker's own identity and
// then use it to step up. Like the other route guards, this reads the source
// because the router is assembled inside main().
func TestOIDCLinkRouteIsStepUpGated(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for i, line := range strings.Split(string(src), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") || !strings.Contains(line, `"/auth/oidc/link"`) {
			continue
		}
		found++
		if !strings.Contains(line, `.Post("/auth/oidc/link"`) {
			t.Errorf("main.go:%d: /auth/oidc/link must be a POST", i+1)
		}
		for _, guard := range []string{"middleware.RequireLogin", "middleware.RequireLocalAuth", "stepUp", "session.CsrfProtection"} {
			if !strings.Contains(line, guard) {
				t.Errorf("main.go:%d: /auth/oidc/link is registered without %s", i+1, guard)
			}
		}
	}
	if found != 1 {
		t.Fatalf("found %d registrations of /auth/oidc/link, want 1", found)
	}
}
