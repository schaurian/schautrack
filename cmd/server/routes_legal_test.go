package main

import (
	"os"
	"strings"
	"testing"
)

// TestNoLegalRoutes fails when main.go registers a server route under
// /imprint, /privacy or /terms. The imprint, privacy and terms pages were
// removed from the app, and with them the /imprint/address.svg and
// /imprint/email.svg handlers; those paths now fall through to the SPA, which
// has no route for them either. Like the admin and CSRF guards next door it
// reads the source, because the router is assembled inside main().
func TestNoLegalRoutes(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	routes := 0
	for i, line := range strings.Split(string(src), "\n") {
		m := anyRoute.FindStringSubmatch(line)
		if m == nil || strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		routes++
		for _, prefix := range []string{"/imprint", "/privacy", "/terms"} {
			if m[2] == prefix || strings.HasPrefix(m[2], prefix+"/") {
				t.Errorf("main.go:%d: %s %s serves a removed legal page", i+1, strings.ToUpper(m[1]), m[2])
			}
		}
	}
	if routes < 50 {
		t.Fatalf("only %d routes found in main.go; the scan no longer matches how routes are registered", routes)
	}
}
