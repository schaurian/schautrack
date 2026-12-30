package main

import (
	"os"
	"strings"
	"testing"
)

// TestTodaySectionsRouteIsCSRFProtected fails when the Today page write loses
// its login or CSRF guard, or stops being a POST. It writes todos_enabled and
// notes_enabled too, so a forged request would switch features off. Reads the
// source, like the other route guards, because the router is built in main().
func TestTodaySectionsRouteIsCSRFProtected(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for i, line := range strings.Split(string(src), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") || !strings.Contains(line, `"/settings/today-sections"`) {
			continue
		}
		found++
		if !strings.Contains(line, `.Post("/settings/today-sections", settingsHandler.TodaySections)`) {
			t.Errorf("main.go:%d: /settings/today-sections must be a POST to settingsHandler.TodaySections", i+1)
		}
		for _, guard := range []string{"middleware.RequireLogin", "session.CsrfProtection"} {
			if !strings.Contains(line, guard) {
				t.Errorf("main.go:%d: /settings/today-sections is registered without %s", i+1, guard)
			}
		}
	}
	if found != 1 {
		t.Fatalf("found %d registrations of /settings/today-sections, want 1", found)
	}
}
