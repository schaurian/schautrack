package config

import "testing"

// TestRateLimitLinkRequest pins the link-request ceiling: 10 per account per
// hour by default (unset or 0), and overridable so a test harness on a
// long-lived stack — or an operator — can raise it.
func TestRateLimitLinkRequest(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://u:p@localhost/db")

	for _, tc := range []struct {
		env  string
		want int
	}{{"", 10}, {"0", 10}, {"50", 50}} {
		t.Setenv("RATE_LIMIT_LINK_REQUEST", tc.env)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.RateLimitLinkRequest != tc.want {
			t.Errorf("RATE_LIMIT_LINK_REQUEST=%q: RateLimitLinkRequest = %d, want %d", tc.env, cfg.RateLimitLinkRequest, tc.want)
		}
	}
}
