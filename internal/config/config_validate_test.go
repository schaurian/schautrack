package config

import (
	"strings"
	"testing"
)

// TestLoadRejectsInvalidValues pins the startup check: a value that is clearly
// wrong stops the server with an error naming the variable, instead of being
// replaced by a default nobody sees. Each case below used to start "fine":
// AI_DAILY_LIMIT=ten as unlimited, RATE_LIMIT_AUTH=1O as 10, SMTP_FROM with a
// display name as a mailer whose every send the server rejected, and an RP ID
// with a scheme as passkeys that fail in the browser.
func TestLoadRejectsInvalidValues(t *testing.T) {
	for _, tc := range []struct{ env, val string }{
		{"AI_DAILY_LIMIT", "ten"},
		{"AI_DAILY_LIMIT", "-1"},
		{"RATE_LIMIT_AUTH", "1O"},
		{"RATE_LIMIT_STRICT", "5/min"},
		{"RATE_LIMIT_API", "1e3"},
		{"RATE_LIMIT_API_TOKEN", "-5"},
		{"RATE_LIMIT_BARCODE", "thirty"},
		{"RATE_LIMIT_LINK_REQUEST", "10.5"},
		{"PASSWORD_HASH_CONCURRENCY", "four"},
		{"PASSWORD_HASH_CONCURRENCY", "-2"},
		{"DB_POOL_MAX_CONNS", "20conns"},
		{"DB_POOL_MAX_CONNS", "3000000000"},
		{"SMTP_PORT", "smtp"},
		{"SMTP_PORT", "70000"},
		{"SMTP_FROM", "Schautrack <noreply@example.com>"},
		{"SMTP_FROM", "noreply"},
		{"PASSKEYS_RP_ID", "https://schautrack.example.com"},
		{"PASSKEYS_RP_ID", "schautrack.example.com:8443"},
		{"PASSKEYS_RP_ID", "schautrack.example.com/app"},
	} {
		t.Run(tc.env+"="+tc.val, func(t *testing.T) {
			t.Setenv("DATABASE_URL", "postgres://u:p@localhost/db")
			t.Setenv(tc.env, tc.val)
			cfg, err := Load()
			if err == nil {
				t.Fatalf("Load accepted %s=%q (cfg %+v); want a startup error", tc.env, tc.val, cfg)
			}
			if !strings.Contains(err.Error(), tc.env) {
				t.Errorf("error %q does not name %s", err, tc.env)
			}
		})
	}
}

// TestLoadReportsEveryInvalidValue: an operator fixing a broken .env should
// see all of its problems in one restart, not one per restart.
func TestLoadReportsEveryInvalidValue(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://u:p@localhost/db")
	t.Setenv("AI_DAILY_LIMIT", "ten")
	t.Setenv("SMTP_FROM", "Schautrack <noreply@example.com>")
	_, err := Load()
	if err == nil {
		t.Fatal("Load accepted two invalid values")
	}
	for _, name := range []string{"AI_DAILY_LIMIT", "SMTP_FROM"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error %q does not name %s", err, name)
		}
	}
}

// TestLoadAcceptsValidValues guards the other side: the check must not turn a
// working configuration into one that refuses to start. These are the shapes
// compose.test.yml, the Helm chart and the README use.
func TestLoadAcceptsValidValues(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://u:p@localhost/db")
	for env, val := range map[string]string{
		"AI_DAILY_LIMIT":            "10",
		"RATE_LIMIT_AUTH":           " 1000 ",
		"RATE_LIMIT_STRICT":         "0",
		"RATE_LIMIT_API":            "",
		"RATE_LIMIT_API_TOKEN":      "100000",
		"RATE_LIMIT_BARCODE":        "30",
		"RATE_LIMIT_LINK_REQUEST":   "100000",
		"SMTP_PORT":                 "1025",
		"PASSWORD_HASH_CONCURRENCY": "4",
		"DB_POOL_MAX_CONNS":         "50",
		"SMTP_FROM":                 "noreply@schautrack.local",
		"PASSKEYS_RP_ID":            "localhost",
	} {
		t.Setenv(env, val)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load rejected a valid configuration: %v", err)
	}
	if cfg.AIDailyLimit != 10 || cfg.RateLimitAuth != 1000 || cfg.RateLimitStrict != 5 ||
		cfg.RateLimitAPI != 120 || cfg.SMTPPort != 1025 || cfg.SMTPFrom != "noreply@schautrack.local" ||
		cfg.PasskeysRPID != "localhost" || cfg.PasswordHashConcurrency != 4 || cfg.DBPoolMaxConns != 50 {
		t.Errorf("unexpected parse: %+v", cfg)
	}
}
