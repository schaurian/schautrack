package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/session"
)

// restartSamples holds one valid, non-default value per restart-tier setting.
// A new restart-tier setting must get a sample here, which forces its author
// to make TestEveryRestartSettingReachesTheConfig prove something reads it.
var restartSamples = map[string]string{
	"support_email":       "ops@example.org",
	"base_url":            "https://track.example.org",
	"oidc_issuer":         "https://id.example.org",
	"oidc_client_id":      "client-id",
	"oidc_client_secret":  "client-secret",
	"oidc_label":          "Corp SSO",
	"oidc_require_invite": "true",
	"oidc_redirect_url":   "https://track.example.org/auth/oidc/callback",
	"passkeys_rp_id":      "example.org",
	"passkeys_rp_name":    "Corp",
	"passkeys_rp_origins": "https://track.example.org",
	"smtp_host":           "mail.example.org",
	"smtp_port":           "2525",
	"smtp_user":           "mailer",
	"smtp_pass":           "mail-pass",
	"smtp_from":           "noreply@example.org",
	"smtp_secure":         "true",
	"step_up_ttl":         "5m",
	"rate_limit_auth":     "3",
	"trust_proxy":         "false",
	"robots_index":        "true",
}

// isolateAdminEnv empties every admin-setting variable (restored after the
// test), sets the DATABASE_URL config.Load requires, and resets the record of
// DB-exported keys.
func isolateAdminEnv(t *testing.T) {
	t.Helper()
	t.Setenv("DATABASE_URL", "postgres://unused")
	for i := range adminSettings {
		t.Setenv(adminSettings[i].Env, "")
	}
	resetOverlaid := func() {
		dbOverlaidMu.Lock()
		dbOverlaid = map[string]bool{}
		dbOverlaidMu.Unlock()
	}
	resetOverlaid()
	t.Cleanup(resetOverlaid)
	stepUp := session.StepUpTTL
	t.Cleanup(func() { session.StepUpTTL = stepUp })
}

type loadedConfig struct {
	cfg    *config.Config
	stepUp time.Duration
}

// loadWithStored applies stored as main does (export, then ReloadConfig) and
// returns the result. The environment is restored by the t.Setenv calls in
// isolateAdminEnv.
func loadWithStored(t *testing.T, stored map[string]string) loadedConfig {
	t.Helper()
	for i := range adminSettings {
		t.Setenv(adminSettings[i].Env, "")
	}
	applyStoredSettings(stored, os.Getenv, func(k, v string) error { t.Setenv(k, v); return nil })
	cfg, err := ReloadConfig(&config.Config{BuildVersion: "test"})
	if err != nil {
		t.Fatalf("ReloadConfig: %v", err)
	}
	return loadedConfig{cfg: cfg, stepUp: session.StepUpTTL}
}

// Every restart-tier setting saved in /admin must change the config the
// server is built from. Before the fix none of them did: config.Load read the
// environment only, so a saved trust_proxy, SMTP, OIDC or passkeys value was
// stored, displayed as effective, and ignored.
//
// Each key is compared with everything else stored, so settings that only
// mean something together (the OIDC issuer, client id and secret) are covered.
func TestEveryRestartSettingReachesTheConfig(t *testing.T) {
	isolateAdminEnv(t)

	for i := range adminSettings {
		s := &adminSettings[i]
		if s.Tier != "restart" {
			continue
		}
		v, ok := restartSamples[s.Key]
		if !ok {
			t.Errorf("restart-tier setting %q has no sample in restartSamples", s.Key)
			continue
		}
		if s.Validate != nil {
			if err := s.Validate(v); err != nil {
				t.Fatalf("sample for %q is invalid: %v", s.Key, err)
			}
		}
	}

	all := loadWithStored(t, restartSamples)
	for key := range restartSamples {
		without := map[string]string{}
		for k, v := range restartSamples {
			if k != key {
				without[k] = v
			}
		}
		if reflect.DeepEqual(all, loadWithStored(t, without)) {
			t.Errorf("admin setting %q is stored but changes nothing in the loaded config", key)
		}
	}
}

func TestApplyStoredSettingsPrecedence(t *testing.T) {
	env := map[string]string{"SMTP_HOST": "env.example.org"}
	getenv := func(k string) string { return env[k] }
	setenv := func(k, v string) error { env[k] = v; return nil }
	t.Cleanup(func() {
		dbOverlaidMu.Lock()
		dbOverlaid = map[string]bool{}
		dbOverlaidMu.Unlock()
	})

	applied := applyStoredSettings(map[string]string{
		"trust_proxy":  "false",          // env unset: the row applies
		"smtp_host":    "db.example.org", // env set: env wins
		"ai_provider":  "claude",         // hot: read per request, never exported
		"robots_index": "maybe",          // fails its validator: ignored
		"base_url":     "",               // empty row: nothing to apply
	}, getenv, setenv)

	if !reflect.DeepEqual(applied, []string{"trust_proxy"}) {
		t.Fatalf("applied = %v, want [trust_proxy]", applied)
	}
	if env["TRUST_PROXY"] != "false" {
		t.Errorf("TRUST_PROXY = %q, want the stored false", env["TRUST_PROXY"])
	}
	if env["SMTP_HOST"] != "env.example.org" {
		t.Errorf("SMTP_HOST = %q: a stored row overrode the operator's environment", env["SMTP_HOST"])
	}
	if _, ok := env["AI_PROVIDER"]; ok {
		t.Error("a hot setting was exported; the env copy would shadow later admin edits")
	}
	if _, ok := env["ROBOTS_INDEX"]; ok {
		t.Error("a stored value its validator rejects reached the environment")
	}
}

// The security-relevant one, end to end: trust_proxy=false saved in /admin on
// a directly exposed instance must stop the auth limiter from keying on a
// client-supplied X-Forwarded-For. Before the fix the limiter kept trusting it,
// so rotating the header bypassed the login brute-force limit.
func TestStoredTrustProxyFalseStopsXFFSpoofing(t *testing.T) {
	isolateAdminEnv(t)
	lc := loadWithStored(t, map[string]string{"trust_proxy": "false", "rate_limit_auth": "2"})

	rl := middleware.NewRateLimiter(lc.cfg.RateLimitAuth, 15*time.Minute, lc.cfg.TrustProxy)
	h := rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))

	codes := []int{}
	for _, xff := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
		req.RemoteAddr = "203.0.113.9:40000"
		req.Header.Set("X-Forwarded-For", xff)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		codes = append(codes, rec.Code)
	}
	if codes[2] != http.StatusTooManyRequests {
		t.Fatalf("third attempt from one address with rotating X-Forwarded-For = %d (codes %v), want 429", codes[2], codes)
	}
}

// End to end against the database: a stored trust_proxy row is exported by
// ApplyAdminSettingsToEnv, and afterwards the admin panel still treats it as a
// DB setting (editable) rather than an env-controlled one, or saving
// trust_proxy once would lock it forever.
func TestStoredSettingAppliedAndStaysEditable(t *testing.T) {
	ctx, pool := v1TestDB(t)
	isolateAdminEnv(t)
	cleanup := func() {
		_, _ = pool.Exec(ctx, `DELETE FROM admin_settings WHERE key IN ('trust_proxy', 'smtp_host')`)
	}
	cleanup()
	t.Cleanup(cleanup)
	if _, err := pool.Exec(ctx, `INSERT INTO admin_settings (key, value) VALUES ('trust_proxy', 'false')`); err != nil {
		t.Fatal(err)
	}

	applied, err := ApplyAdminSettingsToEnv(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(applied, []string{"trust_proxy"}) || os.Getenv("TRUST_PROXY") != "false" {
		t.Fatalf("applied = %v, TRUST_PROXY = %q; want the stored row exported", applied, os.Getenv("TRUST_PROXY"))
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TrustProxy {
		t.Fatal("config still trusts X-Forwarded-For after trust_proxy=false was stored")
	}

	settings := database.NewSettingsCache(pool)
	rec := httptest.NewRecorder()
	AdminData(pool, settings, "")(rec, httptest.NewRequest(http.MethodGet, "/api/admin", nil))
	var data struct {
		Settings map[string]struct {
			Source string `json:"source"`
			Value  string `json:"value"`
		} `json:"settings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &data); err != nil {
		t.Fatalf("GET /api/admin: %d %s", rec.Code, rec.Body.String())
	}
	if got := data.Settings["trust_proxy"]; got.Source != "db" || got.Value != "false" {
		t.Fatalf("admin panel shows trust_proxy as %+v, want source db (an env source locks the field)", got)
	}

	h := &AdminHandler{Pool: pool, Settings: settings, Cfg: cfg}
	rec = httptest.NewRecorder()
	h.UpdateSettings(rec, httptest.NewRequest(http.MethodPost, "/admin/settings", bytes.NewBufferString(`{"settings":{"trust_proxy":"true"}}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("saving a DB-sourced setting after the overlay = %d %s, want 200", rec.Code, rec.Body.String())
	}

	// An operator-set variable stays locked.
	t.Setenv("SMTP_HOST", "env.example.org")
	rec = httptest.NewRecorder()
	h.UpdateSettings(rec, httptest.NewRequest(http.MethodPost, "/admin/settings", bytes.NewBufferString(`{"settings":{"smtp_host":"x.example.org"}}`)))
	if !strings.Contains(rec.Body.String(), "controlled by environment") {
		t.Fatalf("an operator-set variable was editable: %d %s", rec.Code, rec.Body.String())
	}
}
