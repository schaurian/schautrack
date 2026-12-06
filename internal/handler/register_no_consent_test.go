package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/service"
	"schautrack/internal/session"
)

// The app no longer has Terms/Privacy pages, so registration has no consent
// step. A stale ENABLE_LEGAL (still set in an old deployment's environment)
// must not bring the gate back, and a client that still sends the removed
// legal_accepted / health_consent fields, in either state, must keep working.

var registerConsentBodies = []string{
	`{"step":"credentials","email":"a@example.com","password":"longenoughpassword"}`,
	`{"step":"credentials","email":"a@example.com","password":"longenoughpassword","legal_accepted":false,"health_consent":false}`,
	`{"step":"credentials","email":"a@example.com","password":"longenoughpassword","legal_accepted":true,"health_consent":true}`,
}

func TestRegisterCredentials_NoConsentGate(t *testing.T) {
	t.Setenv("ENABLE_LEGAL", "true")
	// Invite mode without a code: every body must get past credential
	// validation to the invite gate (403 requireInviteCode). A consent gate
	// would answer 400 first. No DB is needed to reach the invite gate.
	h := &AuthHandler{
		Pool:     nil,
		Cfg:      &config.Config{EnableRegistration: "invite"},
		Settings: database.NewSettingsCache(nil),
	}
	for _, body := range registerConsentBodies {
		r := newRequestWithSession("POST", "/api/auth/register", body)
		w := httptest.NewRecorder()
		h.Register(w, r)
		var resp map[string]any
		json.Unmarshal(w.Body.Bytes(), &resp)
		if w.Code != http.StatusForbidden || resp["requireInviteCode"] != true {
			t.Fatalf("body %s: status %d resp %v, want 403 requireInviteCode", body, w.Code, resp)
		}
	}
}

func TestRegister_CompletesWithoutConsent(t *testing.T) {
	t.Setenv("ENABLE_LEGAL", "true")
	ctx, pool := inviteTestPool(t)
	const registrant = "no-consent-register@handler.test"
	cleanup := func() { pool.Exec(ctx, `DELETE FROM users WHERE email = $1`, registrant) }
	cleanup()
	t.Cleanup(cleanup)

	// No SMTP: the account is created verified and signed in directly.
	cfg := &config.Config{EnableRegistration: "open"}
	e := &captchaFlowEnv{
		ctx: ctx, pool: pool,
		h: &AuthHandler{
			Pool: pool, Cfg: cfg,
			Settings:     database.NewSettingsCache(pool),
			Email:        service.NewEmailService(cfg),
			SessionStore: session.NewStore(pool),
		},
		data: make(map[string]any),
	}

	// An older client still sends the removed fields, unchecked.
	code, resp := e.call(t, e.h.Register, "/api/auth/register", map[string]any{
		"step": "credentials", "email": registrant, "password": "longenoughpassword", "timezone": "UTC",
		"legal_accepted": false, "health_consent": false,
	})
	if code != http.StatusOK || resp["requireCaptcha"] != true {
		t.Fatalf("register credentials: status %d body %v, want 200 requireCaptcha", code, resp)
	}
	code, resp = e.call(t, e.h.Register, "/api/auth/register", map[string]any{
		"step": "captcha", "captcha": solveCaptchaQuestion(t, resp),
	})
	if code != http.StatusOK || resp["ok"] != true {
		t.Fatalf("register captcha: status %d body %v, want 200 ok", code, resp)
	}

	var verified bool
	if err := pool.QueryRow(ctx, `SELECT email_verified FROM users WHERE email = $1`, registrant).Scan(&verified); err != nil {
		t.Fatalf("registered user not found: %v", err)
	}
	if !verified {
		t.Errorf("email_verified = false, want true (no SMTP configured)")
	}
}

func TestRegistrationInfo_NoLegalFlag(t *testing.T) {
	t.Setenv("ENABLE_LEGAL", "true")
	h := RegistrationInfo(database.NewSettingsCache(nil), &config.Config{EnableRegistration: "open"})
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest(http.MethodGet, "/api/auth/registration-info", nil))
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decoding: %v", err)
	}
	if _, ok := resp["legalEnabled"]; ok {
		t.Errorf("registration-info still carries legalEnabled: %v", resp)
	}
	if resp["registrationEnabled"] != true {
		t.Errorf("registrationEnabled = %v, want true", resp["registrationEnabled"])
	}
}
