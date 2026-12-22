package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"schautrack/internal/config"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/session"
)

// A TOTP code is good for one use. Before, a code stayed valid for its whole
// 30-90 second window, so a code seen over someone's shoulder or relayed by a
// phishing page could be used again after its owner had used it.
func TestTOTPCodeIsSingleUse(t *testing.T) {
	ctx, pool := inviteTestPool(t)
	freshLoginTracker(t)
	const secret = "JBSWY3DPEHPK3PXP"
	const email = "totp-replay@handler.test"
	id := seedLoginUser(t, ctx, pool, email, "the-real-password", secret)
	h := &AuthHandler{Pool: pool, SessionStore: session.NewStore(pool), Email: service.NewEmailService(&config.Config{})}

	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	login := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.Login(w, loginRequest(t, map[string]any{"pendingUserId": id}, map[string]string{"token": code}))
		return w
	}
	if w := login(); w.Code != http.StatusOK {
		t.Fatalf("first use of the code = %d %s, want 200", w.Code, w.Body.String())
	}
	if w := login(); w.Code != http.StatusUnauthorized {
		t.Fatalf("login replaying the same code = %d %s, want 401", w.Code, w.Body.String())
	}

	// Step-up with password + the same, already used code is refused too.
	su := &StepUpHandler{Pool: pool, SessionStore: session.NewStore(pool)}
	r, _ := newRequestWithSessionData("/api/auth/step-up", `{"password":"the-real-password","token":"`+code+`"}`, map[string]any{"userId": id})
	r = r.WithContext(middleware.WithTestUser(r.Context(), &model.User{ID: id, Email: email, TOTPEnabled: true, TOTPSecret: ptr(secret)}))
	w := httptest.NewRecorder()
	su.PasswordTOTP(w, r)
	if w.Code == http.StatusOK || !strings.Contains(w.Body.String(), "2FA") {
		t.Fatalf("step-up replaying the code = %d %s, want an invalid 2FA code error", w.Code, w.Body.String())
	}
}

// Enabling 2FA spends the confirming code, so it cannot then be used to sign
// in or step up.
func TestTOTPEnableSpendsTheConfirmingCode(t *testing.T) {
	ctx, pool := inviteTestPool(t)
	freshLoginTracker(t)
	const secret = "JBSWY3DPEHPK3PXP"
	const email = "totp-enable-replay@handler.test"
	id := seedLoginUser(t, ctx, pool, email, "the-real-password", "")
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	sh := &SettingsHandler{Pool: pool}
	r, _ := newRequestWithSessionData("/settings/2fa/enable", `{"token":"`+code+`"}`, map[string]any{"userId": id, "tempSecret": secret})
	r = r.WithContext(middleware.WithTestUser(r.Context(), &model.User{ID: id, Email: email}))
	w := httptest.NewRecorder()
	sh.TwoFactorEnable(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("enable 2FA = %d %s, want 200", w.Code, w.Body.String())
	}

	h := &AuthHandler{Pool: pool, SessionStore: session.NewStore(pool), Email: service.NewEmailService(&config.Config{})}
	w = httptest.NewRecorder()
	h.Login(w, loginRequest(t, map[string]any{"pendingUserId": id}, map[string]string{"token": code}))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("login with the code that enabled 2FA = %d %s, want 401", w.Code, w.Body.String())
	}
}
