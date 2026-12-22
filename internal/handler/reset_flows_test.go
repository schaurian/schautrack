package handler

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/service"
	"schautrack/internal/session"
)

// Password-reset and 2FA-reset codes share password_reset_tokens. Each flow
// must accept only its own codes: a code mailed as "reset your password"
// removed 2FA, a 2FA-reset code reset the password, and requesting a password
// reset deleted a pending 2FA-reset code.
func TestResetCodesAreBoundToTheirFlow(t *testing.T) {
	ctx, pool := inviteTestPool(t)
	freshLoginTracker(t)
	const email = "reset-purpose@handler.test"
	id := seedLoginUser(t, ctx, pool, email, "the-real-password", "JBSWY3DPEHPK3PXP")
	h := &AuthHandler{Pool: pool, SessionStore: session.NewStore(pool), Email: codeTestSMTP()}
	insert := func(t *testing.T, code, purpose string) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO password_reset_tokens (user_id, token, expires_at, purpose) VALUES ($1, $2, NOW() + INTERVAL '15 minutes', $3)`,
			id, code, purpose); err != nil {
			t.Fatal(err)
		}
	}
	live := func(t *testing.T, code string) bool {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM password_reset_tokens WHERE user_id = $1 AND token = $2 AND used = FALSE`, id, code).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}

	t.Run("a password-reset code does not remove 2FA", func(t *testing.T) {
		insert(t, "111111", service.ResetTokenPassword)
		r, _ := newRequestWithSessionData("/api/auth/reset-2fa", `{"step":"verify","code":"111111"}`, map[string]any{"reset2faUserId": id})
		w := httptest.NewRecorder()
		h.Reset2FA(w, r)
		var enabled bool
		pool.QueryRow(ctx, `SELECT totp_enabled FROM users WHERE id = $1`, id).Scan(&enabled)
		if w.Code == http.StatusOK || !enabled {
			t.Fatalf("2FA reset with a password-reset code = %d %s (totp_enabled=%v), want refused", w.Code, w.Body.String(), enabled)
		}
	})

	t.Run("a 2FA-reset code does not reset the password", func(t *testing.T) {
		insert(t, "222222", service.ResetTokenTOTP)
		r, _ := newRequestWithSessionData("/api/auth/reset-password", `{"code":"222222"}`, map[string]any{"resetEmail": email})
		w := httptest.NewRecorder()
		h.ResetPassword(w, r)
		if w.Code == http.StatusOK || strings.Contains(w.Body.String(), "codeVerified") {
			t.Fatalf("password reset with a 2FA-reset code = %d %s, want refused", w.Code, w.Body.String())
		}
	})

	t.Run("requesting a password reset keeps a pending 2FA-reset code", func(t *testing.T) {
		insert(t, "333333", service.ResetTokenTOTP)
		t.Setenv("CAPTCHA_BYPASS", "true")
		r, _ := newRequestWithSessionData("/api/auth/forgot-password", `{"email":"`+email+`","captcha":"x"}`, map[string]any{resetCaptchaKey: "ABCDE|7"})
		w := httptest.NewRecorder()
		h.ForgotPassword(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("forgot password = %d %s", w.Code, w.Body.String())
		}
		if !live(t, "333333") {
			t.Fatal("a password-reset request deleted the pending 2FA-reset code")
		}
	})
}

// Forgot-password answers an existing address as fast as an unknown one: the
// reset mail is sent in the background. It used to be sent before replying,
// so the SMTP exchange (up to the 30 s deadline) showed up in the response
// time for registered addresses only.
func TestForgotPasswordDoesNotWaitForTheMail(t *testing.T) {
	ctx, pool := inviteTestPool(t)
	const email = "reset-timing@handler.test"
	seedLoginUser(t, ctx, pool, email, "the-real-password", "")

	// An SMTP server that accepts the connection and never answers.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
	port := ln.Addr().(*net.TCPAddr).Port
	h := &AuthHandler{Pool: pool, SessionStore: session.NewStore(pool),
		Email: service.NewEmailService(&config.Config{SMTPHost: "127.0.0.1", SMTPPort: port, SMTPFrom: "x@example.org"})}

	t.Setenv("CAPTCHA_BYPASS", "true")
	r, _ := newRequestWithSessionData("/api/auth/forgot-password", `{"email":"`+email+`","captcha":"x"}`, map[string]any{resetCaptchaKey: "ABCDE|7"})
	w := httptest.NewRecorder()
	start := time.Now()
	h.ForgotPassword(w, r)
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("forgot password for a registered address took %v; the reply must not wait for SMTP", took)
	}
	if w.Code != http.StatusOK {
		t.Fatalf("forgot password = %d %s", w.Code, w.Body.String())
	}
}

// The 2FA-reset request step checks a password. It must not answer "2FA is
// not enabled" for a right password on an account without 2FA (that confirms
// the password), and wrong passwords count against the login's failure
// counters, which then close this step too.
func TestReset2FARequestIsNotAPasswordOracle(t *testing.T) {
	ctx, pool := inviteTestPool(t)
	freshLoginTracker(t)
	const plain = "reset2fa-plain@handler.test"
	const withTOTP = "reset2fa-totp@handler.test"
	seedLoginUser(t, ctx, pool, plain, "the-real-password", "")
	seedLoginUser(t, ctx, pool, withTOTP, "the-real-password", "JBSWY3DPEHPK3PXP")
	h := &AuthHandler{Pool: pool, SessionStore: session.NewStore(pool), Email: codeTestSMTP()}
	request := func(email, password string) *httptest.ResponseRecorder {
		r, _ := newRequestWithSessionData("/api/auth/reset-2fa",
			`{"step":"request","email":"`+email+`","password":"`+password+`"}`, map[string]any{})
		r.RemoteAddr = "198.51.100.23:4000"
		w := httptest.NewRecorder()
		h.Reset2FA(w, r)
		return w
	}

	right := request(plain, "the-real-password")
	wrong := request(plain, "a-wrong-password")
	if right.Code != wrong.Code || right.Body.String() != wrong.Body.String() {
		t.Fatalf("right password on a no-2FA account = %d %s; wrong password = %d %s; want identical answers",
			right.Code, right.Body.String(), wrong.Code, wrong.Body.String())
	}

	for i := 0; i < loginCaptchaThreshold; i++ {
		request(withTOTP, "a-wrong-password")
	}
	if !loginCaptchaRequired(&session.Session{Data: map[string]any{}}, withTOTP, "198.51.100.23") {
		t.Fatal("wrong passwords at the 2FA-reset step did not count toward the login captcha")
	}
	if w := request(withTOTP, "the-real-password"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("2FA-reset request after repeated wrong passwords = %d %s, want 429", w.Code, w.Body.String())
	}
}

// Registration does not say "account already exists" before the captcha: the
// credentials step answers a registered address exactly like a new one, so
// testing addresses costs a captcha each. The captcha step still refuses.
func TestRegistrationDoesNotRevealAccountsBeforeTheCaptcha(t *testing.T) {
	ctx, pool := inviteTestPool(t)
	const taken = "register-taken@handler.test"
	seedLoginUser(t, ctx, pool, taken, "the-real-password", "")
	h := &AuthHandler{Pool: pool, SessionStore: session.NewStore(pool), Email: service.NewEmailService(&config.Config{}),
		Cfg: &config.Config{EnableRegistration: "open"}, Settings: database.NewSettingsCache(pool)}
	register := func(email string) *httptest.ResponseRecorder {
		r, _ := newRequestWithSessionData("/api/auth/register",
			`{"step":"credentials","email":"`+email+`","password":"a-long-enough-password"}`, map[string]any{})
		w := httptest.NewRecorder()
		h.Register(w, r)
		return w
	}
	takenRes := register(taken)
	freshRes := register("register-fresh@handler.test")
	if takenRes.Code != freshRes.Code || takenRes.Code != http.StatusOK || !strings.Contains(takenRes.Body.String(), "requireCaptcha") {
		t.Fatalf("credentials step: registered address = %d %s, new address = %d %s; want the same captcha challenge",
			takenRes.Code, takenRes.Body.String(), freshRes.Code, freshRes.Body.String())
	}
}
