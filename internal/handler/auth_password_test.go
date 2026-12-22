package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"schautrack/internal/config"
	"schautrack/internal/service"

	"schautrack/internal/session"
)

type fakeResetTokenExecutor struct {
	tag   pgconn.CommandTag
	err   error
	query string
	args  []any
}

func (f *fakeResetTokenExecutor) Exec(_ context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	f.query = query
	f.args = args
	return f.tag, f.err
}

func TestConsumePasswordResetToken(t *testing.T) {
	t.Run("consumes one current unused token", func(t *testing.T) {
		fake := &fakeResetTokenExecutor{tag: pgconn.NewCommandTag("UPDATE 1")}
		if err := consumePasswordResetToken(context.Background(), fake, 17, 42); err != nil {
			t.Fatalf("consumePasswordResetToken: %v", err)
		}
		for _, guard := range []string{"user_id = $2", "used = FALSE", "expires_at > NOW()"} {
			if !strings.Contains(fake.query, guard) {
				t.Errorf("query missing guard %q: %s", guard, fake.query)
			}
		}
		if len(fake.args) != 2 || fake.args[0] != 17 || fake.args[1] != 42 {
			t.Errorf("args = %#v, want [17 42]", fake.args)
		}
	})

	t.Run("rejects expired or already consumed token", func(t *testing.T) {
		fake := &fakeResetTokenExecutor{tag: pgconn.NewCommandTag("UPDATE 0")}
		err := consumePasswordResetToken(context.Background(), fake, 17, 42)
		if !errors.Is(err, errResetTokenNoLongerValid) {
			t.Fatalf("error = %v, want errResetTokenNoLongerValid", err)
		}
	})

	t.Run("propagates database errors", func(t *testing.T) {
		want := errors.New("database unavailable")
		fake := &fakeResetTokenExecutor{err: want}
		if err := consumePasswordResetToken(context.Background(), fake, 17, 42); !errors.Is(err, want) {
			t.Fatalf("error = %v, want %v", err, want)
		}
	})
}

// newRequestWithSessionData builds a POST request whose context carries the
// given session, and returns both the request and the session so the test can
// inspect counter state after the handler runs.
func newRequestWithSessionData(url, body string, data map[string]any) (*http.Request, *session.Session) {
	r := httptest.NewRequest("POST", url, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	sess := &session.Session{
		ID:     "test-session-id",
		Data:   data,
		MaxAge: session.AnonMaxAge,
	}
	ctx := session.WithTestSession(r.Context(), sess)
	return r.WithContext(ctx), sess
}

// TestResetPassword_LockoutRejectsValidCode proves the per-session attempt
// counter locks the reset flow after 5 failed attempts: once resetAttempts is
// at the cap, even a would-be-valid code is rejected with 429 *before* any DB
// lookup (a nil pool would panic if the guard did not short-circuit first).
func TestResetPassword_LockoutRejectsValidCode(t *testing.T) {
	h := &AuthHandler{Pool: nil} // nil pool: any DB access after the guard would panic

	body := `{"code":"123456","password":"","confirm_password":""}`
	r, sess := newRequestWithSessionData("/api/auth/reset-password", body, map[string]any{
		"resetEmail":        "victim@example.com",
		"resetCodeVerified": false,
		"resetAttempts":     5,
	})
	w := httptest.NewRecorder()

	h.ResetPassword(w, r)

	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusTooManyRequests)
	}
	var resp map[string]any
	json.Unmarshal(w.Body.Bytes(), &resp)
	if msg, _ := resp["error"].(string); !strings.Contains(msg, "Too many attempts") {
		t.Errorf("error = %q, want message about too many attempts", msg)
	}
	// The guard returns before incrementing, so the counter stays at the cap.
	if attempts, _ := sess.GetInt("resetAttempts"); attempts != 5 {
		t.Errorf("resetAttempts = %d, want 5", attempts)
	}
}

// TestResetPassword_UnderLimitNotLocked proves the threshold is exactly 5:
// at 4 recorded attempts the flow is NOT locked and proceeds past the guard to
// normal validation (here, an empty code -> 400 "Code is required.").
func TestResetPassword_UnderLimitNotLocked(t *testing.T) {
	h := &AuthHandler{Pool: nil}

	body := `{"code":"","password":"","confirm_password":""}`
	r, _ := newRequestWithSessionData("/api/auth/reset-password", body, map[string]any{
		"resetEmail":        "user@example.com",
		"resetCodeVerified": false,
		"resetAttempts":     4,
	})
	w := httptest.NewRecorder()

	h.ResetPassword(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d (not locked out)", w.Code, http.StatusBadRequest)
	}
	var resp map[string]any
	json.Unmarshal(w.Body.Bytes(), &resp)
	if msg, _ := resp["error"].(string); !strings.Contains(msg, "Code is required") {
		t.Errorf("error = %q, want message about code required", msg)
	}
}

// TestResetPassword_NoSession rejects requests without an active reset session.
func TestResetPassword_NoSession(t *testing.T) {
	h := &AuthHandler{Pool: nil}

	body := `{"code":"123456"}`
	r, _ := newRequestWithSessionData("/api/auth/reset-password", body, map[string]any{})
	w := httptest.NewRecorder()

	h.ResetPassword(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
	var resp map[string]any
	json.Unmarshal(w.Body.Bytes(), &resp)
	if msg, _ := resp["error"].(string); !strings.Contains(msg, "No reset session") {
		t.Errorf("error = %q, want message about no reset session", msg)
	}
}

// A new reset email is a new code (ForgotPassword deletes the old unused
// ones), so it starts a fresh count of attempts. The counter used to survive
// the request: someone who mistyped five times and asked for a new email got
// "Too many attempts" for the code they had just been sent.
func TestForgotPasswordRestartsTheAttemptCount(t *testing.T) {
	e := newV1Env(t)
	h := &AuthHandler{Pool: e.Pool, Email: service.NewEmailService(&config.Config{SMTPHost: "smtp.invalid", SMTPFrom: "x@example.test"})}

	r, sess := newRequestWithSessionData("/api/auth/forgot-password",
		`{"email":"nobody@reset.test","captcha":"42"}`, map[string]any{
			resetCaptchaKey:     "42",
			"resetEmail":        "nobody@reset.test",
			"resetCodeVerified": false,
			"resetAttempts":     5,
		})
	w := httptest.NewRecorder()
	h.ForgotPassword(w, r.WithContext(session.WithTestSession(e.Ctx, sess)))
	if w.Code != http.StatusOK {
		t.Fatalf("forgot-password: status %d, body %s", w.Code, w.Body.String())
	}
	if attempts, _ := sess.GetInt("resetAttempts"); attempts != 0 {
		t.Errorf("resetAttempts = %d after a new reset email, want 0 (a new code, a new count)", attempts)
	}
}

