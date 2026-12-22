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

// TestResetPassword_LockoutRejectsValidCode proves the account's attempt
// counter locks the reset flow after MaxCodeAttempts failed guesses: at the
// cap even the right code is refused with 429. The counter is in the
// database, so it is the same for every session (code_attempts_test.go
// covers concurrency).
func TestResetPassword_LockoutRejectsValidCode(t *testing.T) {
	ctx, pool := inviteTestPool(t)
	uid := seedCodeUser(t, ctx, pool, "reset-lockout@example.org", true)
	if _, err := pool.Exec(ctx, `INSERT INTO password_reset_tokens (user_id, token, expires_at) VALUES ($1, '123457', NOW() + interval '30 min')`, uid); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < service.MaxCodeAttempts; i++ {
		if _, err := service.ClaimCodeAttempt(ctx, pool, uid, service.CodePurposeReset); err != nil {
			t.Fatal(err)
		}
	}
	h := &AuthHandler{Pool: pool}

	body := `{"code":"123457","password":"","confirm_password":""}`
	r, sess := newRequestWithSessionData("/api/auth/reset-password", body, map[string]any{
		"resetEmail":        "reset-lockout@example.org",
		"resetCodeVerified": false,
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
	if v, _ := sess.Data["resetCodeVerified"].(bool); v {
		t.Error("the session was marked code-verified despite the lockout")
	}
}

// TestResetPassword_UnderLimitNotLocked: an empty code is answered with 400
// "Code is required." before any lookup.
func TestResetPassword_UnderLimitNotLocked(t *testing.T) {
	h := &AuthHandler{Pool: nil}

	body := `{"code":"","password":"","confirm_password":""}`
	r, _ := newRequestWithSessionData("/api/auth/reset-password", body, map[string]any{
		"resetEmail":        "user@example.com",
		"resetCodeVerified": false,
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
