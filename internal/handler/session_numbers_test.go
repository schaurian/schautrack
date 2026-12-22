package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/config"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/session"
)

// storeSessionRow writes a session row the way an earlier request would have,
// so the handler under test reads it back through Store.Load (which decodes
// numbers as json.Number).
func storeSessionRow(t *testing.T, ctx context.Context, pool *pgxpool.Pool, sid string, data map[string]any) {
	t.Helper()
	b, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO "session"(sid, sess, expire) VALUES ($1, $2::json, $3)
		ON CONFLICT (sid) DO UPDATE SET sess = $2::json, expire = $3`, sid, string(b), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Exec(context.Background(), `DELETE FROM "session" WHERE sid = $1`, sid) })
}

// Timestamps kept in the session come back from the store as json.Number,
// so the `.(float64)` reads these timers used were always 0: the 5-minute
// resend cooldown never fired, and the 30-minute expiry of a pending email
// change and of a pending registration was skipped.
func TestSessionTimersSurviveTheStoreRoundTrip(t *testing.T) {
	ctx, pool := inviteTestPool(t)
	store := session.NewStore(pool)
	smtp := service.NewEmailService(&config.Config{SMTPHost: "127.0.0.1", SMTPPort: 1, SMTPFrom: "x@example.org"})
	ah := &AuthHandler{Pool: pool, SessionStore: store, Email: smtp}

	serve := func(h http.HandlerFunc, path, sid, body string, user *model.User) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: session.CookieName, Value: sid})
		if user != nil {
			r = r.WithContext(middleware.WithTestUser(r.Context(), user))
		}
		w := httptest.NewRecorder()
		session.Middleware(store)(h).ServeHTTP(w, r)
		return w
	}

	t.Run("resend cooldown", func(t *testing.T) {
		const sid = "session-numbers-resend"
		storeSessionRow(t, ctx, pool, sid, map[string]any{
			"verifyEmail": "numbers@handler.test", "resendAttempts": 1,
			"lastResendAt": time.Now().Unix(),
		})
		w := serve(ah.VerifyEmailResend, "/auth/verify-email/resend", sid, `{"captcha":"x"}`, nil)
		if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "Please wait") {
			t.Fatalf("resend right after a resend = %d %s, want 429 Please wait", w.Code, w.Body.String())
		}
	})

	t.Run("pending email change expires", func(t *testing.T) {
		const sid = "session-numbers-email-change"
		storeSessionRow(t, ctx, pool, sid, map[string]any{
			"userId": 1, "pendingEmailChange": "new@handler.test",
			"pendingEmailChangeCreatedAt": time.Now().Add(-2 * time.Hour).Unix(),
		})
		w := serve(ah.EmailChangeVerify, "/settings/email/verify", sid, `{"code":"123456"}`, &model.User{ID: 1, Email: "old@handler.test"})
		if !strings.Contains(w.Body.String(), "Email change request expired") {
			t.Fatalf("2-hour-old email change = %d %s, want the expired answer", w.Code, w.Body.String())
		}
	})

	t.Run("pending registration expires", func(t *testing.T) {
		const sid = "session-numbers-registration"
		storeSessionRow(t, ctx, pool, sid, map[string]any{
			"pendingRegistration": map[string]any{
				"email": "numbers-reg@handler.test", "hash": "x", "timezone": "UTC",
				"createdAt": time.Now().Add(-2 * time.Hour).Unix(),
			},
		})
		w := serve(ah.Register, "/api/auth/register", sid, `{"step":"captcha","captcha":"x"}`, nil)
		if !strings.Contains(w.Body.String(), "Registration session expired") {
			t.Fatalf("2-hour-old pending registration = %d %s, want the expired answer", w.Code, w.Body.String())
		}
	})
}

func TestNumberInt64(t *testing.T) {
	for _, v := range []any{float64(1700000000), 1700000000, int64(1700000000), json.Number("1700000000"), json.Number("1700000000.0")} {
		if got, ok := session.NumberInt64(v); !ok || got != 1700000000 {
			t.Errorf("NumberInt64(%T %v) = %d, %v", v, v, got, ok)
		}
	}
	if _, ok := session.NumberInt64("1700000000"); ok {
		t.Error("NumberInt64 accepted a string")
	}
}
