package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"

	"schautrack/internal/config"
	"schautrack/internal/middleware"
	"schautrack/internal/service"
	"schautrack/internal/session"
)

// codeTestSMTP makes EmailService.IsConfigured() true. Nothing in these tests
// reaches a send.
func codeTestSMTP() *service.EmailService {
	return service.NewEmailService(&config.Config{SMTPHost: "127.0.0.1", SMTPPort: 1, SMTPFrom: "x@example.org"})
}

// seedCodeSession writes a session row directly, so requests go through the
// real session middleware and DB-backed store (load, modify, save), which is
// where a session-held counter lost its updates.
func seedCodeSession(t *testing.T, ctx context.Context, pool *pgxpool.Pool, sid string, data map[string]any) {
	t.Helper()
	b, _ := json.Marshal(data)
	if _, err := pool.Exec(ctx, `INSERT INTO "session"(sid, sess, expire) VALUES ($1, $2::json, $3)
		ON CONFLICT (sid) DO UPDATE SET sess = $2::json, expire = $3`, sid, string(b), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM "session" WHERE sid = $1`, sid) })
}

type codeResult struct {
	status int
	body   string
}

// postConcurrently fires every body at once on the same session cookie.
func postConcurrently(h http.Handler, path, sid string, bodies []string) []codeResult {
	var mu sync.Mutex
	var out []codeResult
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, b := range bodies {
		wg.Add(1)
		go func(b string) {
			defer wg.Done()
			r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(b))
			r.Header.Set("Content-Type", "application/json")
			r.AddCookie(&http.Cookie{Name: session.CookieName, Value: sid})
			w := httptest.NewRecorder()
			<-start
			h.ServeHTTP(w, r)
			res, _ := io.ReadAll(w.Result().Body)
			mu.Lock()
			out = append(out, codeResult{w.Code, string(res)})
			mu.Unlock()
		}(b)
	}
	close(start)
	wg.Wait()
	return out
}

func seedCodeUser(t *testing.T, ctx context.Context, pool *pgxpool.Pool, email string, verified bool) int {
	t.Helper()
	cleanup := func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM users WHERE email = $1`, email)
	}
	cleanup()
	var uid int
	if err := pool.QueryRow(ctx, `INSERT INTO users (email, password_hash, email_verified) VALUES ($1, 'x', $2) RETURNING id`,
		email, verified).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	return uid
}

// TestCodeAttemptCapHoldsUnderConcurrencyAndAcrossSessions covers AUTH-4:
// every code-entry endpoint caps guesses per account in the database. Twelve
// parallel wrong guesses on one cookie must get at most MaxCodeAttempts code
// checks, and a fresh cookie must not start the count again.
func TestCodeAttemptCapHoldsUnderConcurrencyAndAcrossSessions(t *testing.T) {
	ctx, pool := inviteTestPool(t)
	store := session.NewStore(pool)

	totpKey, err := totp.Generate(totp.GenerateOpts{Issuer: "schautrack-test", AccountName: "code-2fa@example.org"})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		email   string
		path    string
		setup   func(t *testing.T, uid int) map[string]any
		handler func(ah *AuthHandler) http.Handler
		body    func(i int) string
		// refused reports whether a response came from the cap rather than
		// from checking the code.
		refused func(r codeResult) bool
	}{
		{
			name:  "verify-email",
			email: "code-verify@example.org",
			path:  "/api/auth/verify-email",
			setup: func(t *testing.T, uid int) map[string]any {
				if _, err := pool.Exec(ctx, `INSERT INTO email_verification_tokens (user_id, token, expires_at) VALUES ($1, '987654', NOW() + interval '30 min')`, uid); err != nil {
					t.Fatal(err)
				}
				return map[string]any{"verifyEmail": "code-verify@example.org"}
			},
			handler: func(ah *AuthHandler) http.Handler { return http.HandlerFunc(ah.VerifyEmail) },
			body:    func(i int) string { return fmt.Sprintf(`{"code":"%06d"}`, 100000+i) },
			refused: func(r codeResult) bool { return r.status == http.StatusTooManyRequests },
		},
		{
			name:  "email-change-verify",
			email: "code-echange@example.org",
			path:  "/settings/email/verify",
			setup: func(t *testing.T, uid int) map[string]any {
				if _, err := pool.Exec(ctx, `INSERT INTO email_verification_tokens (user_id, token, expires_at, new_email) VALUES ($1, '876543', NOW() + interval '30 min', 'code-echange-new@example.org')`, uid); err != nil {
					t.Fatal(err)
				}
				return map[string]any{"userId": uid, "pendingEmailChange": "code-echange-new@example.org", "pendingEmailChangeCreatedAt": float64(time.Now().Unix())}
			},
			handler: func(ah *AuthHandler) http.Handler {
				return middleware.AttachUser(pool)(middleware.RequireLogin(http.HandlerFunc(ah.EmailChangeVerify)))
			},
			body:    func(i int) string { return fmt.Sprintf(`{"code":"%06d"}`, 100000+i) },
			refused: func(r codeResult) bool { return r.status == http.StatusTooManyRequests },
		},
		{
			name:  "reset-password",
			email: "code-reset@example.org",
			path:  "/api/auth/reset-password",
			setup: func(t *testing.T, uid int) map[string]any {
				if _, err := pool.Exec(ctx, `INSERT INTO password_reset_tokens (user_id, token, expires_at) VALUES ($1, '765432', NOW() + interval '30 min')`, uid); err != nil {
					t.Fatal(err)
				}
				return map[string]any{"resetEmail": "code-reset@example.org", "resetCodeVerified": false}
			},
			handler: func(ah *AuthHandler) http.Handler { return http.HandlerFunc(ah.ResetPassword) },
			body:    func(i int) string { return fmt.Sprintf(`{"code":"%06d"}`, 100000+i) },
			refused: func(r codeResult) bool { return r.status == http.StatusTooManyRequests },
		},
		{
			name:  "reset-2fa-verify",
			email: "code-reset2fa@example.org",
			path:  "/api/auth/reset-2fa",
			setup: func(t *testing.T, uid int) map[string]any {
				if _, err := pool.Exec(ctx, `INSERT INTO password_reset_tokens (user_id, token, expires_at) VALUES ($1, '654321', NOW() + interval '15 min')`, uid); err != nil {
					t.Fatal(err)
				}
				return map[string]any{"reset2faUserId": uid}
			},
			handler: func(ah *AuthHandler) http.Handler { return http.HandlerFunc(ah.Reset2FA) },
			body:    func(i int) string { return fmt.Sprintf(`{"step":"verify","code":"%06d"}`, 100000+i) },
			refused: func(r codeResult) bool { return r.status == http.StatusTooManyRequests },
		},
		{
			name:  "login-2fa",
			email: "code-2fa@example.org",
			path:  "/api/auth/login",
			setup: func(t *testing.T, uid int) map[string]any {
				if _, err := pool.Exec(ctx, `UPDATE users SET totp_enabled = TRUE, totp_secret = $2 WHERE id = $1`, uid, totpKey.Secret()); err != nil {
					t.Fatal(err)
				}
				return map[string]any{"pendingUserId": uid}
			},
			handler: func(ah *AuthHandler) http.Handler { return http.HandlerFunc(ah.Login) },
			// Not digits: can never be a valid TOTP or backup code.
			body:    func(i int) string { return fmt.Sprintf(`{"token":"wrong%02d"}`, i) },
			refused: func(r codeResult) bool { return strings.Contains(r.body, "Please try again later.") },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			uid := seedCodeUser(t, ctx, pool, tc.email, true)
			data := tc.setup(t, uid)
			ah := &AuthHandler{Pool: pool, SessionStore: store, Email: codeTestSMTP(), Cfg: &config.Config{}}
			h := session.Middleware(store)(tc.handler(ah))

			sid := "code-cap-" + tc.name
			seedCodeSession(t, ctx, pool, sid, data)
			var bodies []string
			for i := 0; i < 12; i++ {
				bodies = append(bodies, tc.body(i))
			}
			checked := 0
			for _, r := range postConcurrently(h, tc.path, sid, bodies) {
				if !tc.refused(r) {
					checked++
				}
			}
			if checked > service.MaxCodeAttempts {
				t.Errorf("12 parallel wrong guesses: %d were checked against the code, want at most %d", checked, service.MaxCodeAttempts)
			}

			// A brand-new session for the same account starts from the same
			// database counter, not from zero.
			fresh := "code-cap-fresh-" + tc.name
			seedCodeSession(t, ctx, pool, fresh, data)
			r := postConcurrently(h, tc.path, fresh, []string{tc.body(99)})[0]
			if !tc.refused(r) {
				t.Errorf("guess on a fresh session after the cap: got %d %s, want the cap's refusal", r.status, r.body)
			}
		})
	}
}

// TestClaimCodeAttemptIsAtomic: fifty simultaneous claims for one account
// admit exactly MaxCodeAttempts; an expired window starts again; a reset
// clears the counter.
func TestClaimCodeAttemptIsAtomic(t *testing.T) {
	ctx, pool := inviteTestPool(t)
	uid := seedCodeUser(t, ctx, pool, "code-claim@example.org", true)

	var wg sync.WaitGroup
	var mu sync.Mutex
	admitted := 0
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := service.ClaimCodeAttempt(ctx, pool, uid, service.CodePurposeVerifyEmail)
			if err != nil {
				t.Error(err)
				return
			}
			if ok {
				mu.Lock()
				admitted++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if admitted != service.MaxCodeAttempts {
		t.Fatalf("50 concurrent claims admitted %d, want exactly %d", admitted, service.MaxCodeAttempts)
	}

	// Another purpose has its own counter.
	if ok, err := service.ClaimCodeAttempt(ctx, pool, uid, service.CodePurposeEmailChange); err != nil || !ok {
		t.Fatalf("other purpose refused: ok=%v err=%v", ok, err)
	}

	// An expired window starts over.
	if _, err := pool.Exec(ctx, `UPDATE auth_code_attempts SET window_start = NOW() - interval '31 minutes' WHERE user_id = $1 AND purpose = $2`,
		uid, service.CodePurposeVerifyEmail); err != nil {
		t.Fatal(err)
	}
	if ok, err := service.ClaimCodeAttempt(ctx, pool, uid, service.CodePurposeVerifyEmail); err != nil || !ok {
		t.Fatalf("claim after the window expired: ok=%v err=%v, want admitted", ok, err)
	}

	// A reset clears it.
	for i := 0; i < service.MaxCodeAttempts; i++ {
		_, _ = service.ClaimCodeAttempt(ctx, pool, uid, service.CodePurposeVerifyEmail)
	}
	if err := service.ResetCodeAttempts(ctx, pool, uid, service.CodePurposeVerifyEmail); err != nil {
		t.Fatal(err)
	}
	if ok, err := service.ClaimCodeAttempt(ctx, pool, uid, service.CodePurposeVerifyEmail); err != nil || !ok {
		t.Fatalf("claim after reset: ok=%v err=%v, want admitted", ok, err)
	}
}

// TestNewVerificationCodeInvalidatesOlderOnes: re-requesting a code must not
// add guesses against a growing set of live codes, and a registration code
// check ignores email-change codes.
func TestNewVerificationCodeInvalidatesOlderOnes(t *testing.T) {
	ctx, pool := inviteTestPool(t)
	uid := seedCodeUser(t, ctx, pool, "code-reissue@example.org", false)
	ah := &AuthHandler{Pool: pool}

	first, err := issueVerificationCode(ctx, pool, uid)
	if err != nil {
		t.Fatal(err)
	}
	second, err := issueVerificationCode(ctx, pool, uid)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Skip("two random codes collided; rerun")
	}
	if msg, _ := ah.consumeVerificationCode(ctx, uid, first); msg == "" {
		t.Fatal("the first code still verified the account after a second one was issued")
	}

	if _, err := pool.Exec(ctx, `INSERT INTO email_verification_tokens (user_id, token, expires_at, new_email) VALUES ($1, '135799', NOW() + interval '30 min', 'other@example.org')`, uid); err != nil {
		t.Fatal(err)
	}
	if msg, _ := ah.consumeVerificationCode(ctx, uid, "135799"); msg == "" {
		t.Fatal("an email-change code verified the registration")
	}

	if msg, _ := ah.consumeVerificationCode(ctx, uid, second); msg != "" {
		t.Fatalf("the current code was refused: %s", msg)
	}
	var verified bool
	if err := pool.QueryRow(ctx, `SELECT email_verified FROM users WHERE id = $1`, uid).Scan(&verified); err != nil || !verified {
		t.Fatalf("email_verified=%v err=%v after the current code", verified, err)
	}
}

// TestVerifyEmailBurstDoesNotStarvePool covers AUTH-3. Twice the pool size of
// concurrent wrong codes on one session must not stop an unrelated query
// from getting a connection. Before the fix each request held a transaction
// connection while its reply waited for a second one to save the session, so
// MaxConns requests wedged the whole pool until the clients went away.
func TestVerifyEmailBurstDoesNotStarvePool(t *testing.T) {
	ctx, pool := inviteTestPool(t)
	uid := seedCodeUser(t, ctx, pool, "code-burst@example.org", false)
	if _, err := pool.Exec(ctx, `INSERT INTO email_verification_tokens (user_id, token, expires_at) VALUES ($1, '246810', NOW() + interval '30 min')`, uid); err != nil {
		t.Fatal(err)
	}
	sid := "code-burst-sid"
	seedCodeSession(t, ctx, pool, sid, map[string]any{"verifyEmail": "code-burst@example.org"})
	store := session.NewStore(pool)
	ah := &AuthHandler{Pool: pool, SessionStore: store, Email: codeTestSMTP()}
	h := session.Middleware(store)(http.HandlerFunc(ah.VerifyEmail))

	attackCtx, cancelAttack := context.WithCancel(context.Background())
	defer cancelAttack()
	n := 2 * int(pool.Config().MaxConns)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			r := httptest.NewRequest(http.MethodPost, "/api/auth/verify-email",
				strings.NewReader(fmt.Sprintf(`{"code":"%06d"}`, 100000+i))).WithContext(attackCtx)
			r.Header.Set("Content-Type", "application/json")
			r.AddCookie(&http.Cookie{Name: session.CookieName, Value: sid})
			h.ServeHTTP(httptest.NewRecorder(), r)
		}(i)
	}
	close(start)
	time.Sleep(2 * time.Second)

	qctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var one int
	err := pool.QueryRow(qctx, `SELECT 1`).Scan(&one)
	cancelAttack()
	wg.Wait()
	if err != nil {
		t.Fatalf("an unrelated query could not get a connection while %d wrong codes were in flight: %v", n, err)
	}
}
