package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/config"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/session"
)

// Changing a credential ends what the old one could still do. An email change
// voids reset and verification codes mailed to the old address and signs out
// every other session; a password change voids reset codes; removing a
// passkey or unlinking an SSO identity signs out every other session (one of
// them may have been opened with it). The session the change is made from
// stays.
func TestCredentialChangesRevokeStaleState(t *testing.T) {
	ctx, pool := inviteTestPool(t)

	type fixture struct {
		id            int
		current, peer string
	}
	setup := func(t *testing.T, email string) fixture {
		t.Helper()
		id := seedLoginUser(t, ctx, pool, email, "the-real-password", "")
		f := fixture{id: id, current: "cur-" + strconv.Itoa(id), peer: "peer-" + strconv.Itoa(id)}
		for _, sid := range []string{f.current, f.peer} {
			b, _ := json.Marshal(map[string]any{"userId": id})
			if _, err := pool.Exec(ctx, `INSERT INTO "session"(sid, sess, expire) VALUES ($1, $2::json, $3)`, sid, string(b), time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() {
			pool.Exec(context.Background(), `DELETE FROM "session" WHERE sid = ANY($1)`, []string{f.current, f.peer})
		})
		// Tokens are globally unique, so each fixture gets its own.
		if _, err := pool.Exec(ctx, `INSERT INTO password_reset_tokens (user_id, token, expires_at) VALUES ($1, $2, NOW() + INTERVAL '30 minutes')`,
			id, strconv.Itoa(400000+id%100000)); err != nil {
			t.Fatal(err)
		}
		return f
	}
	sessionAlive := func(t *testing.T, sid string) bool {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM "session" WHERE sid = $1`, sid).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	liveResetCodes := func(t *testing.T, id int) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM password_reset_tokens WHERE user_id = $1 AND used = FALSE`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	asUser := func(f fixture, email, path, body string) *http.Request {
		r, sess := newRequestWithSessionData(path, body, map[string]any{"userId": f.id})
		sess.ID = f.current
		return r.WithContext(middleware.WithTestUser(r.Context(), &model.User{ID: f.id, Email: email}))
	}
	expectSignedOutElsewhere := func(t *testing.T, f fixture, what string) {
		t.Helper()
		if sessionAlive(t, f.peer) {
			t.Errorf("%s: another session of the account survived", what)
		}
		if !sessionAlive(t, f.current) {
			t.Errorf("%s: the session the change was made from was signed out", what)
		}
	}

	t.Run("email change", func(t *testing.T) {
		const email = "revoke-email@handler.test"
		// The account ends up at the new address, which the seed's cleanup
		// (by the old address) does not find.
		dropNew := func() {
			pool.Exec(context.Background(), `DELETE FROM users WHERE email = 'revoke-email-new@handler.test'`)
		}
		dropNew()
		t.Cleanup(dropNew)
		f := setup(t, email)
		code := strconv.Itoa(500000 + f.id%100000)
		if _, err := pool.Exec(ctx, `INSERT INTO email_verification_tokens (user_id, token, new_email, expires_at) VALUES ($1, $2, 'revoke-email-new@handler.test', NOW() + INTERVAL '30 minutes')`, f.id, code); err != nil {
			t.Fatal(err)
		}
		h := &AuthHandler{Pool: pool, Email: codeTestSMTP(), Cfg: &config.Config{}}
		r := asUser(f, email, "/settings/email/verify", `{"code":"`+code+`"}`)
		session.GetSession(r).Set("pendingEmailChange", "revoke-email-new@handler.test")
		session.GetSession(r).Set("pendingEmailChangeCreatedAt", time.Now().Unix())
		w := httptest.NewRecorder()
		h.EmailChangeVerify(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("email change = %d %s", w.Code, w.Body.String())
		}
		if n := liveResetCodes(t, f.id); n != 0 {
			t.Errorf("email change left %d reset codes mailed to the old address", n)
		}
		expectSignedOutElsewhere(t, f, "email change")
	})

	t.Run("password change", func(t *testing.T) {
		const email = "revoke-password@handler.test"
		f := setup(t, email)
		h := &SettingsHandler{Pool: pool}
		w := httptest.NewRecorder()
		h.Password(w, asUser(f, email, "/settings/password", `{"new_password":"another-long-password","confirm_password":"another-long-password"}`))
		if w.Code != http.StatusOK {
			t.Fatalf("password change = %d %s", w.Code, w.Body.String())
		}
		if n := liveResetCodes(t, f.id); n != 0 {
			t.Errorf("password change left %d reset codes usable", n)
		}
	})

	t.Run("passkey removal", func(t *testing.T) {
		const email = "revoke-passkey@handler.test"
		f := setup(t, email)
		pkID := seedPasskeyRow(t, ctx, pool, f.id)
		h := &PasskeyHandler{Pool: pool}
		w := httptest.NewRecorder()
		h.Delete(w, asUser(f, email, "/settings/passkeys/delete", `{"id":`+strconv.Itoa(pkID)+`}`))
		if w.Code != http.StatusOK {
			t.Fatalf("passkey delete = %d %s", w.Code, w.Body.String())
		}
		expectSignedOutElsewhere(t, f, "passkey removal")
	})

	t.Run("SSO unlink", func(t *testing.T) {
		const email = "revoke-sso@handler.test"
		f := setup(t, email)
		var linkID int
		if err := pool.QueryRow(ctx, `INSERT INTO user_oidc_accounts (user_id, provider, subject, email) VALUES ($1, 'revoke-idp', 'sub-revoke', $2) RETURNING id`, f.id, email).Scan(&linkID); err != nil {
			t.Fatal(err)
		}
		h := &OIDCHandler{Pool: pool, Cfg: &config.Config{}}
		w := httptest.NewRecorder()
		h.Unlink(w, asUser(f, email, "/settings/oidc/unlink", `{"id":`+strconv.Itoa(linkID)+`}`))
		if w.Code != http.StatusOK {
			t.Fatalf("unlink = %d %s", w.Code, w.Body.String())
		}
		expectSignedOutElsewhere(t, f, "SSO unlink")
	})
}

func seedPasskeyRow(t *testing.T, ctx context.Context, pool *pgxpool.Pool, userID int) int {
	t.Helper()
	cred := []byte("revoke-cred-" + strconv.Itoa(userID))
	if err := service.CreatePasskey(ctx, pool, userID, cred, []byte{1}, "none", "internal", "test", 0, make([]byte, 16), false, false); err != nil {
		t.Fatal(err)
	}
	var id int
	if err := pool.QueryRow(ctx, `SELECT id FROM user_passkeys WHERE credential_id = $1`, cred).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}
