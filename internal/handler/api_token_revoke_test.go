package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
)

// An API token is a sign-in that survives any password. Account recovery
// (password reset, 2FA reset: invalidateUserSessions with no session kept)
// revokes them all, so a token minted by whoever held the old credentials
// stops working. A password change from settings revokes them when asked to.
func TestCredentialRecoveryRevokesAPITokens(t *testing.T) {
	ctx, pool := inviteTestPool(t)
	id := seedLoginUser(t, ctx, pool, "token-recovery@handler.test", "the-real-password", "")

	mint := func(t *testing.T) string {
		t.Helper()
		_, raw, err := service.CreateAPIToken(ctx, pool, id, "intruder", []string{"entries:read"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	alive := func(t *testing.T, raw string) bool {
		t.Helper()
		tok, err := service.AuthenticateAPIToken(ctx, pool, raw)
		return err == nil && tok != nil && tok.Active(time.Now())
	}

	t.Run("recovery revokes every token", func(t *testing.T) {
		a, b := mint(t), mint(t)
		if err := invalidateUserSessions(ctx, pool, id, ""); err != nil {
			t.Fatal(err)
		}
		if alive(t, a) || alive(t, b) {
			t.Fatal("an API token still authenticates after account recovery")
		}
	})

	changePassword := func(t *testing.T, body string) *httptest.ResponseRecorder {
		t.Helper()
		h := &SettingsHandler{Pool: pool}
		r, _ := newRequestWithSessionData("/settings/password", body, map[string]any{"userId": id})
		r = r.WithContext(middleware.WithTestUser(r.Context(), &model.User{ID: id, Email: "token-recovery@handler.test"}))
		w := httptest.NewRecorder()
		h.Password(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("password change = %d %s", w.Code, w.Body.String())
		}
		return w
	}

	t.Run("password change revokes tokens when asked", func(t *testing.T) {
		raw := mint(t)
		w := changePassword(t, `{"new_password":"another-long-password","confirm_password":"another-long-password","revoke_api_tokens":true}`)
		if alive(t, raw) {
			t.Fatalf("token still authenticates after a password change with revoke_api_tokens; response %s", w.Body.String())
		}
	})

	t.Run("password change keeps tokens when not asked", func(t *testing.T) {
		raw := mint(t)
		changePassword(t, `{"new_password":"a-third-long-password","confirm_password":"a-third-long-password"}`)
		if !alive(t, raw) {
			t.Fatal("token revoked although revoke_api_tokens was not set")
		}
	})
}
