package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/session"
)

const aiKeyTestSecret = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

// INFRA-6: without a usable AI_KEY_ENCRYPTION_SECRET (the compose quickstart
// default) a personal AI key was stored in plaintext, reported as saved, and
// never usable: DecryptApiKey cannot read a plaintext value. A key is now
// stored encrypted or refused.
func TestAISettingsStoresPersonalKeysEncryptedOrNotAtAll(t *testing.T) {
	ctx, pool := v1TestDB(t)
	user := v1TestUser(t, ctx, pool, "ai-key-storage@handler.test")

	save := func(secret, body string) *httptest.ResponseRecorder {
		h := &SettingsHandler{Pool: pool, AIKeyEncryptSecret: secret}
		req := httptest.NewRequest(http.MethodPost, "/settings/ai", strings.NewReader(body))
		req = req.WithContext(middleware.WithTestUser(req.Context(), user))
		rec := httptest.NewRecorder()
		h.AISettings(rec, req)
		return rec
	}
	storedKey := func() *string {
		var k *string
		if err := pool.QueryRow(ctx, `SELECT ai_key FROM users WHERE id = $1`, user.ID).Scan(&k); err != nil {
			t.Fatal(err)
		}
		return k
	}

	for _, secret := range []string{"", "please-change-me"} {
		rec := save(secret, `{"ai_key":"sk-sweep-PLAINTEXT-1234","ai_provider":"openai"}`)
		if rec.Code != http.StatusConflict {
			t.Errorf("secret %q: saving a key = %d %s, want 409", secret, rec.Code, rec.Body.String())
		}
		if k := storedKey(); k != nil {
			t.Fatalf("secret %q: key stored without encryption: %q", secret, *k)
		}
	}

	// Provider and model still save without a secret; only the key needs it.
	if rec := save("", `{"ai_key":"","ai_provider":"claude"}`); rec.Code != http.StatusOK {
		t.Errorf("saving settings without a key = %d %s, want 200", rec.Code, rec.Body.String())
	}

	if rec := save(aiKeyTestSecret, `{"ai_key":"sk-sweep-PLAINTEXT-1234","ai_provider":"openai"}`); rec.Code != http.StatusOK {
		t.Fatalf("saving with a valid secret = %d %s", rec.Code, rec.Body.String())
	}
	k := storedKey()
	if k == nil || !service.IsEncryptedAPIKey(*k) || service.DecryptApiKey(*k, aiKeyTestSecret) != "sk-sweep-PLAINTEXT-1234" {
		t.Fatalf("stored key = %v, want ciphertext that decrypts to the saved key", k)
	}
}

// Settings disables the key field when the server cannot store one, so
// GET /api/settings has to say so.
func TestSettingsReportsWhetherPersonalKeysCanBeStored(t *testing.T) {
	ctx, pool := v1TestDB(t)
	user := v1TestUser(t, ctx, pool, "ai-key-me@handler.test")
	store := session.NewStore(pool)

	for _, tc := range []struct {
		secret string
		want   bool
	}{{"", false}, {"please-change-me", false}, {aiKeyTestSecret, true}} {
		me := Settings(pool, "", database.NewSettingsCache(pool), &config.Config{AIKeyEncryptSecret: tc.secret})
		h := session.Middleware(store)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			me(w, r.WithContext(middleware.WithTestUser(r.Context(), &model.User{ID: user.ID, Email: user.Email})))
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/settings", nil))
		var body struct {
			User struct {
				AIKeyStorageAvailable *bool `json:"aiKeyStorageAvailable"`
			} `json:"user"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.User.AIKeyStorageAvailable == nil {
			t.Fatalf("secret %q: /api/settings = %d %.200s", tc.secret, rec.Code, rec.Body.String())
		}
		if *body.User.AIKeyStorageAvailable != tc.want {
			t.Errorf("secret %q: aiKeyStorageAvailable = %v, want %v", tc.secret, *body.User.AIKeyStorageAvailable, tc.want)
		}
	}
}
