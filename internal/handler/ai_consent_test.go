package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/service"
)

// AI photo consent (design review r1, P1 #3): every client names the provider a
// food photo goes to and asks once before the first estimate. Consent names a
// provider, so switching provider asks again, and it belongs to one account.

func consentEnv(t *testing.T) (*v1Env, *EntriesHandler) {
	t.Helper()
	e := newV1Env(t)
	entries := &EntriesHandler{Pool: e.Pool, Cfg: &config.Config{}, Settings: database.NewSettingsCache(e.Pool)}
	h := &V1Handler{Pool: e.Pool, BuildVersion: "test", AIUsage: entries.AIUsageV1, AIProvider: entries.AIProviderKey}
	r := chi.NewRouter()
	r.Mount("/api/v1", h.MountAPIV1(e.Pool))
	e.Router = r
	return e, entries
}

func (e *v1Env) storedConsent(userID int) *string {
	e.t.Helper()
	var p *string
	if err := e.Pool.QueryRow(e.Ctx, `SELECT ai_photo_consent_provider FROM users WHERE id = $1`, userID).Scan(&p); err != nil {
		e.t.Fatal(err)
	}
	return p
}

func TestMePhotoConsentNamesTheProviderAndFollowsIt(t *testing.T) {
	e, _ := consentEnv(t)
	other, _ := e.seedUser("-other")
	if _, err := e.Pool.Exec(e.Ctx,
		`UPDATE users SET preferred_ai_provider = 'gemini', ai_key = 'sk-test' WHERE id = ANY($1)`,
		[]int{e.UserID, other}); err != nil {
		t.Fatal(err)
	}
	tok := e.token(service.ScopeSettingsWrite)

	ai := e.me(tok).User.AI
	if ai.Provider == nil || *ai.Provider != "Google Gemini" {
		t.Fatalf("provider = %v, want the configured provider's name \"Google Gemini\"", ai.Provider)
	}
	if ai.PhotoConsent {
		t.Fatal("photo_consent is true before the user was ever asked")
	}

	if got := e.patchMe(tok, `{"ai_photo_consent":true}`).User.AI; !got.PhotoConsent {
		t.Fatalf("after consenting: photo_consent = false (ai = %+v)", got)
	}
	if p := e.storedConsent(e.UserID); p == nil || *p != "gemini" {
		t.Errorf("stored consent = %v, want the provider key gemini", p)
	}
	if p := e.storedConsent(other); p != nil {
		t.Errorf("another account's consent = %q, want untouched (nil)", *p)
	}

	// Consent to Google does not cover Anthropic.
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET preferred_ai_provider = 'claude' WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	ai = e.me(tok).User.AI
	if ai.Provider == nil || *ai.Provider != "Anthropic" || ai.PhotoConsent {
		t.Errorf("after switching to claude: provider %v consent %v, want Anthropic and not consented", ai.Provider, ai.PhotoConsent)
	}

	if got := e.patchMe(tok, `{"ai_photo_consent":false}`).User.AI; got.PhotoConsent {
		t.Error("withdrawn consent still reads true")
	}
	if p := e.storedConsent(e.UserID); p != nil {
		t.Errorf("withdrawn consent stored as %q, want NULL", *p)
	}

	// Nothing configured: nothing to consent to.
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET preferred_ai_provider = NULL WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	requireProblem(t, e.patch("/api/v1/me", tok, `{"ai_photo_consent":true}`), http.StatusUnprocessableEntity)
}

func TestSessionPhotoConsentIsStoredForTheSignedInUser(t *testing.T) {
	e, entries := consentEnv(t)
	other, _ := e.seedUser("-other")
	if _, err := e.Pool.Exec(e.Ctx,
		`UPDATE users SET preferred_ai_provider = 'openai' WHERE id = ANY($1)`, []int{e.UserID, other}); err != nil {
		t.Fatal(err)
	}
	user, err := middleware.GetUserByID(e.Ctx, e.Pool, e.UserID)
	if err != nil {
		t.Fatal(err)
	}
	post := func(body string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/ai/consent", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(middleware.WithTestUser(req.Context(), user))
		rec := httptest.NewRecorder()
		entries.AIPhotoConsent(rec, req)
		return rec.Code
	}

	if code := post(`{"consent":true}`); code != http.StatusOK {
		t.Fatalf("consent: status %d", code)
	}
	if p := e.storedConsent(e.UserID); p == nil || *p != "openai" {
		t.Errorf("stored consent = %v, want openai", p)
	}
	if p := e.storedConsent(other); p != nil {
		t.Errorf("another account's consent = %q, want untouched", *p)
	}
	user, _ = middleware.GetUserByID(e.Ctx, e.Pool, e.UserID)
	if !aiPhotoConsented(user, "openai") || aiPhotoConsented(user, "claude") {
		t.Error("consent must hold for the consented provider only")
	}
	// Settings shows the consent on file so it can be withdrawn (review r1 #24).
	settingsConsent := func() any {
		rec := httptest.NewRecorder()
		Settings(e.Pool, "", entries.Settings, entries.Cfg)(rec, e.sessionRequest(http.MethodGet, "/api/settings", nil, e.UserID))
		var body struct {
			User map[string]any `json:"user"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.User["aiPhotoConsentProvider"]
	}
	if got := settingsConsent(); got != "OpenAI" {
		t.Errorf("/api/settings aiPhotoConsentProvider = %v, want OpenAI", got)
	}
	// A provider switch voids the consent: Settings must not claim photos go to OpenAI.
	setProvider := func(p string) {
		if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET preferred_ai_provider = $2 WHERE id = $1`, e.UserID, p); err != nil {
			t.Fatal(err)
		}
	}
	setProvider("claude")
	if got := settingsConsent(); got != nil {
		t.Errorf("/api/settings aiPhotoConsentProvider after switching to claude = %v, want null", got)
	}
	setProvider("openai")
	if code := post(`{}`); code != http.StatusBadRequest {
		t.Errorf("missing consent field: status %d, want 400", code)
	}
	if code := post(`{"consent":false}`); code != http.StatusOK {
		t.Fatalf("withdraw: status %d", code)
	}
	if p := e.storedConsent(e.UserID); p != nil {
		t.Errorf("withdrawn consent stored as %q", *p)
	}
	if got := settingsConsent(); got != nil {
		t.Errorf("/api/settings aiPhotoConsentProvider after withdrawal = %v, want null", got)
	}
}
