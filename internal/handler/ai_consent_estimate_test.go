package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
)

// The AI photo consent every client asks for is enforced by the server too: an
// estimate for an account without consent for the provider in force is refused
// before the photo leaves the server, on the session and the v1 surface alike.

const consentTestImage = `{"image":"data:image/jpeg;base64,/9j/AAAA"}`

// fakeOllama answers like an OpenAI-compatible chat endpoint and counts the
// photos it was sent. AI_PROVIDER=ollama needs no key, so nothing else is set.
func fakeOllama(t *testing.T) *atomic.Int32 {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"calories\":250,\"food\":\"Toast\",\"confidence\":\"high\",\"macros\":{\"protein\":5,\"carbs\":40,\"fat\":8}}"}}]}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AI_PROVIDER", "ollama")
	t.Setenv("AI_ENDPOINT", srv.URL)
	t.Setenv("AI_KEY", "")
	t.Setenv("AI_MODEL", "")
	t.Setenv("AI_DAILY_LIMIT", "")
	return &calls
}

func sessionEstimate(h *AIHandler, user *model.User) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/ai/estimate", strings.NewReader(consentTestImage))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(middleware.WithTestUser(req.Context(), user))
	rec := httptest.NewRecorder()
	h.Estimate(rec, req)
	return rec
}

// A meal described in words goes to the same provider as a photo, so the same
// consent gates it, and the refusal says it covers descriptions too.
func TestSessionDescriptionEstimateWithoutConsentIsRefused(t *testing.T) {
	calls := fakeOllama(t)
	rec, body := sessionEstimateBody(&AIHandler{}, &model.User{ID: 1}, describeBody("two slices of buttered toast"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403 (body %s)", rec.Code, rec.Body)
	}
	if body["consentRequired"] != true {
		t.Errorf("body %v, want consentRequired true", body)
	}
	if msg, _ := body["error"].(string); !strings.Contains(msg, "photos and descriptions") {
		t.Errorf("error %q should say the consent covers photos and descriptions", msg)
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("the provider was sent %d descriptions without consent", n)
	}
}

// No database: the refusal comes before the usage slot is reserved.
func TestSessionEstimateWithoutConsentIsRefusedBeforeTheProvider(t *testing.T) {
	calls := fakeOllama(t)
	h := &AIHandler{}

	for name, consent := range map[string]*string{"never asked": nil, "consented to another provider": strPtr("openai")} {
		rec := sessionEstimate(h, &model.User{ID: 1, AIPhotoConsent: consent})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s: status %d, want 403 (body %s)", name, rec.Code, rec.Body)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		// The legacy shape the web client reads: ok false, a message it shows,
		// and a flag a client can branch on.
		if body["ok"] != false || body["consentRequired"] != true {
			t.Errorf("%s: body %v, want ok false and consentRequired true", name, body)
		}
		if msg, _ := body["error"].(string); !strings.Contains(msg, "Ollama") {
			t.Errorf("%s: error %q should name the provider", name, msg)
		}
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("the provider was sent %d photos without consent", n)
	}
}

func strPtr(s string) *string { return &s }

// The whole v1 path an app takes: refused without consent, PATCH /me records
// it (what every app that asks already does), and the same request then goes
// through. The session surface is checked against the same stored consent.
func TestV1EstimateRequiresPhotoConsent(t *testing.T) {
	e := newV1Env(t)
	calls := fakeOllama(t)
	settings := database.NewSettingsCache(e.Pool)
	entries := &EntriesHandler{Pool: e.Pool, Cfg: &config.Config{}, Settings: settings}
	ai := &AIHandler{Pool: e.Pool, Cfg: &config.Config{}, Settings: settings}
	h := &V1Handler{
		Pool: e.Pool, BuildVersion: "test",
		AIEstimate:  ai.Estimate,
		AIAvailable: AIAvailableFunc(settings, ""),
		AIUsage:     entries.AIUsageV1,
		AIProvider:  entries.AIProviderKey,
	}
	r := chi.NewRouter()
	r.Mount("/api/v1", h.MountAPIV1(e.Pool))
	e.Router = r
	tok := e.token(service.ScopeAIEstimate, service.ScopeSettingsWrite)

	requireProblemType(t, e.post("/api/v1/ai/estimate", tok, consentTestImage), http.StatusForbidden, "ai-photo-consent-required")
	if n := calls.Load(); n != 0 {
		t.Fatalf("the provider was sent %d photos without consent", n)
	}

	if got := e.patchMe(tok, `{"ai_photo_consent":true}`).User.AI; !got.PhotoConsent {
		t.Fatalf("consent not recorded: %+v", got)
	}
	rec := e.post("/api/v1/ai/estimate", tok, consentTestImage)
	if rec.Code != http.StatusOK {
		t.Fatalf("estimate after consent: status %d, body %s", rec.Code, rec.Body)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("provider calls after consent = %d, want 1", n)
	}

	user, err := middleware.GetUserByID(e.Ctx, e.Pool, e.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if code := sessionEstimate(ai, user).Code; code != http.StatusOK {
		t.Errorf("session estimate with consent on file: status %d, want 200", code)
	}

	// Withdrawn consent stops photos again.
	e.patchMe(tok, `{"ai_photo_consent":false}`)
	requireProblemType(t, e.post("/api/v1/ai/estimate", tok, consentTestImage), http.StatusForbidden, "ai-photo-consent-required")
}
