package handler

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
)

// A meal described in words, with no photo: accepted on the session and v1
// estimate, held to its own length cap, sent to the provider as text alone,
// answered with the items the user reviews, and subject to the same consent
// and daily quota as a photo.

const describeMeal = "two eggs, a slice of rye bread with butter, black coffee"

// describedAnswer is what the provider says about describeMeal: the model's
// own totals (330 kcal) disagree with its items on purpose, to show that the
// items win.
const describedAnswer = `{"calories":330,"food":"Eggs and rye bread","confidence":"medium",` +
	`"macros":{"protein":99,"carbs":99,"fat":99,"fiber":0,"sugar":0,"alcohol":0},` +
	`"items":[` +
	`{"name":"Two eggs","grams":100,"calories":155,"macros":{"protein":13,"carbs":1.1,"fat":11,"fiber":0,"sugar":1,"alcohol":0}},` +
	`{"name":"Rye bread with butter","grams":50.4,"calories":170,"macros":{"protein":4,"carbs":20,"fat":10.04,"fiber":3,"sugar":0,"alcohol":0}},` +
	`{"name":"  ","grams":10,"calories":900,"macros":{"protein":0,"carbs":0,"fat":0,"fiber":0,"sugar":0,"alcohol":0}},` +
	`{"name":"Black coffee","grams":250,"calories":5,"macros":{"protein":0,"carbs":0,"fat":0,"fiber":0,"sugar":0,"alcohol":0}}]}`

// describeProvider is an OpenAI-compatible stub (AI_PROVIDER=ollama needs no
// key) that records every request body and answers with answer.
type describeProvider struct {
	mu     sync.Mutex
	bodies []map[string]any
	calls  atomic.Int32
}

func newDescribeProvider(t *testing.T, answer string) *describeProvider {
	t.Helper()
	p := &describeProvider{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.calls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		p.mu.Lock()
		p.bodies = append(p.bodies, m)
		p.mu.Unlock()
		b, _ := json.Marshal(answer)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"choices":[{"message":{"content":%s},"finish_reason":"stop"}]}`, b)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AI_PROVIDER", "ollama")
	t.Setenv("AI_ENDPOINT", srv.URL)
	t.Setenv("AI_KEY", "")
	t.Setenv("AI_MODEL", "")
	t.Setenv("AI_DAILY_LIMIT", "")
	return p
}

// describeEnv is a seeded account that consented to the stub provider and
// tracks protein and fat, with a session AIHandler on the test database (the
// stub needs no key, so its estimates are metered as the server's own).
func describeEnv(t *testing.T) (*v1Env, *AIHandler, *model.User) {
	t.Helper()
	e := newV1Env(t)
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET ai_photo_consent_provider = 'ollama', ai_photo_consent_at = now(),
		macros_enabled = '{"protein":true,"fat":true}'::jsonb WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	user, err := middleware.GetUserByID(e.Ctx, e.Pool, e.UserID)
	if err != nil {
		t.Fatal(err)
	}
	return e, &AIHandler{Pool: e.Pool, Settings: database.NewSettingsCache(e.Pool), Cfg: &config.Config{}}, user
}

func sessionEstimateBody(h *AIHandler, user *model.User, body string) (*httptest.ResponseRecorder, map[string]any) {
	req := httptest.NewRequest(http.MethodPost, "/api/ai/estimate", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(middleware.WithTestUser(req.Context(), user))
	rec := httptest.NewRecorder()
	h.Estimate(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func describeBody(text string) string {
	b, _ := json.Marshal(map[string]string{"context": text})
	return string(b)
}

func TestEstimate_DescriptionWithoutPhoto(t *testing.T) {
	p := newDescribeProvider(t, describedAnswer)
	_, h, user := describeEnv(t)

	rec, out := sessionEstimateBody(h, user, describeBody("  "+describeMeal+"\n"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, body %s", rec.Code, rec.Body)
	}

	// Sent as text alone, the description inside its delimiters.
	if p.calls.Load() != 1 {
		t.Fatalf("provider calls = %d, want 1", p.calls.Load())
	}
	msgs, _ := p.bodies[0]["messages"].([]any)
	parts, _ := msgs[0].(map[string]any)["content"].([]any)
	if len(parts) != 1 || parts[0].(map[string]any)["type"] != "text" {
		t.Fatalf("parts = %v, want one text part and no image", parts)
	}
	prompt, _ := parts[0].(map[string]any)["text"].(string)
	if !strings.Contains(prompt, "<meal_description>\n"+describeMeal+"\n</meal_description>") {
		t.Errorf("prompt does not carry the trimmed description in its delimiters:\n%s", prompt)
	}
	if strings.Contains(prompt, "image") || strings.Contains(prompt, "photo") {
		t.Errorf("a text-only prompt must not talk about an image:\n%s", prompt)
	}

	// The items, without the nameless one, and totals that are their sum.
	items, _ := out["items"].([]any)
	if len(items) != 3 {
		t.Fatalf("items = %v, want the three named ones", out["items"])
	}
	bread := items[1].(map[string]any)
	if bread["name"] != "Rye bread with butter" || bread["grams"] != float64(50) || bread["calories"] != float64(170) {
		t.Errorf("bread = %v", bread)
	}
	if m := bread["macros"].(map[string]any); m["fat"] != 10.0 || m["protein"] != 4.0 || len(m) != 2 {
		t.Errorf("bread macros = %v, want only the tracked protein and fat, to one decimal", m)
	}
	if out["calories"] != float64(155+170+5) {
		t.Errorf("calories = %v, want the items' sum 330 (the nameless 900 kcal item dropped)", out["calories"])
	}
	if m := out["macros"].(map[string]any); m["protein"] != float64(17) || m["fat"] != float64(21) {
		t.Errorf("macros = %v, want the items' sums (protein 17, fat 21.04 → 21), not the model's 99", m)
	}
}

// A photo estimate has no items key: its response is unchanged.
func TestEstimate_PhotoResponseHasNoItems(t *testing.T) {
	newDescribeProvider(t, describedAnswer)
	_, h, user := describeEnv(t)
	rec, out := sessionEstimateBody(h, user, `{"image":"data:image/jpeg;base64,/9j/AAAA","context":"a big plate"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, body %s", rec.Code, rec.Body)
	}
	if _, ok := out["items"]; ok {
		t.Errorf("photo response gained items: %v", out)
	}
}

func TestEstimate_DescriptionNoFood(t *testing.T) {
	newDescribeProvider(t, `{"calories":0,"food":"No food detected","confidence":"low","macros":{},"items":[]}`)
	_, h, user := describeEnv(t)
	rec, out := sessionEstimateBody(h, user, describeBody("the weather is nice"))
	if rec.Code != http.StatusBadRequest || out["code"] != "NO_FOOD" {
		t.Fatalf("status %d, body %s", rec.Code, rec.Body)
	}
	if out["error"] != "Could not identify food in the description." {
		t.Errorf("error = %v, want the description wording (the image one would be wrong)", out["error"])
	}
}

// The description cap counts characters, is inclusive, and is the larger one
// only without a photo; with a photo the hint keeps its 200. Nothing reaches
// the provider when a request is refused.
func TestEstimate_DescriptionValidation(t *testing.T) {
	p := newDescribeProvider(t, describedAnswer)
	_, h, user := describeEnv(t)
	for _, c := range []struct {
		name, body string
		status     int
		wantMsg    string
	}{
		{"no image and no description", `{}`, 400, "Describe the meal or add a photo."},
		{"whitespace only", describeBody(" \n\t "), 400, "Describe the meal or add a photo."},
		{"1001 characters", describeBody(strings.Repeat("ä", maxAIDescriptionChars+1)), 400, "Description too long. Maximum 1000 characters."},
		{"a 201-character hint with a photo", `{"image":"data:image/jpeg;base64,/9j/AAAA","context":"` + strings.Repeat("x", maxAIContextChars+1) + `"}`, 400, "Context too long. Maximum 200 characters."},
		{"a broken image is not taken for a description", `{"image":"not-a-data-uri","context":"eggs"}`, 400, "Invalid image data"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec, out := sessionEstimateBody(h, user, c.body)
			if rec.Code != c.status || out["error"] != c.wantMsg {
				t.Errorf("status %d error %v, want %d %q", rec.Code, out["error"], c.status, c.wantMsg)
			}
		})
	}
	if n := p.calls.Load(); n != 0 {
		t.Fatalf("refused requests reached the provider %d times", n)
	}
	rec, _ := sessionEstimateBody(h, user, describeBody(strings.Repeat("ä", maxAIDescriptionChars)))
	if rec.Code != http.StatusOK {
		t.Errorf("exactly 1000 characters: status %d, body %s", rec.Code, rec.Body)
	}
}

// v1: a description is accepted, and counts against the account's daily AI
// allowance exactly like a photo, sharing the one quota.
func TestV1EstimateDescriptionSharesTheDailyLimit(t *testing.T) {
	e := newV1Env(t)
	p := newDescribeProvider(t, describedAnswer)
	// A global key makes the server's daily limit apply.
	t.Setenv("AI_KEY", "server-key")
	t.Setenv("AI_DAILY_LIMIT", "2")
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET ai_photo_consent_provider = 'ollama', ai_photo_consent_at = now() WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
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
	tok := e.token(service.ScopeAIEstimate)

	rec := e.post("/api/v1/ai/estimate", tok, describeBody(describeMeal))
	if rec.Code != http.StatusOK {
		t.Fatalf("description: status %d, body %s", rec.Code, rec.Body)
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if items, _ := out["items"].([]any); len(items) != 3 {
		t.Errorf("v1 items = %v", out["items"])
	}
	if _, ok := out["ok"]; ok {
		t.Errorf("v1 must not carry the legacy ok field: %v", out)
	}

	// A photo takes the second slot; the third request, a description again, is over.
	if rec := e.post("/api/v1/ai/estimate", tok, `{"image":"data:image/jpeg;base64,/9j/AAAA"}`); rec.Code != http.StatusOK {
		t.Fatalf("photo: status %d, body %s", rec.Code, rec.Body)
	}
	requireProblemType(t, e.post("/api/v1/ai/estimate", tok, describeBody(describeMeal)), http.StatusTooManyRequests, "ai-daily-limit")
	if n := p.calls.Load(); n != 2 {
		t.Errorf("provider calls = %d, want 2 (the refused one never left)", n)
	}

	var used int
	if err := e.Pool.QueryRow(e.Ctx, `SELECT COALESCE(SUM(request_count), 0) FROM ai_usage WHERE user_id = $1`, e.UserID).Scan(&used); err != nil {
		t.Fatal(err)
	}
	if used != 2 {
		t.Errorf("ai_usage = %d, want 2", used)
	}

	requireProblemType(t, e.post("/api/v1/ai/estimate", tok, `{}`), http.StatusBadRequest, "bad-request")
}

// A description goes to the provider just as a photo does, so it is held to
// the same per-provider consent (one flag covers both; the clients word it
// so): for an account without consent for the provider in force, a
// description gets exactly the answer a photo gets. Written as parity so it
// holds whichever consent rule the photo path enforces; with the server-side
// check (#912) both are a 403 with consentRequired and nothing is sent.
func TestEstimate_DescriptionConsentMatchesPhoto(t *testing.T) {
	newDescribeProvider(t, describedAnswer)
	_, h, user := describeEnv(t)
	openai := "openai"
	for name, consent := range map[string]*string{"never asked": nil, "consented to another provider": &openai} {
		u := *user
		u.AIPhotoConsent = consent
		photo, photoOut := sessionEstimateBody(h, &u, `{"image":"data:image/jpeg;base64,/9j/AAAA"}`)
		text, textOut := sessionEstimateBody(h, &u, describeBody(describeMeal))
		if text.Code != photo.Code || textOut["consentRequired"] != photoOut["consentRequired"] {
			t.Errorf("%s: description answered %d consentRequired=%v, a photo %d consentRequired=%v",
				name, text.Code, textOut["consentRequired"], photo.Code, photoOut["consentRequired"])
		}
	}
}
