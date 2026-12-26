package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
)

// TestResolveAIConfig guards the three-tier key hierarchy fix: only a global
// KEY disables personal keys. A provider-only global config (no global key)
// must fall back to the user's personal key/model.
func TestResolveAIConfig(t *testing.T) {
	tests := []struct {
		name string
		in   aiConfigInputs
		want resolvedAIConfig
	}{
		{
			name: "global key pins global config and ignores personal key",
			in: aiConfigInputs{
				GlobalKey: "gk", GlobalEndpoint: "https://proxy.example", GlobalModel: "gpt-4o",
				UserKey: "uk", UserModel: "user-model",
			},
			want: resolvedAIConfig{
				APIKey: "gk", Endpoint: "https://proxy.example", Model: "gpt-4o", UsingGlobalKey: true,
			},
		},
		{
			name: "provider-only global config falls back to personal key (regression: #141)",
			in: aiConfigInputs{
				GlobalKey: "", GlobalEndpoint: "", GlobalModel: "",
				UserKey: "uk", UserModel: "user-model",
			},
			want: resolvedAIConfig{
				APIKey: "uk", Endpoint: "", Model: "user-model", UsingGlobalKey: false,
			},
		},
		{
			name: "personal key with global model as fallback",
			in: aiConfigInputs{
				GlobalKey: "", GlobalModel: "gpt-4o-mini",
				UserKey: "uk", UserModel: "",
			},
			want: resolvedAIConfig{
				APIKey: "uk", Model: "gpt-4o-mini", UsingGlobalKey: false,
			},
		},
		{
			name: "personal key path still uses global endpoint (ollama)",
			in: aiConfigInputs{
				GlobalKey: "", GlobalEndpoint: "http://ollama.internal:11434/v1", GlobalModel: "gemma3:12b",
				UserKey: "", UserModel: "",
			},
			want: resolvedAIConfig{
				APIKey: "", Endpoint: "http://ollama.internal:11434/v1", Model: "gemma3:12b", UsingGlobalKey: false,
			},
		},
		{
			name: "global key without global model does not borrow the user model",
			in: aiConfigInputs{
				GlobalKey: "gk", GlobalModel: "",
				UserKey: "uk", UserModel: "user-model",
			},
			want: resolvedAIConfig{
				APIKey: "gk", Model: "", UsingGlobalKey: true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveAIConfig(tt.in)
			if got != tt.want {
				t.Errorf("resolveAIConfig() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// TestAIClientErrorMessage guards the error-sanitization fix: the message sent
// to clients must never contain the upstream response body or the (possibly
// internal) endpoint URL.
func TestAIClientErrorMessage(t *testing.T) {
	tests := []struct {
		name        string
		err         error
		want        string
		mustNotHold []string
	}{
		{
			name: "url.Error must not leak internal endpoint",
			err: fmt.Errorf("AI request failed: %w", &url.Error{
				Op:  "Post",
				URL: "http://ollama.internal.lan:11434/v1/chat/completions",
				Err: errors.New("connection refused"),
			}),
			want:        "AI estimation failed, please try again.",
			mustNotHold: []string{"ollama.internal.lan", "11434", "connection refused"},
		},
		{
			name:        "provider 500 must not leak upstream body",
			err:         &service.AIProviderError{StatusCode: 500, Body: `{"error":"secret internal details"}`},
			want:        "AI estimation failed, please try again.",
			mustNotHold: []string{"secret internal details"},
		},
		{
			name:        "provider 429 maps to coarse rate-limit category",
			err:         &service.AIProviderError{StatusCode: 429, Body: "org quota details"},
			want:        "The AI provider is rate limiting requests. Please try again later.",
			mustNotHold: []string{"org quota details"},
		},
		{
			name:        "provider 401 maps to coarse auth category",
			err:         &service.AIProviderError{StatusCode: 401, Body: "invalid api key sk-abc123"},
			want:        "The AI provider rejected the configured API key.",
			mustNotHold: []string{"sk-abc123"},
		},
		{
			name:        "provider 403 maps to coarse auth category",
			err:         &service.AIProviderError{StatusCode: 403, Body: "forbidden"},
			want:        "The AI provider rejected the configured API key.",
			mustNotHold: []string{"forbidden"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := aiClientErrorMessage(tt.err)
			if got != tt.want {
				t.Errorf("aiClientErrorMessage() = %q, want %q", got, tt.want)
			}
			for _, leak := range tt.mustNotHold {
				if strings.Contains(got, leak) {
					t.Errorf("message %q leaks %q", got, leak)
				}
			}
		})
	}
}

// TestEstimate_OversizedBodyReturns413 guards the ReadJSONLimit fix: a body
// over the AI route limit must map to 413 "Image too large", not a generic
// 400 from silent truncation.
func TestEstimate_OversizedBodyReturns413(t *testing.T) {
	h := &AIHandler{}
	huge := `{"image":"data:image/jpeg;base64,` + strings.Repeat("A", maxAIRequestBytes) + `"}`
	r := httptest.NewRequest("POST", "/api/ai/estimate", strings.NewReader(huge))
	w := httptest.NewRecorder()

	h.Estimate(w, r)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusRequestEntityTooLarge)
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if msg, _ := resp["error"].(string); !strings.Contains(msg, "Image too large") {
		t.Errorf("error = %q, want message about image size", msg)
	}
}

// TestEstimate_ImageOver14MBReturns413 verifies the previously-unreachable
// 14MB image check now triggers: an image field over 14MB inside a body under
// the 15MB route limit must return 413.
func TestEstimate_ImageOver14MBReturns413(t *testing.T) {
	h := &AIHandler{}
	img := "data:image/jpeg;base64," + strings.Repeat("A", maxImageBase64Bytes)
	body := `{"image":"` + img + `"}`
	if int64(len(body)) > maxAIRequestBytes {
		t.Fatalf("test body (%d bytes) exceeds the route limit; adjust the test", len(body))
	}
	r := httptest.NewRequest("POST", "/api/ai/estimate", strings.NewReader(body))
	w := httptest.NewRecorder()

	h.Estimate(w, r)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusRequestEntityTooLarge)
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if msg, _ := resp["error"].(string); !strings.Contains(msg, "Image too large") {
		t.Errorf("error = %q, want message about image size", msg)
	}
}

// TestEstimate_InvalidJSONReturns400 pins the non-oversize error path.
func TestEstimate_InvalidJSONReturns400(t *testing.T) {
	h := &AIHandler{}
	r := httptest.NewRequest("POST", "/api/ai/estimate", strings.NewReader(`{not json`))
	w := httptest.NewRecorder()

	h.Estimate(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

// TestEstimate_ContextCapCountsCharacters pins the cap on the free-text hint.
// It is pasted into the provider prompt, so an uncapped one let a single
// request carry megabytes of billed tokens on the operator's global key while
// counting once against the daily limit.
//
// The cap counts characters, not bytes, and is inclusive: exactly 200 umlauts
// (400 bytes) must pass, 201 must not. A request that passes the check goes on
// to the provider lookup, which with nothing configured answers "No AI
// provider configured." — so the accepted cases assert on that, never on a
// panic further in.
func TestEstimate_ContextCapCountsCharacters(t *testing.T) {
	for _, k := range []string{"AI_PROVIDER", "AI_KEY", "AI_ENDPOINT", "AI_MODEL", "AI_DAILY_LIMIT"} {
		t.Setenv(k, "")
	}
	cases := []struct {
		name    string
		context string
		wantMsg string
	}{
		{"200 multibyte characters pass", strings.Repeat("ä", maxAIContextChars), "No AI provider configured."},
		{"200 ascii characters pass", strings.Repeat("x", maxAIContextChars), "No AI provider configured."},
		{"201 characters are rejected", strings.Repeat("ä", maxAIContextChars+1), fmt.Sprintf("Context too long. Maximum %d characters.", maxAIContextChars)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// A pool-less cache resolves every unset setting to "none" without
			// touching a database.
			h := &AIHandler{Settings: database.NewSettingsCache(nil), Cfg: &config.Config{}}
			body := `{"image":"data:image/jpeg;base64,AAAA","context":"` + c.context + `"}`
			r := httptest.NewRequest("POST", "/api/ai/estimate", strings.NewReader(body))
			r = r.WithContext(middleware.WithTestUser(r.Context(), &model.User{ID: 1}))
			w := httptest.NewRecorder()

			h.Estimate(w, r)

			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d: %s", w.Code, http.StatusBadRequest, w.Body.String())
			}
			var resp map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if msg, _ := resp["error"].(string); msg != c.wantMsg {
				t.Errorf("error = %q, want %q", msg, c.wantMsg)
			}
		})
	}
}

// TestEstimate_UsesTheModelsTotalAndRoundsGrams drives the handler against a
// stub OpenAI-compatible provider. The model answers fractional grams and a
// beer-like total that only adds up with alcohol at 7 kcal/g: the response
// keeps the model's 215 kcal (it used to be replaced by 4/4/9 = 80) and rounds
// the grams for the INTEGER entry columns.
func TestEstimate_UsesTheModelsTotalAndRoundsGrams(t *testing.T) {
	answer := `{"calories":215,"food":"beer","confidence":"high","macros":{"protein":2.4,"carbs":17.6,"fat":0,"fiber":0,"sugar":0.5,"alcohol":20}}`
	b, _ := json.Marshal(answer)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"choices":[{"message":{"content":%s},"finish_reason":"stop"}]}`, b)
	}))
	defer srv.Close()
	for k, v := range map[string]string{"AI_PROVIDER": "ollama", "AI_KEY": "", "AI_ENDPOINT": srv.URL, "AI_MODEL": "m", "AI_DAILY_LIMIT": ""} {
		t.Setenv(k, v)
	}
	// The instance's key-less provider counts against the daily quota, which
	// lives in the database.
	e := newV1Env(t)
	consent := "ollama"
	user := &model.User{ID: e.UserID, AIPhotoConsent: &consent,
		MacrosEnabled: json.RawMessage(`{"protein":true,"carbs":true,"sugar":true}`)}
	h := &AIHandler{Pool: e.Pool, Settings: database.NewSettingsCache(nil), Cfg: &config.Config{}}
	r := httptest.NewRequest("POST", "/api/ai/estimate", strings.NewReader(`{"image":"data:image/jpeg;base64,AAAA"}`))
	r = r.WithContext(middleware.WithTestUser(r.Context(), user))
	w := httptest.NewRecorder()

	h.Estimate(w, r)

	var resp struct {
		OK       bool           `json:"ok"`
		Calories float64        `json:"calories"`
		Macros   map[string]any `json:"macros"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || w.Code != http.StatusOK || !resp.OK {
		t.Fatalf("status %d, body %s", w.Code, w.Body.String())
	}
	if resp.Calories != 215 {
		t.Errorf("calories = %v, want the model's 215", resp.Calories)
	}
	if resp.Macros["protein"] != float64(2) || resp.Macros["carbs"] != float64(18) || resp.Macros["sugar"] != float64(1) {
		t.Errorf("macros = %v, want whole grams 2/18/1", resp.Macros)
	}
	if _, ok := resp.Macros["alcohol"]; ok {
		t.Errorf("alcohol is internal and must not be returned")
	}
}
