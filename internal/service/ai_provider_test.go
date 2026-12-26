package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// The fixtures below are the response shapes current models send, trimmed to
// the fields the parser reads. They cover what broke or would break against
// the old parser: a Claude thinking block ahead of the answer, an OpenAI
// reasoning model that spent its whole budget reasoning, Gemini thought parts,
// and fractional grams.

const estimateJSON = `{"calories":512.5,"food":"pasta","confidence":"medium","macros":{"protein":18.5,"carbs":70.25,"fat":16,"fiber":4.5,"sugar":6,"alcohol":0}}`

func quoteJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

var providerFixtures = []struct {
	name     string
	provider string
	body     string
	wantErr  string
	wantFood string
}{
	{
		name:     "claude adaptive thinking block before the answer",
		provider: "claude",
		// Claude 5.x returns an (empty, display omitted) thinking block first.
		body: `{"type":"message","role":"assistant","model":"claude-haiku-5-5","content":[` +
			`{"type":"thinking","thinking":"","signature":"EqQBCkgIBxABGAIiQ"},` +
			`{"type":"text","text":` + quoteJSON(estimateJSON) + `}],"stop_reason":"end_turn"}`,
		wantFood: "pasta",
	},
	{
		name:     "claude answer split over two text blocks",
		provider: "claude",
		body: `{"content":[{"type":"thinking","thinking":"","signature":"x"},` +
			`{"type":"text","text":` + quoteJSON(estimateJSON[:40]) + `},` +
			`{"type":"text","text":` + quoteJSON(estimateJSON[40:]) + `}],"stop_reason":"end_turn"}`,
		wantFood: "pasta",
	},
	{
		name:     "claude thinking only, cut off at max_tokens",
		provider: "claude",
		body:     `{"content":[{"type":"thinking","thinking":"","signature":"x"}],"stop_reason":"max_tokens"}`,
		wantErr:  "stopped: max_tokens",
	},
	{
		name:     "claude truncated JSON at max_tokens is not parsed",
		provider: "claude",
		body:     `{"content":[{"type":"text","text":` + quoteJSON(`{"calories":500,"food":"pa`) + `}],"stop_reason":"max_tokens"}`,
		wantErr:  "stopped: max_tokens",
	},
	{
		name:     "claude refusal",
		provider: "claude",
		body:     `{"content":[],"stop_reason":"refusal","stop_details":{"type":"refusal","category":null}}`,
		wantErr:  "stopped: refusal",
	},
	{
		name:     "openai reasoning model answer with fractional grams",
		provider: "openai",
		body: `{"object":"chat.completion","model":"gpt-6-luna","choices":[{"index":0,"message":{"role":"assistant","content":` +
			quoteJSON(estimateJSON) + `,"refusal":null},"finish_reason":"stop"}],` +
			`"usage":{"completion_tokens":420,"completion_tokens_details":{"reasoning_tokens":320}}}`,
		wantFood: "pasta",
	},
	{
		name:     "openai reasoning-only output, no answer",
		provider: "openai",
		body: `{"choices":[{"index":0,"message":{"role":"assistant","content":"","refusal":null},"finish_reason":"length"}],` +
			`"usage":{"completion_tokens":16000,"completion_tokens_details":{"reasoning_tokens":16000}}}`,
		wantErr: "stopped: length",
	},
	{
		name:     "openai structured-output refusal",
		provider: "openai",
		body:     `{"choices":[{"message":{"role":"assistant","content":null,"refusal":"I can't help with that."},"finish_reason":"stop"}]}`,
		wantErr:  "stopped: refusal",
	},
	{
		name:     "ollama / llama.cpp thinking model with reasoning_content",
		provider: "ollama",
		body: `{"choices":[{"message":{"role":"assistant","reasoning_content":"The plate holds about 250 g...","content":` +
			quoteJSON(estimateJSON) + `},"finish_reason":"stop"}]}`,
		wantFood: "pasta",
	},
	{
		name:     "gemini thought part before the answer",
		provider: "gemini",
		body: `{"candidates":[{"content":{"role":"model","parts":[` +
			`{"text":"**Estimating the portion** {not json}","thought":true},` +
			`{"text":` + quoteJSON(estimateJSON) + `}]},"finishReason":"STOP"}],` +
			`"usageMetadata":{"thoughtsTokenCount":210}}`,
		wantFood: "pasta",
	},
	{
		name:     "gemini thinking only, cut off at MAX_TOKENS",
		provider: "gemini",
		body:     `{"candidates":[{"content":{"role":"model","parts":[{"text":"thinking","thought":true}]},"finishReason":"MAX_TOKENS"}]}`,
		wantErr:  "stopped: MAX_TOKENS",
	},
	{
		name:     "gemini safety block",
		provider: "gemini",
		body:     `{"candidates":[{"finishReason":"SAFETY"}]}`,
		wantErr:  "stopped: SAFETY",
	},
}

func TestParseAIResponse_ProviderFixtures(t *testing.T) {
	for _, tt := range providerFixtures {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseAIResponse(tt.provider, []byte(tt.body))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want one containing %q (result %+v)", err, tt.wantErr, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Food != tt.wantFood || got.Calories != 512.5 || got.Macros["carbs"] != 70.25 || got.Macros["protein"] != 18.5 {
				t.Errorf("result = %+v, want the pasta estimate with fractional grams", got)
			}
		})
	}
}

// captureProvider is a stub provider that records every request body and
// answers each with the next of statuses (repeating the last), returning ok
// on 200.
func captureProvider(t *testing.T, ok string, statuses ...int) (string, *[]map[string]any, *atomic.Int32) {
	t.Helper()
	var bodies []map[string]any
	calls := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(calls.Add(1))
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		bodies = append(bodies, m)
		status := 200
		if len(statuses) > 0 {
			status = statuses[min(n-1, len(statuses)-1)]
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status == 200 {
			_, _ = w.Write([]byte(ok))
		} else {
			_, _ = w.Write([]byte(`{"error":{"message":"Unsupported parameter"}}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &bodies, calls
}

func jsonPath(m map[string]any, keys ...string) any {
	var cur any = m
	for _, k := range keys {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

var okEnvelope = map[string]string{
	"openai": `{"choices":[{"message":{"content":` + quoteJSON(estimateJSON) + `},"finish_reason":"stop"}]}`,
	"ollama": `{"choices":[{"message":{"content":` + quoteJSON(estimateJSON) + `},"finish_reason":"stop"}]}`,
	"claude": `{"content":[{"type":"text","text":` + quoteJSON(estimateJSON) + `}],"stop_reason":"end_turn"}`,
	"gemini": `{"candidates":[{"content":{"parts":[{"text":` + quoteJSON(estimateJSON) + `}]},"finishReason":"STOP"}]}`,
}

// TestCallAIProvider_TunedRequest pins the knobs each provider gets: a JSON
// schema, low reasoning effort only where the model takes it, full image
// detail for OpenAI, and no thinking-disable for Claude (a 400 on 5.5+).
func TestCallAIProvider_TunedRequest(t *testing.T) {
	for _, tt := range []struct {
		name, provider, model string
		check                 func(t *testing.T, b map[string]any)
	}{
		{"openai reasoning model", "openai", "gpt-6-luna", func(t *testing.T, b map[string]any) {
			if b["reasoning_effort"] != "low" {
				t.Errorf("reasoning_effort = %v, want low", b["reasoning_effort"])
			}
			if jsonPath(b, "response_format", "type") != "json_schema" || jsonPath(b, "response_format", "json_schema", "strict") != true {
				t.Errorf("response_format = %v, want strict json_schema", b["response_format"])
			}
			content, _ := jsonPath(b, "messages").([]any)
			parts, _ := content[0].(map[string]any)["content"].([]any)
			img, _ := parts[1].(map[string]any)
			if jsonPath(img, "image_url", "detail") != "high" {
				t.Errorf("image detail = %v, want high (low is 512 px)", jsonPath(img, "image_url", "detail"))
			}
		}},
		{"openai gpt-4o gets no reasoning_effort", "openai", "gpt-4o", func(t *testing.T, b map[string]any) {
			if _, ok := b["reasoning_effort"]; ok {
				t.Errorf("gpt-4o must not get reasoning_effort (it rejects it)")
			}
			if jsonPath(b, "response_format", "type") != "json_schema" {
				t.Errorf("gpt-4o should still get the schema")
			}
		}},
		{"claude current model", "claude", "claude-haiku-5-5", func(t *testing.T, b map[string]any) {
			if _, ok := b["thinking"]; ok {
				t.Errorf("thinking must be omitted: {type: disabled} is a 400 on current models")
			}
			if jsonPath(b, "output_config", "effort") != "low" {
				t.Errorf("output_config.effort = %v, want low", jsonPath(b, "output_config", "effort"))
			}
			if jsonPath(b, "output_config", "format", "type") != "json_schema" || jsonPath(b, "output_config", "format", "schema") == nil {
				t.Errorf("output_config.format = %v, want a json_schema", jsonPath(b, "output_config", "format"))
			}
		}},
		{"claude haiku 4.5 gets no effort", "claude", "claude-haiku-4-5", func(t *testing.T, b map[string]any) {
			if jsonPath(b, "output_config", "effort") != nil {
				t.Errorf("claude-haiku-4-5 must not get effort (it rejects it)")
			}
		}},
		{"gemini 3+ thinks low", "gemini", "gemini-3.8-flash", func(t *testing.T, b map[string]any) {
			if jsonPath(b, "generationConfig", "thinkingConfig", "thinkingLevel") != "LOW" {
				t.Errorf("thinkingLevel = %v, want LOW", jsonPath(b, "generationConfig", "thinkingConfig"))
			}
			if jsonPath(b, "generationConfig", "responseJsonSchema") == nil {
				t.Errorf("responseJsonSchema missing")
			}
		}},
		{"gemini 2.5 gets no thinkingLevel", "gemini", "gemini-2.5-flash", func(t *testing.T, b map[string]any) {
			if jsonPath(b, "generationConfig", "thinkingConfig") != nil {
				t.Errorf("gemini-2.5 must not get thinkingLevel (Google: errors before Gemini 3)")
			}
		}},
		{"ollama: schema, no OpenAI-only knobs", "ollama", "qwen3-vl:8b", func(t *testing.T, b map[string]any) {
			if jsonPath(b, "response_format", "type") != "json_schema" {
				t.Errorf("response_format = %v, want json_schema", b["response_format"])
			}
			for _, k := range []string{"reasoning_effort", "max_completion_tokens"} {
				if _, ok := b[k]; ok {
					t.Errorf("ollama request must not set %s", k)
				}
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			url, bodies, _ := captureProvider(t, okEnvelope[tt.provider])
			if _, err := CallAIProvider(context.Background(), tt.provider, "k", url, "Zg==", "image/jpeg", "p", tt.model); err != nil {
				t.Fatalf("CallAIProvider: %v", err)
			}
			tt.check(t, (*bodies)[0])
		})
	}
}

// A model or proxy that does not know the optional knobs answers 400. The
// estimate must then still work: one retry without them, not a failure.
func TestCallAIProvider_RetriesPlainOn400(t *testing.T) {
	for _, provider := range []string{"openai", "claude", "gemini", "ollama"} {
		t.Run(provider, func(t *testing.T) {
			url, bodies, calls := captureProvider(t, okEnvelope[provider], 400, 200)
			res, err := CallAIProvider(context.Background(), provider, "k", url, "Zg==", "image/jpeg", "p", "gpt-6-luna")
			if err != nil {
				t.Fatalf("CallAIProvider: %v", err)
			}
			if calls.Load() != 2 || res.Food != "pasta" {
				t.Fatalf("calls = %d, result %+v; want a successful retry", calls.Load(), res)
			}
			retry := (*bodies)[1]
			for _, k := range []string{"response_format", "reasoning_effort", "output_config"} {
				if _, ok := retry[k]; ok {
					t.Errorf("retry still carries %s", k)
				}
			}
			if jsonPath(retry, "generationConfig", "responseJsonSchema") != nil || jsonPath(retry, "generationConfig", "thinkingConfig") != nil {
				t.Errorf("gemini retry still carries the schema or thinking config")
			}
		})
	}
}

// Only a 400 means "you sent something I don't take". An auth failure, rate
// limit or outage must not be retried: it would only double the bill or the
// wait.
func TestCallAIProvider_NoRetryOnOtherErrors(t *testing.T) {
	for _, status := range []int{401, 429, 500} {
		url, _, calls := captureProvider(t, okEnvelope["openai"], status)
		_, err := CallAIProvider(context.Background(), "openai", "k", url, "Zg==", "image/jpeg", "p", "gpt-6-luna")
		if err == nil || calls.Load() != 1 {
			t.Errorf("status %d: err %v, calls %d; want the error after one call", status, err, calls.Load())
		}
	}
}

func TestReconcileCalories(t *testing.T) {
	for _, tt := range []struct {
		name     string
		calories float64
		macros   map[string]float64
		want     int
	}{
		// 4·20 + 4·50 + 9·10 = 370; 380 is within ±20 %.
		{"plausible model total is kept", 380, map[string]float64{"protein": 20, "carbs": 50, "fat": 10}, 380},
		// A 500 ml beer: 2 g protein, 18 g carbs, 20 g alcohol: 80 + 140 = 220 kcal.
		// 4/4/9 alone says 80 and would have thrown the model's 215 away.
		{"alcohol counts at 7 kcal/g", 215, map[string]float64{"protein": 2, "carbs": 18, "fat": 0, "alcohol": 20}, 215},
		// 4·5 + 4·10 + 9·1 = 69; band 0.8·69−2·12 … 1.2·69+2·12 = 31.2 … 106.8.
		{"fiber widens the band", 100, map[string]float64{"protein": 5, "carbs": 10, "fat": 1, "fiber": 12}, 100},
		{"total that contradicts the macros is replaced", 1000, map[string]float64{"protein": 20, "carbs": 50, "fat": 10}, 370},
		{"too low is replaced too", 100, map[string]float64{"protein": 20, "carbs": 50, "fat": 10}, 370},
		{"fractional macros, no rounding before the sum", 0, map[string]float64{"protein": 0.4, "carbs": 0.4, "fat": 0.4}, 7},
		{"no macros: the model's total stands", 250, nil, 250},
		{"fractional total rounds", 380.6, map[string]float64{"protein": 20, "carbs": 50, "fat": 10}, 381},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := ReconcileCalories(&AIResult{Calories: tt.calories, Macros: tt.macros}); got != tt.want {
				t.Errorf("ReconcileCalories = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestOpenAIReasoningModel(t *testing.T) {
	for model, want := range map[string]bool{
		"gpt-6-luna": true, "gpt-6.3-astra": true, "gpt-5.4": true, "o3": true, "o4-mini": true,
		"gpt-4o": false, "gpt-4o-mini": false, "gpt-4.1": false, "gpt-5-chat-latest": false, "llama3": false,
	} {
		if got := openAIReasoningModel(model); got != want {
			t.Errorf("openAIReasoningModel(%q) = %v, want %v", model, got, want)
		}
	}
}
