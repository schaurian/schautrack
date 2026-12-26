package service

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// EncryptApiKey encrypts using AES-256-GCM, returning "iv:tag:ciphertext" in base64.
func EncryptApiKey(plaintext, secretHex string) string {
	if secretHex == "" || plaintext == "" {
		return ""
	}
	key, err := hexDecode(secretHex)
	if err != nil || len(key) != 32 {
		return ""
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return ""
	}
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return ""
	}
	iv := make([]byte, aesGCM.NonceSize())
	rand.Read(iv)
	ciphertext := aesGCM.Seal(nil, iv, []byte(plaintext), nil)
	// GCM appends the tag to the ciphertext — split them
	tagSize := aesGCM.Overhead()
	encrypted := ciphertext[:len(ciphertext)-tagSize]
	tag := ciphertext[len(ciphertext)-tagSize:]
	return base64.StdEncoding.EncodeToString(iv) + ":" +
		base64.StdEncoding.EncodeToString(tag) + ":" +
		base64.StdEncoding.EncodeToString(encrypted)
}

// DecryptApiKey decrypts "iv:tag:ciphertext" base64 format.
func DecryptApiKey(ciphertext, secretHex string) string {
	if secretHex == "" || ciphertext == "" {
		return ""
	}
	parts := strings.SplitN(ciphertext, ":", 3)
	if len(parts) != 3 {
		return ""
	}
	key, err := hexDecode(secretHex)
	if err != nil || len(key) != 32 {
		return ""
	}
	iv, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		return ""
	}
	tag, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	encrypted, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return ""
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return ""
	}
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return ""
	}
	// Reconstruct ciphertext with tag appended (as GCM expects)
	combined := append(encrypted, tag...)
	plaintext, err := aesGCM.Open(nil, iv, combined, nil)
	if err != nil {
		return ""
	}
	return string(plaintext)
}

// AIResult is the model's estimate. Every number is a float: models answer
// "12.5" for a macro as often as "12", and an int field made encoding/json
// reject the whole answer over one decimal point.
type AIResult struct {
	Calories   float64            `json:"calories"`
	Food       string             `json:"food"`
	Confidence string             `json:"confidence"`
	Macros     map[string]float64 `json:"macros"`
	// Items is the per-food breakdown, asked for only on a description
	// without a photo (see aiEstimateSchema): there the user corrects each
	// food's grams before tracking. Empty when the model gave none.
	Items []AIItem `json:"items"`
}

// AIItem is one food of a described meal: the model's grams for it, and its
// calories and macros at those grams.
type AIItem struct {
	Name     string             `json:"name"`
	Grams    float64            `json:"grams"`
	Calories float64            `json:"calories"`
	Macros   map[string]float64 `json:"macros"`
}

// AIEstimateMacros are the macros every estimate asks for, in the order the
// schema lists them. All of them, whatever the user has enabled: strict
// structured output requires every property to be required, so one fixed
// schema is simpler than one per macro selection, and the handler drops the
// ones the user does not track. Alcohol is never shown; it is asked for only so
// ReconcileCalories can tell a beer's 7 kcal/g from a model that miscounted.
var AIEstimateMacros = []string{"protein", "carbs", "fat", "fiber", "sugar", "alcohol"}

// aiEstimateSchema is the JSON Schema each provider that supports structured
// output is held to. It stays inside the subset all of them accept:
// additionalProperties false on every object, every property required, no
// numeric bounds. withItems adds the per-food breakdown a described meal is
// reviewed by; a photo estimate keeps the schema without it.
func aiEstimateSchema(withItems bool) map[string]any {
	macros := func() map[string]any {
		props := map[string]any{}
		for _, k := range AIEstimateMacros {
			props[k] = map[string]any{"type": "number"}
		}
		return map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"required":             AIEstimateMacros,
			"properties":           props,
		}
	}
	required := []string{"calories", "food", "confidence", "macros"}
	props := map[string]any{
		"calories":   map[string]any{"type": "number"},
		"food":       map[string]any{"type": "string"},
		"confidence": map[string]any{"type": "string", "enum": []string{"high", "medium", "low"}},
		"macros":     macros(),
	}
	if withItems {
		required = append(required, "items")
		props["items"] = map[string]any{
			"type": "array",
			"items": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"name", "grams", "calories", "macros"},
				"properties": map[string]any{
					"name":     map[string]any{"type": "string"},
					"grams":    map[string]any{"type": "number"},
					"calories": map[string]any{"type": "number"},
					"macros":   macros(),
				},
			},
		}
	}
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             required,
		"properties":           props,
	}
}

// aiMaxOutputTokens is the output ceiling sent to every cloud provider. The
// answer itself is ~100 tokens, but on current models the ceiling also covers
// thinking / reasoning tokens (Claude 5.x thinks by default, OpenAI's reasoning
// models count reasoning against max_completion_tokens, Gemini counts thoughts
// against maxOutputTokens). At the old 1000 a model could spend the whole
// budget thinking and return no answer at all. Low effort keeps actual use far
// below this; it is a ceiling, not a target.
const aiMaxOutputTokens = 16000

// AIProviderError reports a non-2xx response from the upstream AI provider.
// Error() includes the upstream status and body for server-side logging;
// handlers must never send it to clients verbatim.
type AIProviderError struct {
	StatusCode int
	Body       string
}

func (e *AIProviderError) Error() string {
	return fmt.Sprintf("AI provider returned %d: %s", e.StatusCode, e.Body)
}

// aiRequest is one provider call, ready to send.
type aiRequest struct {
	url     string
	headers map[string]string
	body    []byte
}

// claudeEffortUnsupported lists the Claude model prefixes that reject
// output_config.effort (Anthropic's effort page lists the supported models;
// Haiku 4.5 and Sonnet 4.5 and older are not on it). Anything else — every
// current and future model — gets low effort.
var claudeEffortUnsupported = []string{"claude-3", "claude-haiku-4-5", "claude-sonnet-4-5", "claude-sonnet-4-0", "claude-sonnet-4-2", "claude-opus-4-0", "claude-opus-4-1", "claude-opus-4-2"}

func claudeSupportsEffort(model string) bool {
	for _, p := range claudeEffortUnsupported {
		if strings.HasPrefix(model, p) {
			return false
		}
	}
	return true
}

// openAIReasoningModel reports whether an OpenAI model id is a reasoning model,
// which takes reasoning_effort. gpt-4o and friends reject the parameter, and
// staging runs gpt-4o, so it must not be sent blindly. o-series and gpt-5 or
// later are reasoning models, except the "-chat" variants.
func openAIReasoningModel(model string) bool {
	m := strings.ToLower(model)
	if strings.Contains(m, "chat") {
		return false
	}
	if len(m) >= 2 && m[0] == 'o' && m[1] >= '1' && m[1] <= '9' {
		return true
	}
	if rest, ok := strings.CutPrefix(m, "gpt-"); ok && rest != "" && rest[0] >= '5' && rest[0] <= '9' {
		return true
	}
	return false
}

// geminiThinkingLevelModel reports whether a Gemini model takes
// thinkingConfig.thinkingLevel. Google documents it for Gemini 3 and later and
// says it errors on earlier models, so gemini-1.x and gemini-2.x get no
// thinking config.
func geminiThinkingLevelModel(model string) bool {
	m := strings.ToLower(model)
	return !strings.HasPrefix(m, "gemini-1") && !strings.HasPrefix(m, "gemini-2")
}

// buildAIRequest assembles the provider call. tuned adds the optional knobs —
// structured output and low reasoning effort — that a model or an
// OpenAI-compatible proxy may not know; CallAIProvider retries once without
// them when the provider answers 400.
//
// An empty base64Data is a description without a photo: the request then
// carries the prompt alone, since every provider rejects an empty image part,
// and its schema asks for the per-food items.
func buildAIRequest(provider, apiKey, endpoint, base64Data, mediaType, prompt, model string, tuned bool) (*aiRequest, error) {
	var body map[string]any
	req := &aiRequest{}
	hasImage := base64Data != ""
	schema := aiEstimateSchema(!hasImage)

	switch provider {
	case "openai", "ollama":
		if endpoint == "" && provider == "openai" {
			endpoint = "https://api.openai.com/v1"
		}
		req.url = strings.TrimRight(endpoint, "/") + "/chat/completions"
		req.headers = map[string]string{}
		if provider == "openai" {
			req.headers["Authorization"] = "Bearer " + apiKey
		} else if apiKey != "" && apiKey != "ollama" {
			req.headers["Authorization"] = "Bearer " + apiKey
		}
		image := map[string]any{"url": "data:" + mediaType + ";base64," + base64Data}
		if provider == "openai" {
			// "high", not "low": low is 512x512 on current models and threw
			// away half of the 1024 px image the client prepares. high keeps
			// 1024x768 whole (768 patches, well inside its limit).
			image["detail"] = "high"
		}
		content := []map[string]any{{"type": "text", "text": prompt}}
		if hasImage {
			content = append(content, map[string]any{"type": "image_url", "image_url": image})
		}
		body = map[string]any{
			"model":    model,
			"messages": []map[string]any{{"role": "user", "content": content}},
		}
		if provider == "openai" {
			// max_completion_tokens, not max_tokens: reasoning models reject
			// the legacy name, and the limit includes reasoning tokens.
			body["max_completion_tokens"] = aiMaxOutputTokens
		}
		if tuned {
			body["response_format"] = map[string]any{
				"type": "json_schema",
				"json_schema": map[string]any{
					"name":   "food_estimate",
					"strict": true,
					"schema": schema,
				},
			}
			if provider == "openai" && openAIReasoningModel(model) {
				// "low": the one value every current reasoning model accepts
				// (several reject "none" and "minimal"). Reasoning effort buys
				// no accuracy on photo calorie estimates.
				body["reasoning_effort"] = "low"
			}
		}

	case "claude":
		if endpoint == "" {
			endpoint = "https://api.anthropic.com/v1"
		}
		req.url = strings.TrimRight(endpoint, "/") + "/messages"
		req.headers = map[string]string{
			"x-api-key":         apiKey,
			"anthropic-version": "2023-06-01",
		}
		// No "thinking" field: current models think adaptively by default and
		// reject {type: "disabled"} (Opus/Sonnet 5.5+). Effort is the control.
		var content []map[string]any
		if hasImage {
			content = append(content, map[string]any{"type": "image", "source": map[string]any{"type": "base64", "media_type": mediaType, "data": base64Data}})
		}
		content = append(content, map[string]any{"type": "text", "text": prompt})
		body = map[string]any{
			"model":      model,
			"max_tokens": aiMaxOutputTokens,
			"messages":   []map[string]any{{"role": "user", "content": content}},
		}
		if tuned {
			oc := map[string]any{"format": map[string]any{"type": "json_schema", "schema": schema}}
			if claudeSupportsEffort(model) {
				oc["effort"] = "low"
			}
			body["output_config"] = oc
		}

	case "gemini":
		if endpoint == "" {
			endpoint = "https://generativelanguage.googleapis.com/v1beta"
		}
		req.url = strings.TrimRight(endpoint, "/") + "/models/" + model + ":generateContent"
		req.headers = map[string]string{"x-goog-api-key": apiKey}
		gen := map[string]any{
			"maxOutputTokens":  aiMaxOutputTokens,
			"responseMimeType": "application/json",
		}
		if tuned {
			gen["responseJsonSchema"] = schema
			if geminiThinkingLevelModel(model) {
				gen["thinkingConfig"] = map[string]any{"thinkingLevel": "LOW"}
			}
		}
		var parts []map[string]any
		if hasImage {
			parts = append(parts, map[string]any{"inlineData": map[string]any{"mimeType": mediaType, "data": base64Data}})
		}
		parts = append(parts, map[string]any{"text": prompt})
		body = map[string]any{
			"contents":         []map[string]any{{"role": "user", "parts": parts}},
			"generationConfig": gen,
		}

	default:
		return nil, fmt.Errorf("unknown provider: %s", provider)
	}

	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req.body = raw
	return req, nil
}

// aiCallTimeout bounds a whole estimate, a retry included. Thinking models
// take longer than the old 30 s allowed; a local model longer still. Both sit
// well inside the estimate route's write deadline (handler.UploadWriteTimeout).
func aiCallTimeout(provider string) time.Duration {
	if provider == "ollama" {
		return 120 * time.Second
	}
	return 60 * time.Second
}

// CallAIProvider calls the configured AI provider with an image and prompt.
// The request is bound to ctx so an aborted client request cancels the
// upstream call instead of running out the full provider timeout.
//
// It first sends the tuned request (structured output, low reasoning effort).
// A model, endpoint or proxy that does not know one of those knobs answers
// 400; the call is then repeated once without them, inside the same deadline,
// so an older model keeps working instead of failing every estimate.
func CallAIProvider(ctx context.Context, provider, apiKey, endpoint, base64Data, mediaType, prompt, model string) (*AIResult, error) {
	ctx, cancel := context.WithTimeout(ctx, aiCallTimeout(provider))
	defer cancel()

	req, err := buildAIRequest(provider, apiKey, endpoint, base64Data, mediaType, prompt, model, true)
	if err != nil {
		return nil, err
	}
	respBody, err := sendAIRequest(ctx, req)
	var provErr *AIProviderError
	if errors.As(err, &provErr) && provErr.StatusCode == http.StatusBadRequest {
		slog.Warn("AI provider rejected the tuned request; retrying without structured output and effort",
			"provider", provider, "model", model, "error", err)
		req, _ = buildAIRequest(provider, apiKey, endpoint, base64Data, mediaType, prompt, model, false)
		respBody, err = sendAIRequest(ctx, req)
	}
	if err != nil {
		return nil, err
	}
	return parseAIResponse(provider, respBody)
}

func sendAIRequest(ctx context.Context, r *aiRequest) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", r.url, bytes.NewReader(r.body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range r.headers {
		req.Header.Set(k, v)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("AI request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("failed to read AI response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return nil, &AIProviderError{StatusCode: resp.StatusCode, Body: string(respBody)}
	}
	return respBody, nil
}

// parseAIResponse pulls the answer text out of a provider envelope and parses
// the estimate from it. Only answer text counts: Claude's thinking blocks,
// Gemini's thought parts and an OpenAI reasoning model's hidden reasoning are
// skipped, and a response that stopped on its token limit or refused is an
// error rather than a half-parsed estimate.
func parseAIResponse(provider string, body []byte) (*AIResult, error) {
	var content, stop string

	switch provider {
	case "claude":
		var resp struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			StopReason string `json:"stop_reason"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("failed to parse Claude response")
		}
		var parts []string
		for _, block := range resp.Content {
			// Untyped blocks are taken as text for proxies that drop "type".
			if (block.Type == "text" || block.Type == "") && block.Text != "" {
				parts = append(parts, block.Text)
			}
		}
		content = strings.Join(parts, "")
		switch resp.StopReason {
		case "max_tokens", "refusal":
			stop = resp.StopReason
		}
	case "gemini":
		var resp struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text    string `json:"text"`
						Thought bool   `json:"thought"`
					} `json:"parts"`
				} `json:"content"`
				FinishReason string `json:"finishReason"`
			} `json:"candidates"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("failed to parse Gemini response")
		}
		if len(resp.Candidates) > 0 {
			c := resp.Candidates[0]
			var parts []string
			for _, part := range c.Content.Parts {
				if part.Text != "" && !part.Thought {
					parts = append(parts, part.Text)
				}
			}
			content = strings.Join(parts, "")
			switch c.FinishReason {
			case "", "STOP":
			default:
				stop = c.FinishReason
			}
		}
	default:
		var resp struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
					Refusal string `json:"refusal"`
				} `json:"message"`
				FinishReason string `json:"finish_reason"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("failed to parse AI response")
		}
		if len(resp.Choices) > 0 {
			c := resp.Choices[0]
			content = c.Message.Content
			switch {
			case c.Message.Refusal != "":
				stop = "refusal"
			case c.FinishReason == "length" || c.FinishReason == "content_filter":
				stop = c.FinishReason
			}
		}
	}

	if stop != "" {
		// A truncated or refused answer is not an estimate, even when it
		// happens to contain something that looks like JSON.
		return nil, fmt.Errorf("AI response incomplete (stopped: %s)", stop)
	}
	if content == "" {
		return nil, fmt.Errorf("empty AI response")
	}

	// Extract JSON from response
	content = strings.TrimSpace(content)
	if idx := strings.Index(content, "{"); idx >= 0 {
		if end := strings.LastIndex(content, "}"); end > idx {
			content = content[idx : end+1]
		}
	}

	var result AIResult
	if err := json.Unmarshal([]byte(content), &result); err != nil {
		return nil, fmt.Errorf("failed to parse AI JSON: %w", err)
	}

	if result.Calories == 0 && result.Food == "No food detected" {
		return nil, fmt.Errorf("NO_FOOD_DETECTED")
	}

	return &result, nil
}

// SumAIItems adds a described meal's items into the estimate's totals:
// calories are the sum of each item's reconciled, whole-kcal total (the
// figure the item is shown with), macros the plain sums. The model's own
// top-level figures are then not used, so the totals are exactly what the
// items the user reviews add up to.
func SumAIItems(items []AIItem) (int, map[string]float64) {
	calories := 0
	macros := map[string]float64{}
	for _, it := range items {
		calories += ReconcileCalories(&AIResult{Calories: it.Calories, Macros: it.Macros})
		for k, v := range it.Macros {
			macros[k] += v
		}
	}
	return calories, macros
}

// ReconcileCalories decides the estimate's calorie total from the model's own
// figure and its macros.
//
// The rule: expected = 4·protein + 4·carbs + 9·fat + 7·alcohol (Atwater). The
// model's total is kept when it lies within
//
//	[0.8·expected − 2·fiber, 1.2·expected + 2·fiber]
//
// and replaced by expected otherwise. The ±20 % band absorbs rounding and the
// model's own small inconsistencies; the ±2·fiber widening absorbs the two
// carbohydrate conventions (fiber inside carbs at 4 kcal/g, or outside them at
// ~2 kcal/g). A total outside the band contradicts the model's own breakdown,
// and then the breakdown — the part the user sees and can check — wins. With
// no usable macros (expected ≤ 0) the model's total stands.
//
// Before this, the total was always 4/4/9 of integer macros, which dropped
// alcohol (a beer came out at a third of its energy) and fiber, and compounded
// the macro rounding into the total.
func ReconcileCalories(r *AIResult) int {
	m := r.Macros
	expected := 4*m["protein"] + 4*m["carbs"] + 9*m["fat"] + 7*m["alcohol"]
	fiber := m["fiber"]
	model := r.Calories
	if expected <= 0 {
		return int(math.Round(math.Max(model, 0)))
	}
	lo := 0.8*expected - 2*fiber
	hi := 1.2*expected + 2*fiber
	if model >= lo && model <= hi && model > 0 {
		return int(math.Round(model))
	}
	return int(math.Round(expected))
}

// GetAIUsageToday returns the user's AI request count for day, the user's
// local calendar date ("YYYY-MM-DD", see FormatDateInTz). The daily limit
// resets at the user's midnight, not the database's: keyed on CURRENT_DATE it
// reset at 13:00 for an Auckland user and at 16:00 for one in Los Angeles. A
// missing row means zero usage; any other query error is propagated so
// callers can fail closed instead of treating outages as "no usage yet".
func GetAIUsageToday(ctx context.Context, pool *pgxpool.Pool, userID int, day string) (int, error) {
	var count int
	err := pool.QueryRow(ctx,
		"SELECT COALESCE(request_count, 0) FROM ai_usage WHERE user_id = $1 AND usage_date = $2::date",
		userID, day).Scan(&count)
	return aiUsageFromScan(count, err)
}

// aiUsageFromScan maps a usage-count scan result: no row means zero usage,
// while real database errors are propagated instead of being swallowed.
func aiUsageFromScan(count int, err error) (int, error) {
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, nil
		}
		return 0, err
	}
	return count, nil
}

// ReserveAIUsage atomically increments today's usage counter and returns the
// post-increment count. Callers reserve a slot BEFORE calling the provider —
// rejecting when the returned count exceeds the daily limit — so concurrent
// requests cannot all pass a stale pre-increment check. Reservations that do
// not produce an estimation are handed back via ReleaseAIUsage, with the same
// day — a request that straddles midnight must hand back the slot it took.
func ReserveAIUsage(ctx context.Context, pool *pgxpool.Pool, userID int, day string) (int, error) {
	var count int
	err := pool.QueryRow(ctx, `
		INSERT INTO ai_usage (user_id, usage_date, request_count)
		VALUES ($1, $2::date, 1)
		ON CONFLICT (user_id, usage_date) DO UPDATE SET request_count = ai_usage.request_count + 1
		RETURNING request_count`,
		userID, day).Scan(&count)
	if err != nil {
		return 0, err
	}
	return count, nil
}

// ReleaseAIUsage hands back a slot reserved by ReserveAIUsage (e.g. after a
// provider failure or an over-limit rejection), on the day it was reserved.
func ReleaseAIUsage(ctx context.Context, pool *pgxpool.Pool, userID int, day string) {
	if _, err := pool.Exec(ctx, `
		UPDATE ai_usage SET request_count = GREATEST(request_count - 1, 0)
		WHERE user_id = $1 AND usage_date = $2::date`,
		userID, day); err != nil {
		slog.Error("failed to release AI usage reservation", "error", err, "userID", userID)
	}
}

func hexDecode(s string) ([]byte, error) {
	if len(s)%2 != 0 {
		return nil, fmt.Errorf("invalid hex length")
	}
	b := make([]byte, len(s)/2)
	for i := 0; i < len(b); i++ {
		hi := unhex(s[2*i])
		lo := unhex(s[2*i+1])
		if hi == 0xFF || lo == 0xFF {
			return nil, fmt.Errorf("invalid hex char")
		}
		b[i] = hi<<4 | lo
	}
	return b, nil
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	}
	return 0xFF
}
