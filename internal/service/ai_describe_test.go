package service

import (
	"context"
	"encoding/json"
	"testing"
)

// A meal described in words goes to the provider as text alone. Every
// provider rejects an image part with no data, so none may be sent; and the
// schema asks for the per-food items the user reviews, while a photo keeps the
// schema it had.

const describedJSON = `{"calories":330,"food":"Eggs and rye bread","confidence":"medium",` +
	`"macros":{"protein":17,"carbs":21,"fat":21,"fiber":3,"sugar":1,"alcohol":0},` +
	`"items":[` +
	`{"name":"Two eggs","grams":100,"calories":155,"macros":{"protein":13,"carbs":1.1,"fat":11,"fiber":0,"sugar":1,"alcohol":0}},` +
	`{"name":"Rye bread with butter","grams":50.4,"calories":170,"macros":{"protein":4,"carbs":20,"fat":10,"fiber":3,"sugar":0,"alcohol":0}}]}`

// requestParts returns the content parts of the one user message, whatever
// the provider calls them.
func requestParts(t *testing.T, provider string, b map[string]any) []map[string]any {
	t.Helper()
	var raw any
	switch provider {
	case "gemini":
		contents, _ := b["contents"].([]any)
		raw = contents[0].(map[string]any)["parts"]
	default:
		msgs, _ := b["messages"].([]any)
		raw = msgs[0].(map[string]any)["content"]
	}
	list, _ := raw.([]any)
	out := make([]map[string]any, 0, len(list))
	for _, p := range list {
		out = append(out, p.(map[string]any))
	}
	return out
}

func isImagePart(p map[string]any) bool {
	return p["type"] == "image" || p["type"] == "image_url" || p["inlineData"] != nil
}

func requestSchema(provider string, b map[string]any) any {
	switch provider {
	case "claude":
		return jsonPath(b, "output_config", "format", "schema")
	case "gemini":
		return jsonPath(b, "generationConfig", "responseJsonSchema")
	default:
		return jsonPath(b, "response_format", "json_schema", "schema")
	}
}

func TestCallAIProvider_DescriptionSendsTextOnlyAndAsksForItems(t *testing.T) {
	models := map[string]string{"openai": "gpt-6-luna", "claude": "claude-haiku-5-5", "gemini": "gemini-3.8-flash", "ollama": "qwen3:8b"}
	for provider, model := range models {
		t.Run(provider, func(t *testing.T) {
			url, bodies, _ := captureProvider(t, okEnvelope[provider])
			if _, err := CallAIProvider(context.Background(), provider, "k", url, "", "", "describe prompt", model); err != nil {
				t.Fatalf("CallAIProvider: %v", err)
			}
			b := (*bodies)[0]
			parts := requestParts(t, provider, b)
			if len(parts) != 1 || isImagePart(parts[0]) {
				t.Fatalf("parts = %v, want the prompt alone with no image part", parts)
			}
			if parts[0]["text"] != "describe prompt" {
				t.Errorf("text part = %v, want the prompt", parts[0])
			}
			if jsonPath(requestSchema(provider, b).(map[string]any), "properties", "items") == nil {
				t.Errorf("schema has no items: %v", requestSchema(provider, b))
			}
		})
	}
}

func TestCallAIProvider_PhotoKeepsImageAndSchemaWithoutItems(t *testing.T) {
	models := map[string]string{"openai": "gpt-6-luna", "claude": "claude-haiku-5-5", "gemini": "gemini-3.8-flash", "ollama": "qwen3-vl:8b"}
	for provider, model := range models {
		t.Run(provider, func(t *testing.T) {
			url, bodies, _ := captureProvider(t, okEnvelope[provider])
			if _, err := CallAIProvider(context.Background(), provider, "k", url, "Zg==", "image/jpeg", "p", model); err != nil {
				t.Fatalf("CallAIProvider: %v", err)
			}
			b := (*bodies)[0]
			images := 0
			for _, p := range requestParts(t, provider, b) {
				if isImagePart(p) {
					images++
				}
			}
			if images != 1 {
				t.Errorf("image parts = %d, want 1", images)
			}
			if jsonPath(requestSchema(provider, b).(map[string]any), "properties", "items") != nil {
				t.Errorf("a photo estimate's schema must not change: it gained items")
			}
		})
	}
}

// The plain retry (no schema) must keep the text-only shape too.
func TestCallAIProvider_DescriptionRetryStaysTextOnly(t *testing.T) {
	url, bodies, _ := captureProvider(t, okEnvelope["openai"], 400, 200)
	if _, err := CallAIProvider(context.Background(), "openai", "k", url, "", "", "p", "gpt-4o"); err != nil {
		t.Fatalf("CallAIProvider: %v", err)
	}
	if len(*bodies) != 2 {
		t.Fatalf("requests = %d, want the tuned one and one retry", len(*bodies))
	}
	for _, p := range requestParts(t, "openai", (*bodies)[1]) {
		if isImagePart(p) {
			t.Errorf("retry sent an image part: %v", p)
		}
	}
}

func TestParseAIResponse_Items(t *testing.T) {
	env := `{"content":[{"type":"text","text":` + quoteJSON(describedJSON) + `}],"stop_reason":"end_turn"}`
	got, err := parseAIResponse("claude", []byte(env))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 2 || got.Items[1].Name != "Rye bread with butter" || got.Items[1].Grams != 50.4 || got.Items[0].Macros["carbs"] != 1.1 {
		t.Errorf("items = %+v", got.Items)
	}
}

func TestSumAIItems(t *testing.T) {
	var r AIResult
	if err := json.Unmarshal([]byte(describedJSON), &r); err != nil {
		t.Fatal(err)
	}
	cal, macros := SumAIItems(r.Items)
	if cal != 325 {
		t.Errorf("calories = %d, want 155 + 170", cal)
	}
	if macros["protein"] != 17 || macros["fat"] != 21 || macros["carbs"] != 21.1 {
		t.Errorf("macros = %v", macros)
	}

	// Each item is reconciled on its own: an item whose total contradicts its
	// own macros takes the macro sum, as a whole estimate would.
	off := []AIItem{
		{Name: "a", Grams: 10, Calories: 900, Macros: map[string]float64{"protein": 10}}, // 40 expected
		{Name: "coffee", Grams: 250, Calories: 5, Macros: map[string]float64{}},          // no macros: kept
	}
	if cal, _ := SumAIItems(off); cal != 45 {
		t.Errorf("calories = %d, want 40 + 5", cal)
	}
}
