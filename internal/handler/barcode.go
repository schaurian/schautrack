package handler

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"time"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/config"
)

var barcodeRe = regexp.MustCompile(`^\d{8,13}$`)

// hasValidCheckDigit verifies the GS1 check digit for EAN-8 (8), UPC-A (12),
// and EAN-13 (13). Other lengths skip validation (no standard checksum to
// verify). The standard GS1 algorithm: from the right, multiply each non-check
// digit alternately by 3 and 1, sum, and the check digit is (10 - sum%10) % 10.
func hasValidCheckDigit(code string) bool {
	n := len(code)
	if n != 8 && n != 12 && n != 13 {
		return true
	}
	var sum int
	for i := 0; i < n-1; i++ {
		d := int(code[i] - '0')
		if (n-1-i)%2 == 1 {
			sum += d * 3
		} else {
			sum += d
		}
	}
	expected := (10 - sum%10) % 10
	return int(code[n-1]-'0') == expected
}

// openFoodFactsURL is the food database the barcode lookup queries.
const openFoodFactsURL = "https://world.openfoodfacts.org"

func Barcode(cfg *config.Config) http.HandlerFunc {
	return barcodeLookup(cfg, openFoodFactsURL)
}

// barcodeLookup is Barcode against the OpenFoodFacts instance at baseURL.
func barcodeLookup(cfg *config.Config, baseURL string) http.HandlerFunc {
	userAgent := fmt.Sprintf("Schautrack/%s (%s)", cfg.BuildVersion, orDefault(cfg.SupportEmail, "noreply@schautrack.app"))

	return func(w http.ResponseWriter, r *http.Request) {
		code := chi.URLParam(r, "code")
		if !barcodeRe.MatchString(code) {
			ErrorJSON(w, http.StatusBadRequest, "Invalid barcode format.")
			return
		}
		if !hasValidCheckDigit(code) {
			JSON(w, http.StatusOK, map[string]any{
				"ok":    false,
				"error": "Barcode check digit invalid — likely misread. Please rescan or enter manually.",
				"code":  "CHECK_DIGIT",
			})
			return
		}

		client := &http.Client{Timeout: 10 * time.Second}
		req, err := http.NewRequestWithContext(r.Context(), "GET",
			fmt.Sprintf("%s/api/v2/product/%s?fields=product_name,nutriments,serving_quantity,serving_size", baseURL, code), nil)
		if err != nil {
			ErrorJSON(w, http.StatusInternalServerError, "Failed to create request.")
			return
		}
		req.Header.Set("User-Agent", userAgent)

		resp, err := client.Do(req)
		if err != nil {
			ErrorJSON(w, http.StatusGatewayTimeout, "Food database request timed out.")
			return
		}
		defer resp.Body.Close()

		// OpenFoodFacts answers a product it does not know with 404. That is
		// an answer, not an outage: report it like any other unknown product.
		if resp.StatusCode == http.StatusNotFound {
			productNotFound(w)
			return
		}
		if resp.StatusCode != 200 {
			ErrorJSON(w, http.StatusBadGateway, "Failed to reach food database.")
			return
		}

		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var data struct {
			Status  int `json:"status"`
			Product struct {
				Name            string         `json:"product_name"`
				Nutriments      map[string]any `json:"nutriments"`
				ServingSize     string         `json:"serving_size"`
				ServingQuantity any            `json:"serving_quantity"`
			} `json:"product"`
		}
		if err := json.Unmarshal(body, &data); err != nil || data.Status != 1 {
			productNotFound(w)
			return
		}

		p := data.Product
		n := p.Nutriments
		round := func(v any) *int {
			switch val := v.(type) {
			case float64:
				r := int(math.Round(val))
				return &r
			}
			return nil
		}

		cals := round(n["energy-kcal_100g"])
		name := p.Name
		if name == "" {
			name = "Unknown product"
		}
		if len(name) > 120 {
			name = name[:120]
		}

		if cals == nil {
			JSON(w, http.StatusOK, map[string]any{
				"ok": true, "name": name, "caloriesPer100g": nil,
				"macrosPer100g": map[string]any{}, "servingSize": nil,
				"servingQuantity": nil, "note": "No calorie data available for this product.",
			})
			return
		}

		macroMap := map[string]string{
			"protein": "proteins_100g", "carbs": "carbohydrates_100g",
			"fat": "fat_100g", "fiber": "fiber_100g", "sugar": "sugars_100g",
		}
		macros := map[string]any{}
		for key, field := range macroMap {
			if v, ok := n[field].(float64); ok {
				macros[key] = math.Round(v*10) / 10
			}
		}

		var servingQuantity *float64
		if sq, ok := p.ServingQuantity.(float64); ok && sq > 0 {
			servingQuantity = &sq
		}

		var servingSize *string
		if p.ServingSize != "" {
			servingSize = &p.ServingSize
		}

		JSON(w, http.StatusOK, map[string]any{
			"ok": true, "name": name, "caloriesPer100g": cals,
			"macrosPer100g": macros, "servingSize": servingSize,
			"servingQuantity": servingQuantity,
		})
	}
}

// productNotFound is the app's answer for a barcode the food database does not
// know: 200 with ok:false, so the scanner offers manual entry instead of an
// error. The code lets /api/v1 map it to 404 without reading the prose.
func productNotFound(w http.ResponseWriter) {
	JSON(w, http.StatusOK, map[string]any{"ok": false, "error": "Product not found.", "code": "NOT_FOUND"})
}

func orDefault(s, def string) string {
	if s != "" {
		return s
	}
	return def
}
