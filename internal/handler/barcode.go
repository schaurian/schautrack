package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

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

// Cache lifetimes for off_products. A product's label changes rarely, so a
// month keeps an instance far under OpenFoodFacts' 15 product reads per minute
// per IP — a budget every user of the instance shares, because the lookup is
// proxied. An unknown code is retried after a day, since that is when someone
// may have added it.
const (
	barcodeCacheTTL         = 30 * 24 * time.Hour
	barcodeNotFoundCacheTTL = 24 * time.Hour
)

// Barcode looks barcodes up on OpenFoodFacts, through the off_products cache
// when pool is not nil.
func Barcode(cfg *config.Config, pool *pgxpool.Pool) http.HandlerFunc {
	return barcodeLookup(cfg, openFoodFactsURL, pool)
}

// offUserAgent identifies this instance to OpenFoodFacts, which asks every
// client for "AppName/Version (contact)". The contact is the operator's
// SUPPORT_EMAIL, else the instance's BASE_URL, else the project page — never a
// no-reply address, which would defeat the point of a contact.
func offUserAgent(cfg *config.Config) string {
	contact := "+https://github.com/schaurian/schautrack"
	switch {
	case cfg.SupportEmail != "":
		contact = cfg.SupportEmail
	case cfg.BaseURL != "":
		contact = "+" + strings.TrimRight(cfg.BaseURL, "/")
	}
	return fmt.Sprintf("Schautrack/%s (%s)", orDefault(cfg.BuildVersion, "dev"), contact)
}

// barcodeLookup is Barcode against the OpenFoodFacts instance at baseURL.
// A nil pool means no cache: every lookup goes upstream.
func barcodeLookup(cfg *config.Config, baseURL string, pool *pgxpool.Pool) http.HandlerFunc {
	userAgent := offUserAgent(cfg)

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

		ctx := r.Context()
		hit := readBarcodeCache(ctx, pool, code)
		if hit != nil && hit.fresh() {
			if hit.product == nil {
				productNotFound(w)
				return
			}
			writeProduct(w, code, hit.product)
			return
		}

		// upstreamFailed answers a lookup OpenFoodFacts could not serve. A
		// product cached earlier is still the right answer, however old:
		// labels rarely change, and a stale answer beats none while OFF is
		// rate limiting or down.
		upstreamFailed := func(status int, msg string) {
			if hit != nil && hit.product != nil {
				writeProduct(w, code, hit.product)
				return
			}
			ErrorJSON(w, status, msg)
		}

		client := &http.Client{Timeout: 10 * time.Second}
		req, err := http.NewRequestWithContext(ctx, "GET",
			fmt.Sprintf("%s/api/v2/product/%s?fields=product_name,nutriments,serving_quantity,serving_size", baseURL, code), nil)
		if err != nil {
			ErrorJSON(w, http.StatusInternalServerError, "Failed to create request.")
			return
		}
		req.Header.Set("User-Agent", userAgent)

		resp, err := client.Do(req)
		if err != nil {
			upstreamFailed(http.StatusGatewayTimeout, "Food database request timed out.")
			return
		}
		defer resp.Body.Close()

		// OpenFoodFacts answers a product it does not know with 404. That is
		// an answer, not an outage: report it like any other unknown product.
		if resp.StatusCode == http.StatusNotFound {
			writeBarcodeCache(ctx, pool, code, nil)
			productNotFound(w)
			return
		}
		if resp.StatusCode != 200 {
			upstreamFailed(http.StatusBadGateway, "Failed to reach food database.")
			return
		}

		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var data struct {
			Status  int             `json:"status"`
			Product json.RawMessage `json:"product"`
		}
		if err := json.Unmarshal(body, &data); err != nil {
			upstreamFailed(http.StatusBadGateway, "Failed to reach food database.")
			return
		}
		if data.Status != 1 || len(data.Product) == 0 {
			writeBarcodeCache(ctx, pool, code, nil)
			productNotFound(w)
			return
		}
		writeBarcodeCache(ctx, pool, code, data.Product)
		writeProduct(w, code, data.Product)
	}
}

// offProduct is the part of an OpenFoodFacts product the lookup reads.
type offProduct struct {
	Name            string         `json:"product_name"`
	Nutriments      map[string]any `json:"nutriments"`
	ServingSize     string         `json:"serving_size"`
	ServingQuantity any            `json:"serving_quantity"`
}

// offNumber reads an OpenFoodFacts number, which arrives as a JSON number or,
// for some products, as a numeric string.
func offNumber(v any) (float64, bool) {
	switch val := v.(type) {
	case float64:
		return val, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
		return f, err == nil
	}
	return 0, false
}

// kJPerKcal converts label energy in kilojoules to kilocalories.
const kJPerKcal = 4.184

// offKcalPer100g is the product's energy per 100 g in kcal. Many EU and
// Australian labels give only kJ, which OpenFoodFacts stores as energy-kj_100g
// and in energy_100g (always kJ); those used to come back as "no calorie
// data".
func offKcalPer100g(n map[string]any) (int, bool) {
	if v, ok := offNumber(n["energy-kcal_100g"]); ok {
		return int(math.Round(v)), true
	}
	for _, field := range []string{"energy-kj_100g", "energy_100g"} {
		if v, ok := offNumber(n[field]); ok {
			return int(math.Round(v / kJPerKcal)), true
		}
	}
	return 0, false
}

// offProductURL is the product's page, linked as the data's source.
func offProductURL(code string) string {
	return openFoodFactsURL + "/product/" + code
}

// writeProduct answers with a product from OpenFoodFacts (fresh or cached).
// Every answer names its source and links the product page: OpenFoodFacts is
// ODbL, which asks re-users to attribute the database.
func writeProduct(w http.ResponseWriter, code string, raw json.RawMessage) {
	var p offProduct
	if err := json.Unmarshal(raw, &p); err != nil {
		productNotFound(w)
		return
	}
	n := p.Nutriments
	name := p.Name
	if name == "" {
		name = "Unknown product"
	}
	if len(name) > 120 {
		name = name[:120]
	}
	source := map[string]any{"source": "openfoodfacts", "sourceUrl": offProductURL(code)}

	cals, ok := offKcalPer100g(n)
	if !ok {
		out := map[string]any{
			"ok": true, "name": name, "caloriesPer100g": nil,
			"macrosPer100g": map[string]any{}, "servingSize": nil,
			"servingQuantity": nil, "note": "No calorie data available for this product.",
		}
		maps.Copy(out, source)
		JSON(w, http.StatusOK, out)
		return
	}

	macroMap := map[string]string{
		"protein": "proteins_100g", "carbs": "carbohydrates_100g",
		"fat": "fat_100g", "fiber": "fiber_100g", "sugar": "sugars_100g",
	}
	macros := map[string]any{}
	for key, field := range macroMap {
		if v, ok := offNumber(n[field]); ok {
			macros[key] = math.Round(v*10) / 10
		}
	}

	var servingQuantity *float64
	if sq, ok := offNumber(p.ServingQuantity); ok && sq > 0 {
		servingQuantity = &sq
	}

	var servingSize *string
	if p.ServingSize != "" {
		servingSize = &p.ServingSize
	}

	out := map[string]any{
		"ok": true, "name": name, "caloriesPer100g": cals,
		"macrosPer100g": macros, "servingSize": servingSize,
		"servingQuantity": servingQuantity,
	}
	maps.Copy(out, source)
	JSON(w, http.StatusOK, out)
}

// barcodeCacheRow is an off_products row: product is nil for a code
// OpenFoodFacts does not know.
type barcodeCacheRow struct {
	product   json.RawMessage
	fetchedAt time.Time
}

func (c *barcodeCacheRow) fresh() bool {
	ttl := barcodeCacheTTL
	if c.product == nil {
		ttl = barcodeNotFoundCacheTTL
	}
	return time.Since(c.fetchedAt) < ttl
}

// readBarcodeCache returns the cached row for code, or nil. A cache that
// cannot be read is no cache: the lookup goes upstream as before.
func readBarcodeCache(ctx context.Context, pool *pgxpool.Pool, code string) *barcodeCacheRow {
	if pool == nil {
		return nil
	}
	var row barcodeCacheRow
	var product []byte
	err := pool.QueryRow(ctx, `SELECT product, fetched_at FROM off_products WHERE code = $1`, code).Scan(&product, &row.fetchedAt)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			slog.Warn("barcode cache read failed", "error", err)
		}
		return nil
	}
	if product != nil {
		row.product = product
	}
	return &row
}

// writeBarcodeCache stores what OpenFoodFacts answered for code: the product
// as received (so a later parser fix applies to cached rows too), or NULL for
// not found. Upstream failures are never cached.
func writeBarcodeCache(ctx context.Context, pool *pgxpool.Pool, code string, product json.RawMessage) {
	if pool == nil {
		return
	}
	var arg any
	if product != nil {
		arg = []byte(product)
	}
	if _, err := pool.Exec(context.WithoutCancel(ctx), `
		INSERT INTO off_products (code, product, fetched_at) VALUES ($1, $2, NOW())
		ON CONFLICT (code) DO UPDATE SET product = EXCLUDED.product, fetched_at = EXCLUDED.fetched_at`,
		code, arg); err != nil {
		slog.Warn("barcode cache write failed", "error", err)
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
