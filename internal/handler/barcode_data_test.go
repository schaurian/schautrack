package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/config"
	"schautrack/internal/dbtest"
)

const nutellaCode = "3017620422003"

// lookupOnce runs one app lookup of code and decodes the answer.
func lookupOnce(t *testing.T, h http.HandlerFunc, code string) (int, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	h(rec, withChiURLParam(httptest.NewRequest(http.MethodGet, "/api/barcode/"+code, nil), "code", code))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// Many EU and Australian labels give energy only in kJ. Those products used to
// come back as "No calorie data available" although OpenFoodFacts had the
// number. Fixtures are trimmed real OFF v2 product shapes.
func TestBarcodeEnergyFallback(t *testing.T) {
	for _, c := range []struct {
		name       string
		nutriments string
		wantKcal   any
	}{
		{"kcal present", `{"energy-kcal_100g":539,"energy-kj_100g":2255,"energy_100g":2255,"energy_unit":"kJ"}`, float64(539)},
		{"kJ only (energy-kj_100g)", `{"energy-kj_100g":1674,"energy_100g":1674,"proteins_100g":10.5}`, float64(400)},
		{"generic energy only (always kJ)", `{"energy_100g":418.4}`, float64(100)},
		{"numeric string", `{"energy-kj_100g":"836.8"}`, float64(200)},
		{"no energy at all", `{"proteins_100g":3}`, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			body := `{"status":1,"product":{"product_name":"Spread","nutriments":` + c.nutriments +
				`,"serving_size":"15 g","serving_quantity":"15"}}`
			h := barcodeLookup(&config.Config{}, stubFoodDatabase(t, 200, body), nil)
			status, out := lookupOnce(t, h, nutellaCode)
			if status != 200 || out["ok"] != true {
				t.Fatalf("answered %d %v", status, out)
			}
			if out["caloriesPer100g"] != c.wantKcal {
				t.Errorf("caloriesPer100g = %v, want %v", out["caloriesPer100g"], c.wantKcal)
			}
			if c.wantKcal != nil && out["servingQuantity"] != float64(15) {
				t.Errorf("servingQuantity = %v, want 15 from the string \"15\"", out["servingQuantity"])
			}
			// ODbL attribution travels with every product answer.
			if out["source"] != "openfoodfacts" || out["sourceUrl"] != "https://world.openfoodfacts.org/product/"+nutellaCode {
				t.Errorf("source = %v, sourceUrl = %v; want openfoodfacts and the product page", out["source"], out["sourceUrl"])
			}
		})
	}
}

// OpenFoodFacts asks for "AppName/Version (contact)". The contact used to fall
// back to a no-reply address; it is now the operator's address, the instance
// URL, or the project page, and never a hard-coded person.
func TestBarcodeUserAgent(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  config.Config
		want string
	}{
		{"support email", config.Config{BuildVersion: "1.2.3", SupportEmail: "ops@example.org", BaseURL: "https://t.example.org"}, "Schautrack/1.2.3 (ops@example.org)"},
		{"base url", config.Config{BuildVersion: "1.2.3", BaseURL: "https://t.example.org/"}, "Schautrack/1.2.3 (+https://t.example.org)"},
		{"neither", config.Config{BuildVersion: "1.2.3"}, "Schautrack/1.2.3 (+https://github.com/schaurian/schautrack)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Header.Get("User-Agent")
				_, _ = w.Write([]byte(`{"status":0}`))
			}))
			defer srv.Close()
			cfg := c.cfg
			lookupOnce(t, barcodeLookup(&cfg, srv.URL, nil), nutellaCode)
			if got != c.want {
				t.Errorf("User-Agent = %q, want %q", got, c.want)
			}
		})
	}
}

// countingFoodDatabase answers every lookup with the current status/body and
// counts the calls.
type countingFoodDatabase struct {
	calls  atomic.Int32
	status atomic.Int32
	body   atomic.Value
}

func newCountingFoodDatabase(t *testing.T, status int, body string) (*countingFoodDatabase, string) {
	t.Helper()
	db := &countingFoodDatabase{}
	db.status.Store(int32(status))
	db.body.Store(body)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		db.calls.Add(1)
		w.WriteHeader(int(db.status.Load()))
		_, _ = w.Write([]byte(db.body.Load().(string)))
	}))
	t.Cleanup(srv.Close)
	return db, srv.URL
}

func barcodeCachePool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	return newLifecycleEnvAt(t, dbtest.FreshDatabase(t)).pool
}

const kJOnlyProduct = `{"status":1,"product":{"product_name":"Knäckebrot","nutriments":{"energy-kj_100g":1590,"proteins_100g":9}}}`

// The lookup is proxied, so one instance's users share OpenFoodFacts' 15 reads
// per minute. A repeat scan is served from off_products without going upstream.
func TestBarcodeCacheHitSkipsUpstream(t *testing.T) {
	pool := barcodeCachePool(t)
	off, url := newCountingFoodDatabase(t, 200, kJOnlyProduct)
	h := barcodeLookup(&config.Config{}, url, pool)

	for i := range 3 {
		status, out := lookupOnce(t, h, nutellaCode)
		if status != 200 || out["caloriesPer100g"] != float64(380) || out["name"] != "Knäckebrot" {
			t.Fatalf("lookup %d: %d %v", i, status, out)
		}
	}
	if n := off.calls.Load(); n != 1 {
		t.Errorf("upstream calls = %d, want 1 (later lookups from the cache)", n)
	}

	// The cache holds the product as OpenFoodFacts sent it, not the answer,
	// so a parser fix (like the kJ fallback) reaches rows cached before it.
	var raw []byte
	if err := pool.QueryRow(context.Background(), `SELECT product FROM off_products WHERE code = $1`, nutellaCode).Scan(&raw); err != nil {
		t.Fatalf("cache row: %v", err)
	}
	var stored map[string]any
	_ = json.Unmarshal(raw, &stored)
	if _, ok := stored["nutriments"]; !ok {
		t.Errorf("cached product = %s, want the raw OFF product", raw)
	}
}

func TestBarcodeCacheNotFoundIsCachedBriefly(t *testing.T) {
	pool := barcodeCachePool(t)
	off, url := newCountingFoodDatabase(t, 404, `{"status":0}`)
	h := barcodeLookup(&config.Config{}, url, pool)

	for range 2 {
		if _, out := lookupOnce(t, h, nutellaCode); out["code"] != "NOT_FOUND" {
			t.Fatalf("answer %v, want NOT_FOUND", out)
		}
	}
	if n := off.calls.Load(); n != 1 {
		t.Errorf("upstream calls = %d, want 1", n)
	}

	// After a day the code is asked again: someone may have added it.
	if _, err := pool.Exec(context.Background(), `UPDATE off_products SET fetched_at = NOW() - interval '25 hours'`); err != nil {
		t.Fatal(err)
	}
	off.status.Store(200)
	off.body.Store(kJOnlyProduct)
	if _, out := lookupOnce(t, h, nutellaCode); out["ok"] != true {
		t.Fatalf("after the not-found TTL: %v, want the product", out)
	}
	if n := off.calls.Load(); n != 2 {
		t.Errorf("upstream calls = %d, want 2", n)
	}
}

func TestBarcodeCacheExpiredProductIsRefreshed(t *testing.T) {
	pool := barcodeCachePool(t)
	off, url := newCountingFoodDatabase(t, 200, kJOnlyProduct)
	h := barcodeLookup(&config.Config{}, url, pool)
	lookupOnce(t, h, nutellaCode)

	if _, err := pool.Exec(context.Background(), `UPDATE off_products SET fetched_at = NOW() - interval '31 days'`); err != nil {
		t.Fatal(err)
	}
	off.body.Store(`{"status":1,"product":{"product_name":"Knäckebrot neu","nutriments":{"energy-kcal_100g":360}}}`)
	if _, out := lookupOnce(t, h, nutellaCode); out["name"] != "Knäckebrot neu" {
		t.Fatalf("expired row answered %v, want the refreshed product", out)
	}
	if n := off.calls.Load(); n != 2 {
		t.Errorf("upstream calls = %d, want 2", n)
	}
}

// When OpenFoodFacts rate limits or is down, a product cached earlier is still
// served, however old. Failures themselves are never cached.
func TestBarcodeCacheServesStaleOnUpstreamFailure(t *testing.T) {
	pool := barcodeCachePool(t)
	off, url := newCountingFoodDatabase(t, 200, kJOnlyProduct)
	h := barcodeLookup(&config.Config{}, url, pool)
	lookupOnce(t, h, nutellaCode)

	if _, err := pool.Exec(context.Background(), `UPDATE off_products SET fetched_at = NOW() - interval '90 days'`); err != nil {
		t.Fatal(err)
	}
	off.status.Store(503)
	off.body.Store(``)
	if status, out := lookupOnce(t, h, nutellaCode); status != 200 || out["name"] != "Knäckebrot" {
		t.Fatalf("OFF down with a stale row: %d %v, want the cached product", status, out)
	}

	// A code with no cached row still reports the outage, and nothing is
	// written for it.
	const other = "5449000000996"
	if status, _ := lookupOnce(t, h, other); status != http.StatusBadGateway {
		t.Errorf("OFF down, nothing cached: %d, want 502", status)
	}
	var n int
	_ = pool.QueryRow(context.Background(), `SELECT count(*) FROM off_products WHERE code = $1`, other).Scan(&n)
	if n != 0 {
		t.Errorf("an upstream failure was cached")
	}
}
