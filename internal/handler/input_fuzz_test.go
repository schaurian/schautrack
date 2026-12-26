package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/config"
	"schautrack/internal/service"
)

// FuzzOptional drives handler.Optional[T] — the PATCH tri-state — with
// arbitrary JSON bodies, for four element types.
//
// The oracle is encoding/json itself, decoding the same body twice more: into
// a plain *T (what the value is, and whether it is valid at all), and into a
// json.RawMessage (whether the key was present, even as null). Both use the
// same field-name matching as Optional — case-insensitive, last duplicate
// wins — so neither quirk can produce a false crasher. FuzzDecodeV1 covers
// the 4xx side through decodeV1; this covers the meaning.
//
// Properties asserted:
//
//   - never panics;
//   - Optional[T] accepts exactly the bodies *T accepts;
//   - Set == the key was present, as a value or as null;
//   - Value == nil exactly when the (last) value was null, and otherwise
//     equals what *T decoded;
//   - an Optional with a value marshals back to that value.
func FuzzOptional(f *testing.F) {
	for _, s := range []string{
		`{}`, `{"f":null}`, `{"f":1}`, `{"f":0}`, `{"f":-1.5}`, `{"f":"x"}`, `{"f":true}`,
		`{"F":2}`, `{"f":1,"f":null}`, `{"f":null,"f":3}`, `{"f":"1"}`, `{"f":1e400}`,
		`{"f":[1]}`, `{"f":{}}`, `{"g":1}`, `{"f": null }`, `{"f":nul}`, `{"f":4}`,
		`{"ſ":5}`, `{"f":"\ud800"}`, `null`, `[]`, `{"f":12345678901234567890}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		checkOptional[int](t, body)
		checkOptional[float64](t, body)
		checkOptional[string](t, body)
		checkOptional[bool](t, body)
	})
}

func checkOptional[T any](t *testing.T, body []byte) {
	t.Helper()
	var opt struct {
		F Optional[T] `json:"f"`
	}
	var plain struct {
		F *T `json:"f"`
	}
	var present struct {
		F json.RawMessage `json:"f"`
	}
	errOpt := json.Unmarshal(body, &opt)
	errPlain := json.Unmarshal(body, &plain)
	errRaw := json.Unmarshal(body, &present)
	if (errOpt == nil) != (errPlain == nil) {
		t.Fatalf("%T: body %q: Optional error %v, *T error %v", *new(T), body, errOpt, errPlain)
	}
	if errOpt != nil || errRaw != nil {
		return
	}
	wasPresent := len(present.F) > 0
	if opt.F.Set != wasPresent {
		t.Fatalf("%T: body %q: Set = %v, key present = %v", *new(T), body, opt.F.Set, wasPresent)
	}
	if !opt.F.Set {
		if opt.F.Value != nil {
			t.Fatalf("%T: body %q: absent but Value = %v", *new(T), body, *opt.F.Value)
		}
		return
	}
	if (opt.F.Value == nil) != (plain.F == nil) {
		t.Fatalf("%T: body %q: Optional null = %v, *T null = %v", *new(T), body, opt.F.Value == nil, plain.F == nil)
	}
	if opt.F.Value == nil {
		return
	}
	if !reflect.DeepEqual(*opt.F.Value, *plain.F) {
		t.Fatalf("%T: body %q: Optional = %v, *T = %v", *new(T), body, *opt.F.Value, *plain.F)
	}
	out, err := json.Marshal(opt.F)
	if err != nil {
		t.Fatalf("%T: marshal %v: %v", *new(T), *opt.F.Value, err)
	}
	var back T
	if err := json.Unmarshal(out, &back); err != nil || !reflect.DeepEqual(back, *opt.F.Value) {
		t.Fatalf("%T: %v marshals to %s, which decodes to %v (%v)", *new(T), *opt.F.Value, out, back, err)
	}
}

// gtinCheckDigit is an independent GS1 check: left-pad to GTIN-14, weight the
// first thirteen digits 3,1,3,1,... from the left.
func gtinCheckDigit(code string) bool {
	padded := strings.Repeat("0", 14-len(code)) + code
	sum := 0
	for i := 0; i < 13; i++ {
		d := int(padded[i] - '0')
		if i%2 == 0 {
			d *= 3
		}
		sum += d
	}
	return int(padded[13]-'0') == (10-sum%10)%10
}

// FuzzBarcodeLookup drives the barcode route with arbitrary {code} path
// values, against a stand-in for OpenFoodFacts.
//
// The code is spliced into the upstream URL, so validation is the only thing
// between a caller and the path of an outbound request.
//
// Properties asserted:
//
//   - never panics;
//   - the format check accepts exactly 8 to 13 ASCII digits;
//   - for EAN-8, UPC-A and EAN-13 the check digit agrees with an independent
//     GTIN-14 implementation; other lengths skip it;
//   - the upstream is asked only for a code that passed both checks, and only
//     for exactly /api/v2/product/<code>;
//   - a refused code is a 400 (format) or the CHECK_DIGIT answer, never a 5xx.
func FuzzBarcodeLookup(f *testing.F) {
	for _, s := range []string{
		"4006381333931", "40063813", "036000291452", "12345670", "4006381333932",
		"1234567", "12345678901234", "123456789", "١٢٣٤٥٦٧٨", "40063813\n", "4006381333931/../../x",
		"4006381333931?x=1", "4006381333931%2F", "", "abcdefgh", "0000000000000", " 40063813",
	} {
		f.Add(s)
	}
	var mu sync.Mutex
	var asked []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.EscapedPath())
		mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
	}))
	f.Cleanup(upstream.Close)
	h := barcodeLookup(&config.Config{BuildVersion: "fuzz"}, upstream.URL, nil)

	f.Fuzz(func(t *testing.T, code string) {
		format := len(code) >= 8 && len(code) <= 13 && strings.Trim(code, "0123456789") == ""
		if barcodeRe.MatchString(code) != format {
			t.Fatalf("barcodeRe.MatchString(%q) = %v, want %v", code, !format, format)
		}
		checked := format
		if format && (len(code) == 8 || len(code) == 12 || len(code) == 13) {
			checked = gtinCheckDigit(code)
			if hasValidCheckDigit(code) != checked {
				t.Fatalf("hasValidCheckDigit(%q) = %v, GTIN-14 says %v", code, !checked, checked)
			}
		}

		mu.Lock()
		asked = asked[:0]
		mu.Unlock()
		req := httptest.NewRequest(http.MethodGet, "/api/barcode/x", nil)
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("code", code)
		req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
		rec := httptest.NewRecorder()
		h(rec, req)

		mu.Lock()
		got := append([]string(nil), asked...)
		mu.Unlock()
		if !format || !checked {
			if len(got) != 0 {
				t.Fatalf("code %q was refused, but upstream was asked %v", code, got)
			}
			if rec.Code >= 500 {
				t.Fatalf("code %q answered %d", code, rec.Code)
			}
			return
		}
		if len(got) != 1 || got[0] != "/api/v2/product/"+code {
			t.Fatalf("code %q: upstream was asked %v", code, got)
		}
	})
}

// FuzzBuildEntryUpdates drives the PATCH body of POST /entries/:id/update and
// the amount classification CreateEntry uses, with arbitrary JSON.
//
// Properties asserted:
//
//   - never panics;
//   - an error message comes with no fragments; otherwise fragments and bind
//     values pair up, numbered $1..$n in order, each column at most once and
//     each from the set the handler may write;
//   - amount is an int within ±MaxEntryCalories;
//   - a macro is NULL or 1..MaxEntryMacro — never 0. Zero clears the macro:
//     "0" always did, "00", "+0" and "-0" stored 0 grams instead;
//   - a name is NULL or non-empty valid UTF-8 within MaxEntryNameBytes, and
//     its fragment is present exactly when the key was;
//   - classifyAmount refuses exactly the present, unparseable amounts, and a
//     calorie entry it reports is non-zero and within range.
func FuzzBuildEntryUpdates(f *testing.F) {
	for _, s := range []string{
		`{"name":"Pizza","amount":"100+50","protein_g":"12"}`,
		`{"name":null,"amount":null,"protein_g":null}`,
		`{"name":"","amount":"","protein_g":""}`,
		`{"protein_g":"0"}`, `{"protein_g":"00"}`, `{"protein_g":"+0"}`, `{"protein_g":"-0"}`,
		`{"protein_g":0}`, `{"protein_g":-0.0}`, `{"protein_g":1e3}`, `{"protein_g":"999"}`,
		`{"protein_g":"1000"}`, `{"protein_g":12.5}`, `{"carbs_g":true}`, `{"fat_g":[1]}`,
		`{"amount":"0x10"}`, `{"amount":1e21}`, `{"amount":"9999"}`, `{"amount":"-10000"}`,
		`{"amount":"0"}`, `{"amount":"10-10"}`, `{"amount":{}}`,
		`{"name":"` + strings.Repeat("ü", 70) + `"}`, `{"name":"  \t "}`, `{"name":5}`,
		`{"Name":"x","AMOUNT":"5"}`,
	} {
		f.Add([]byte(s))
	}
	allowed := map[string]bool{"entry_name": true, "amount": true}
	for _, k := range service.MacroKeys {
		allowed[k+"_g"] = true
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		var body map[string]any
		// ReadJSON refuses a body with a \u0000 escape before this runs.
		if rejectNUL(raw) != nil || json.Unmarshal(raw, &body) != nil {
			return
		}
		updates, values, msg := buildEntryUpdates(body)
		if msg != "" {
			if updates != nil || values != nil {
				t.Fatalf("body %s: error %q with fragments %v", raw, msg, updates)
			}
		} else {
			if len(updates) != len(values) {
				t.Fatalf("body %s: %d fragments, %d values", raw, len(updates), len(values))
			}
			seen := map[string]bool{}
			nameSet := false
			for i, u := range updates {
				col, ph, ok := strings.Cut(u, " = ")
				if !ok || ph != "$"+itoa(i+1) || !allowed[col] || seen[col] {
					t.Fatalf("body %s: fragment %d %q", raw, i, u)
				}
				seen[col] = true
				v := values[i]
				switch col {
				case "entry_name":
					nameSet = true
					if p := v.(*string); p != nil && (*p == "" || len(*p) > MaxEntryNameBytes || !utf8.ValidString(*p)) {
						t.Fatalf("body %s: name %q", raw, *p)
					}
				case "amount":
					if n := v.(int); n < -MaxEntryCalories || n > MaxEntryCalories {
						t.Fatalf("body %s: amount %d", raw, n)
					}
				default:
					if v != nil {
						if n := v.(int); n < 1 || n > MaxEntryMacro {
							t.Fatalf("body %s: %s = %d; a macro is NULL or 1..%d", raw, col, n, MaxEntryMacro)
						}
					}
				}
			}
			if _, has := body["name"]; has != nameSet {
				t.Fatalf("body %s: name key present = %v, fragment = %v", raw, has, nameSet)
			}
		}

		rawAmount := ""
		if v, _ := optionalString(body, "amount"); v != nil {
			rawAmount = *v
		}
		d := classifyAmount(rawAmount, MaxEntryCalories)
		res := service.ParseAmount(rawAmount, MaxEntryCalories)
		if d.Reject != (!res.Ok && rawAmount != "") || (d.Reject && d.RejectMsg == "") {
			t.Fatalf("classifyAmount(%q) = %+v, parse %+v", rawAmount, d, res)
		}
		if d.HasCalorieEntry && (d.Value == 0 || d.Value < -MaxEntryCalories || d.Value > MaxEntryCalories) {
			t.Fatalf("classifyAmount(%q) = %+v", rawAmount, d)
		}
	})
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// FuzzIdempotencyKey drives the Idempotency-Key header check with arbitrary
// bytes, as the header arrives off the wire.
//
// Properties asserted:
//
//   - never panics;
//   - a key is refused exactly when it is longer than 255 bytes, is not
//     valid UTF-8, or holds a NUL — the three things that would otherwise
//     reach the TEXT column and fail the INSERT with a 500;
//   - a refusal is a 400 problem, sent before the handler runs and before
//     the body is read; an absent key goes straight to the handler. (An
//     accepted key goes on to the database, which the integration tests
//     cover; this target never reaches it.)
func FuzzIdempotencyKey(f *testing.F) {
	for _, s := range []string{
		"", "abc", "550e8400-e29b-41d4-a716-446655440000", strings.Repeat("k", 255),
		strings.Repeat("k", 256), strings.Repeat("é", 128), "a\x00b", "\xff\xfe", "\xed\xa0\x80",
		" spaced key ", "ключ", "🔑",
	} {
		f.Add(s)
	}
	h := &V1Handler{}
	f.Fuzz(func(t *testing.T, key string) {
		want := len(key) <= maxIdempotencyKeyLen && utf8.ValidString(key) && !strings.Contains(key, "\x00")
		p := idempotencyKeyProblem(key)
		if (p == nil) != want {
			t.Fatalf("idempotencyKeyProblem(%q) = %v, want accepted = %v", key, p, want)
		}
		if p != nil && p.Status != http.StatusBadRequest {
			t.Fatalf("idempotencyKeyProblem(%q) status %d", key, p.Status)
		}
		if key != "" && want {
			return // needs a user and a pool
		}
		called := false
		wrapped := h.withIdempotency(func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusCreated)
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/entries", bytes.NewReader([]byte(`{}`)))
		req.Header[idempotencyHeader] = []string{key}
		rec := httptest.NewRecorder()
		wrapped(rec, req)
		if key == "" {
			if !called {
				t.Fatalf("no key, but the handler did not run")
			}
			return
		}
		if called || rec.Code != http.StatusBadRequest ||
			!strings.HasPrefix(rec.Header().Get("Content-Type"), "application/problem+json") {
			t.Fatalf("key %q: handler ran = %v, status %d, type %q", key, called, rec.Code, rec.Header().Get("Content-Type"))
		}
	})
}

// FuzzSanitizeDateRange drives the dashboard's date-range clamp with
// arbitrary query values and zones.
//
// Properties asserted:
//
//   - never panics;
//   - both ends are valid dates, start <= end, end is not after today in the
//     zone, and the range spans at most MaxHistoryDays days;
//   - a valid end that is not in the future is kept as given, and a valid
//     start inside the window is kept too.
func FuzzSanitizeDateRange(f *testing.F) {
	f.Add("2026-12-01", "2026-12-20", 7, "UTC")
	f.Add("", "", 1, "Europe/Berlin")
	f.Add("1900-01-01", "2200-12-31", 400, "Pacific/Kiritimati")
	f.Add(" 2026-12-01 ", "2026-02-30", 0, "Etc/GMT+12")
	f.Add("2026-12-20", "2026-12-01", -5, "Not/AZone")
	f.Add("9999-99-99", "2026-1-1", 1<<30, "")
	f.Fuzz(func(t *testing.T, start, end string, fallback int, tz string) {
		if fallback < 1 || fallback > MaxHistoryDays {
			fallback = 1 + (fallback%MaxHistoryDays+MaxHistoryDays)%MaxHistoryDays
		}
		before := service.FormatDateInTz(time.Now(), tz)
		s, e := sanitizeDateRange(start, end, fallback, tz)
		after := service.FormatDateInTz(time.Now(), tz)
		if !isValidDate(s) || !isValidDate(e) || s > e || e > after {
			t.Fatalf("sanitizeDateRange(%q, %q, %d, %q) = %q..%q (today %s)", start, end, fallback, tz, s, e, after)
		}
		sd, _ := time.Parse("2006-01-02", s)
		ed, _ := time.Parse("2006-01-02", e)
		if days := int(ed.Sub(sd).Hours()/24) + 1; days > MaxHistoryDays {
			t.Fatalf("sanitizeDateRange(%q, %q, %d, %q) spans %d days", start, end, fallback, tz, days)
		}
		te := strings.TrimSpace(end)
		if isValidDate(te) && te <= before && e != te {
			t.Fatalf("sanitizeDateRange end %q (today %s) became %q", te, before, e)
		}
		ts := strings.TrimSpace(start)
		if isValidDate(ts) && e == te && ts <= e && ts >= service.SubtractDaysUTC(e, MaxHistoryDays-1) && s != ts {
			t.Fatalf("sanitizeDateRange start %q inside the window became %q", ts, s)
		}
	})
}
