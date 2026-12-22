package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/database"
	"schautrack/internal/dbtest"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

// mustParseImportJSON decodes a JSON literal the same way the Import handler
// does (json.Unmarshal into map[string]any), so numbers become float64 exactly
// as they would from a real uploaded file.
func mustParseImportJSON(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("test fixture is not valid JSON: %v\n%s", err, s)
	}
	return m
}

// TestParseImportData pins the validation phase that guards the destructive
// import: parseImportData decides which rows survive to be written after the
// user's existing entries are DELETEd. A regression here silently destroys
// user data, so every skip/keep/clamp branch is exercised directly.
func TestParseImportData(t *testing.T) {
	tests := []struct {
		name  string
		input string
		check func(t *testing.T, d importData)
	}{
		{
			name:  "happy path entry and weight",
			input: `{"entries":[{"date":"2025-01-15","amount":420,"name":"Lunch","protein_g":30,"carbs_g":50,"fat_g":10}],"weights":[{"date":"2025-01-15","weight":72.5}]}`,
			check: func(t *testing.T, d importData) {
				if len(d.entries) != 1 || len(d.weights) != 1 {
					t.Fatalf("entries=%d weights=%d, want 1/1", len(d.entries), len(d.weights))
				}
				e := d.entries[0]
				if e.date != "2025-01-15" || e.amount != 420 {
					t.Errorf("entry = %+v", e)
				}
				if e.name == nil || *e.name != "Lunch" {
					t.Errorf("name = %v, want Lunch", e.name)
				}
				if p := e.macros["protein"]; p == nil || *p != 30 {
					t.Errorf("protein = %v, want 30", p)
				}
				if d.weights[0].weight != 72.5 {
					t.Errorf("weight = %v, want 72.5", d.weights[0].weight)
				}
			},
		},
		{
			name:  "legacy field names entry_date and entry_name",
			input: `{"entries":[{"entry_date":"2025-02-01","amount":200,"entry_name":"Snack"}],"weights":[{"entry_date":"2025-02-01","weight":70}]}`,
			check: func(t *testing.T, d importData) {
				if len(d.entries) != 1 {
					t.Fatalf("entries=%d, want 1", len(d.entries))
				}
				if d.entries[0].date != "2025-02-01" {
					t.Errorf("date = %q", d.entries[0].date)
				}
				if d.entries[0].name == nil || *d.entries[0].name != "Snack" {
					t.Errorf("name = %v, want Snack", d.entries[0].name)
				}
				if len(d.weights) != 1 || d.weights[0].date != "2025-02-01" {
					t.Errorf("weights = %+v", d.weights)
				}
			},
		},
		{
			name:  "amount as string is parsed",
			input: `{"entries":[{"date":"2025-01-15","amount":"300"}]}`,
			check: func(t *testing.T, d importData) {
				if len(d.entries) != 1 || d.entries[0].amount != 300 {
					t.Fatalf("entries = %+v, want one amount 300", d.entries)
				}
			},
		},
		{
			name:  "negative amount is kept",
			input: `{"entries":[{"date":"2025-01-15","amount":-250}]}`,
			check: func(t *testing.T, d importData) {
				if len(d.entries) != 1 || d.entries[0].amount != -250 {
					t.Fatalf("entries = %+v, want one amount -250", d.entries)
				}
			},
		},
		{
			name:  "invalid date skips the entry",
			input: `{"entries":[{"date":"2025-13-40","amount":100},{"date":"not-a-date","amount":100}]}`,
			check: func(t *testing.T, d importData) {
				if len(d.entries) != 0 {
					t.Fatalf("entries = %+v, want none (bad dates)", d.entries)
				}
			},
		},
		{
			// Zero is a real amount: the app stores it for a macro-only entry
			// and v1 accepts calories:0, and Export writes both (DATA-2).
			name:  "zero amount is kept, with or without macros",
			input: `{"entries":[{"date":"2025-01-15","amount":0},{"date":"2025-01-15","amount":0,"protein_g":30}]}`,
			check: func(t *testing.T, d importData) {
				if len(d.entries) != 2 || d.skippedEntries != 0 {
					t.Fatalf("entries = %+v skipped %d, want both kept", d.entries, d.skippedEntries)
				}
				if p := d.entries[1].macros["protein"]; d.entries[1].amount != 0 || p == nil || *p != 30 {
					t.Errorf("macro-only entry = %+v", d.entries[1])
				}
			},
		},
		{
			name:  "absent amount is kept only when a macro carries the entry",
			input: `{"entries":[{"date":"2025-01-15","fat_g":12},{"date":"2025-01-15"}]}`,
			check: func(t *testing.T, d importData) {
				if len(d.entries) != 1 || d.entries[0].amount != 0 || d.skippedEntries != 1 {
					t.Fatalf("entries = %+v skipped %d, want the fat-only one kept", d.entries, d.skippedEntries)
				}
			},
		},
		{
			name:  "missing and non-numeric amount skip the entry",
			input: `{"entries":[{"date":"2025-01-15"},{"date":"2025-01-15","amount":"abc"}]}`,
			check: func(t *testing.T, d importData) {
				if len(d.entries) != 0 {
					t.Fatalf("entries = %+v, want none", d.entries)
				}
			},
		},
		{
			name:  "amount over MaxEntryCalories is rejected not clamped",
			input: `{"entries":[{"date":"2025-01-15","amount":10000}]}`,
			check: func(t *testing.T, d importData) {
				if len(d.entries) != 0 {
					t.Fatalf("entries = %+v, want none (amount > MaxEntryCalories)", d.entries)
				}
			},
		},
		{
			name:  "out-of-range macro is dropped but entry is kept",
			input: `{"entries":[{"date":"2025-01-15","amount":300,"protein_g":1500,"carbs_g":-5,"fat_g":40}]}`,
			check: func(t *testing.T, d importData) {
				if len(d.entries) != 1 {
					t.Fatalf("entries = %+v, want 1", d.entries)
				}
				m := d.entries[0].macros
				if _, ok := m["protein"]; ok {
					t.Errorf("protein should be dropped (>MaxEntryMacro), got %v", m["protein"])
				}
				if _, ok := m["carbs"]; ok {
					t.Errorf("carbs should be dropped (negative), got %v", m["carbs"])
				}
				if f := m["fat"]; f == nil || *f != 40 {
					t.Errorf("fat = %v, want 40 (in range)", m["fat"])
				}
			},
		},
		{
			name:  "non-integer macro is dropped",
			input: `{"entries":[{"date":"2025-01-15","amount":300,"protein_g":30.5}]}`,
			check: func(t *testing.T, d importData) {
				if len(d.entries) != 1 {
					t.Fatalf("entries = %+v, want 1", d.entries)
				}
				if _, ok := d.entries[0].macros["protein"]; ok {
					t.Errorf("fractional macro should be dropped, got %v", d.entries[0].macros["protein"])
				}
			},
		},
		{
			name:  "valid created_at is parsed",
			input: `{"entries":[{"date":"2025-01-15","amount":300,"created_at":"2025-01-15T08:30:00Z"}]}`,
			check: func(t *testing.T, d importData) {
				if len(d.entries) != 1 || d.entries[0].createdAt == nil {
					t.Fatalf("entries = %+v, want createdAt set", d.entries)
				}
				if got := d.entries[0].createdAt.UTC().Format("2006-01-02T15:04:05Z07:00"); got != "2025-01-15T08:30:00Z" {
					t.Errorf("createdAt = %q", got)
				}
			},
		},
		{
			name:  "malformed created_at is ignored but entry is kept",
			input: `{"entries":[{"date":"2025-01-15","amount":300,"created_at":"2025-01-15"}]}`,
			check: func(t *testing.T, d importData) {
				if len(d.entries) != 1 {
					t.Fatalf("entries = %+v, want 1", d.entries)
				}
				if d.entries[0].createdAt != nil {
					t.Errorf("createdAt = %v, want nil (malformed timestamp)", d.entries[0].createdAt)
				}
			},
		},
		{
			name:  "non-object entry element is skipped",
			input: `{"entries":["garbage",42,{"date":"2025-01-15","amount":300}]}`,
			check: func(t *testing.T, d importData) {
				if len(d.entries) != 1 || d.entries[0].amount != 300 {
					t.Fatalf("entries = %+v, want one amount 300", d.entries)
				}
			},
		},
		{
			name:  "zero and negative weights are skipped",
			input: `{"weights":[{"date":"2025-01-15","weight":0},{"date":"2025-01-15","weight":-5},{"date":"2025-01-15","weight":80}]}`,
			check: func(t *testing.T, d importData) {
				if len(d.weights) != 1 || d.weights[0].weight != 80 {
					t.Fatalf("weights = %+v, want one weight 80", d.weights)
				}
			},
		},
		{
			name:  "goal from user.macro_goals.calories wins over daily_goal",
			input: `{"daily_goal":1800,"user":{"macro_goals":{"calories":2200},"daily_goal":1700}}`,
			check: func(t *testing.T, d importData) {
				if d.goalCandidate == nil || *d.goalCandidate != 2200 {
					t.Errorf("goalCandidate = %v, want 2200", d.goalCandidate)
				}
				if !d.hasUserSettings {
					t.Errorf("hasUserSettings = false, want true")
				}
			},
		},
		{
			name:  "goal from top-level daily_goal without user object",
			input: `{"daily_goal":1900}`,
			check: func(t *testing.T, d importData) {
				if d.goalCandidate == nil || *d.goalCandidate != 1900 {
					t.Errorf("goalCandidate = %v, want 1900", d.goalCandidate)
				}
				// The legacy top-level goal is applied: it used to be parsed
				// and then ignored (DATA-1).
				if !d.hasUserSettings || d.settings.calorieGoal == nil || *d.settings.calorieGoal != 1900 {
					t.Errorf("hasUserSettings = %v, calorieGoal = %v, want the goal applied", d.hasUserSettings, d.settings.calorieGoal)
				}
			},
		},
		{
			name:  "goal from user.daily_goal fallback",
			input: `{"user":{"daily_goal":1600}}`,
			check: func(t *testing.T, d importData) {
				if d.goalCandidate == nil || *d.goalCandidate != 1600 {
					t.Errorf("goalCandidate = %v, want 1600", d.goalCandidate)
				}
				if !d.hasUserSettings {
					t.Errorf("hasUserSettings = false, want true")
				}
			},
		},
		{
			name:  "weight_unit alone counts as user settings",
			input: `{"user":{"weight_unit":"kg"}}`,
			check: func(t *testing.T, d importData) {
				if !d.hasUserSettings {
					t.Errorf("hasUserSettings = false, want true")
				}
				if d.isEmpty() {
					t.Errorf("isEmpty = true, want false")
				}
			},
		},
		{
			name:  "empty user object is not user settings",
			input: `{"user":{}}`,
			check: func(t *testing.T, d importData) {
				if d.hasUserSettings {
					t.Errorf("hasUserSettings = true, want false")
				}
				if !d.isEmpty() {
					t.Errorf("isEmpty = false, want true")
				}
			},
		},
		{
			name:  "all-invalid entries produce an empty import",
			input: `{"entries":[{"date":"bad","amount":"x"},{"amount":100},{"date":"2025-01-15","amount":"zero"}]}`,
			check: func(t *testing.T, d importData) {
				if !d.isEmpty() {
					t.Errorf("isEmpty = false, want true for all-invalid input: %+v", d)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := parseImportData(mustParseImportJSON(t, tt.input))
			tt.check(t, d)
		})
	}
}

// TestParseImportData_NameTruncatedOnMultibyte verifies a long emoji name is
// cut to <=120 bytes without splitting a multi-byte rune (invalid UTF-8 would
// make Postgres reject the whole INSERT and abort the import).
func TestParseImportData_NameTruncatedOnMultibyte(t *testing.T) {
	longName := strings.Repeat("🍎", 50) // 50 * 4 = 200 bytes
	input := map[string]any{
		"entries": []any{
			map[string]any{"date": "2025-01-15", "amount": float64(300), "name": longName},
		},
	}
	d := parseImportData(input)
	if len(d.entries) != 1 || d.entries[0].name == nil {
		t.Fatalf("entries = %+v, want one named entry", d.entries)
	}
	name := *d.entries[0].name
	if len(name) > 120 {
		t.Errorf("name len = %d bytes, want <= 120", len(name))
	}
	if !utf8.ValidString(name) {
		t.Errorf("truncated name is not valid UTF-8: %q", name)
	}
	if !strings.HasPrefix(longName, name) {
		t.Errorf("truncated name is not a prefix of the original")
	}
}

// TestParseImportDataRefusesFilesOverTheRowCap: a list longer than
// maxImportRows refuses the whole file instead of importing the first part.
// Export and Import share the cap, so Export never writes such a file; the old
// import kept the first 10,000 rows after deleting the account's own (DATA-16).
func TestParseImportDataRefusesFilesOverTheRowCap(t *testing.T) {
	for key, limit := range map[string]int{"entries": maxImportRows, "weights": maxImportRows, "notes": maxImportRows,
		"weight_goals": maxImportRows, "todos": maxImportSmallRows, "saved_foods": maxImportSmallRows} {
		list := make([]any, limit+1)
		for i := range list {
			list[i] = map[string]any{"date": "2025-01-15", "amount": float64(100), "weight": float64(80)}
		}
		d := parseImportData(map[string]any{key: list})
		if d.rejected == "" {
			t.Errorf("%s: %d rows accepted, want the file refused", key, len(list))
		}
		atCap := parseImportData(map[string]any{key: list[:limit]})
		if atCap.rejected != "" {
			t.Errorf("%s: %d rows refused (%s), want accepted", key, limit, atCap.rejected)
		}
	}
}

// TestParseImportDataCountsSkippedRows pins the counters that make a partial
// import visible.
//
// Every one of these rows used to be dropped with no trace: the response said
// "Imported 1 entries." and the user had no way to know the file had held more
// (#351). The NBSP row is the case the issue was actually filed about — the
// browser parser accepted "1 000" with a NBSP, so the number reached an export
// file, and re-importing it silently threw the row away because the Go parser
// rejected the same string. It now imports, which is the real fix; the counter
// is the belt to that braces, for every other row the server cannot read.
func TestParseImportDataCountsSkippedRows(t *testing.T) {
	tests := []struct {
		name         string
		input        string
		wantEntries  int
		wantSkippedE int
		wantWeights  int
		wantSkippedW int
	}{
		{
			name:         "unparseable amount is counted, not silently dropped",
			input:        `{"entries":[{"date":"2025-01-15","amount":420},{"date":"2025-01-15","amount":"1.2.3"},{"date":"2025-01-15","amount":"abc"}]}`,
			wantEntries:  1,
			wantSkippedE: 2,
		},
		{
			name:         "NBSP thousands separator now imports instead of vanishing",
			input:        `{"entries":[{"date":"2025-01-15","amount":"1\u00a0000"}]}`,
			wantEntries:  1,
			wantSkippedE: 0,
		},
		{
			name:         "bad date, non-object row and missing amount all count",
			input:        `{"entries":[{"date":"bad","amount":100},"nope",{"date":"2025-01-15"},{"date":"2025-01-15","amount":50}]}`,
			wantEntries:  1,
			wantSkippedE: 3,
		},
		{
			name:         "weights are counted separately",
			input:        `{"weights":[{"date":"2025-01-15","weight":72.5},{"date":"2025-01-15","weight":"heavy"},{"date":"nope","weight":70}]}`,
			wantWeights:  1,
			wantSkippedW: 2,
		},
		{
			name:        "a clean file reports nothing skipped",
			input:       `{"entries":[{"date":"2025-01-15","amount":420}],"weights":[{"date":"2025-01-15","weight":72.5}]}`,
			wantEntries: 1,
			wantWeights: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := parseImportData(mustParseImportJSON(t, tt.input))
			if len(d.entries) != tt.wantEntries || d.skippedEntries != tt.wantSkippedE {
				t.Errorf("entries kept/skipped = %d/%d, want %d/%d",
					len(d.entries), d.skippedEntries, tt.wantEntries, tt.wantSkippedE)
			}
			if len(d.weights) != tt.wantWeights || d.skippedWeights != tt.wantSkippedW {
				t.Errorf("weights kept/skipped = %d/%d, want %d/%d",
					len(d.weights), d.skippedWeights, tt.wantWeights, tt.wantSkippedW)
			}
		})
	}
}

// TestImportMessage pins the user-facing text, including the singular/plural
// split and the fact that a clean import says nothing extra.
func TestImportMessage(t *testing.T) {
	tests := []struct {
		parts   []string
		skipped int
		want    string
	}{
		{[]string{"3 entries"}, 0, "Imported 3 entries."},
		{[]string{"3 entries"}, 1, "Imported 3 entries. Skipped 1 row that could not be read."},
		{[]string{"3 entries"}, 7, "Imported 3 entries. Skipped 7 rows that could not be read."},
		{
			[]string{"3 entries", "2 weight records"}, 2,
			"Imported 3 entries and 2 weight records. Skipped 2 rows that could not be read.",
		},
	}
	for _, tt := range tests {
		if got := importMessage(tt.parts, tt.skipped); got != tt.want {
			t.Errorf("importMessage(%v, %d) = %q, want %q", tt.parts, tt.skipped, got, tt.want)
		}
	}
}

// buildImportRequest builds a POST /settings/import multipart request. When
// fieldName is empty the file part is omitted entirely (to exercise the
// "no file uploaded" path).
func buildImportRequest(t *testing.T, fieldName, content string) *http.Request {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if fieldName != "" {
		fw, err := mw.CreateFormFile(fieldName, "import.json")
		if err != nil {
			t.Fatalf("CreateFormFile: %v", err)
		}
		if _, err := fw.Write([]byte(content)); err != nil {
			t.Fatalf("write file part: %v", err)
		}
	} else {
		// Include an unrelated field so the multipart body is well-formed.
		if err := mw.WriteField("other", "x"); err != nil {
			t.Fatalf("WriteField: %v", err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/settings/import", &body)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	return r
}

// TestImport_RejectsBadInputBeforeAnyDBAccess drives the handler with a nil
// Pool and no authenticated user. Each of these inputs must be rejected before
// Import reaches h.Pool.Begin / the DELETE — a nil Pool would panic on any DB
// call, so a clean 400 proves the destructive path is never entered and no
// existing data is deleted.
func TestImport_RejectsBadInputBeforeAnyDBAccess(t *testing.T) {
	tests := []struct {
		name      string
		fieldName string
		content   string
		wantMsg   string
	}{
		{"no file uploaded", "", "", "No file uploaded."},
		{"malformed json", "import_file", "{not valid json", "Invalid JSON file."},
		{"all-invalid entries deletes nothing", "import_file",
			`{"entries":[{"date":"bad","amount":"x"},{"date":"2025-01-15"}]}`,
			"No valid entries found in import file."},
		{"newer format version deletes nothing", "import_file",
			`{"version":99,"entries":[{"date":"2025-01-15","amount":100}]}`,
			"This file was exported by a newer version of Schautrack and cannot be imported here."},
		{"NUL character deletes nothing", "import_file",
			`{"entries":[{"date":"2025-01-15","amount":100,"name":"a\u0000b"}]}`,
			"Invalid import file: it contains a NUL character."},
		{"a list that is not a list deletes nothing", "import_file",
			`{"version":2,"todos":{"name":"x"},"entries":[{"date":"2025-01-15","amount":100}]}`,
			"Invalid import file: \"todos\" must be a list."},
		{"empty object deletes nothing", "import_file", `{}`,
			"No valid entries found in import file."},
		{"invalid timezone deletes nothing", "import_file",
			`{"user":{"timezone":"Mars/Olympus_Mons"},"entries":[{"date":"2025-01-15","amount":100}]}`,
			"Invalid timezone in import file."},
		{"non-string timezone deletes nothing", "import_file",
			`{"user":{"timezone":13},"entries":[{"date":"2025-01-15","amount":100}]}`,
			"Invalid timezone in import file."},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &EntriesHandler{} // nil Pool: any DB access would panic
			r := buildImportRequest(t, tt.fieldName, tt.content)
			w := httptest.NewRecorder()

			// If the handler reached the destructive DELETE it would panic on
			// the nil Pool; recover so the failure is a readable assertion.
			defer func() {
				if rec := recover(); rec != nil {
					t.Fatalf("Import panicked (reached DB access on invalid input): %v", rec)
				}
			}()
			h.Import(w, r)

			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", w.Code, http.StatusBadRequest)
			}
			var resp map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatalf("response is not JSON: %v (%s)", err, w.Body.String())
			}
			if ok, _ := resp["ok"].(bool); ok {
				t.Errorf("ok = true, want false")
			}
			if msg, _ := resp["error"].(string); msg != tt.wantMsg {
				t.Errorf("error = %q, want %q", msg, tt.wantMsg)
			}
		})
	}
}

// importAs runs a real (not dry-run) import of file as userID.
func importAs(t *testing.T, ctx context.Context, h *EntriesHandler, userID int, file string) *httptest.ResponseRecorder {
	t.Helper()
	req := buildImportRequest(t, "import_file", file)
	req = req.WithContext(middleware.WithTestUser(ctx, &model.User{ID: userID}))
	rec := httptest.NewRecorder()
	h.Import(rec, req)
	return rec
}

// A file whose user object carries only the legacy daily_goal (no macro_goals,
// no macros_enabled) used to overwrite both JSON columns with JSON null: the
// goal in the file was never written, the account's enabled macros were wiped,
// and every later jsonb_set on the column failed ("cannot set path in
// scalar"), so PATCH /api/v1/me answered 500. Absent fields stay untouched;
// the file's goal lands in macro_goals.calories.
func TestImportLegacyDailyGoalKeepsMacroSettings(t *testing.T) {
	e := newV1Env(t)
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users
		SET macros_enabled = '{"protein": true}'::jsonb,
		    macro_goals = '{"calories": 2000, "protein": 150}'::jsonb
		WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}

	h := &EntriesHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	rec := importAs(t, e.Ctx, h, e.UserID,
		`{"user":{"daily_goal":1800},"entries":[{"date":"2026-12-01","amount":500}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("import: status %d, body %s", rec.Code, rec.Body.String())
	}

	var goalsType, enabledType string
	var calories, protein *int
	var proteinOn *bool
	if err := e.Pool.QueryRow(e.Ctx, `SELECT jsonb_typeof(macro_goals), jsonb_typeof(macros_enabled),
		(macro_goals ->> 'calories')::int, (macro_goals ->> 'protein')::int, (macros_enabled ->> 'protein')::boolean
		FROM users WHERE id = $1`, e.UserID).
		Scan(&goalsType, &enabledType, &calories, &protein, &proteinOn); err != nil {
		t.Fatal(err)
	}
	if goalsType != "object" || enabledType != "object" {
		t.Fatalf("after import macro_goals is JSON %s and macros_enabled is JSON %s; want objects", goalsType, enabledType)
	}
	if calories == nil || *calories != 1800 {
		t.Errorf("calorie goal after import = %v, want 1800 (the file's daily_goal)", calories)
	}
	if protein == nil || *protein != 150 || proteinOn == nil || !*proteinOn {
		t.Errorf("protein goal %v, enabled %v after import; want 150 and true untouched (the file has neither)", protein, proteinOn)
	}

	patch := e.patch("/api/v1/me", e.allScopesToken(), `{"daily_goal":2000}`)
	if patch.Code != http.StatusOK {
		t.Errorf("PATCH /api/v1/me daily_goal after the import: status %d, want 200; body %s", patch.Code, patch.Body.String())
	}
}

// The end-to-end shape of the boot failure: a v1 goals.calories write left
// users.daily_goal set, a legacy-format import then stored macro_goals as JSON
// null, and the calorie-goal migration re-run on the next pod start called
// jsonb_set on that null — InitSchemaWithRetry failed and the pod never became
// ready. (The migration's own guard and repair are pinned in
// internal/database: TestMigrationsHealJSONNullMacroSettings.)
func TestImportThenRestartMigratesCleanly(t *testing.T) {
	url := dbtest.FreshDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool, err := database.NewPool(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := database.InitSchemaWithRetry(ctx, pool, 3); err != nil {
		t.Fatalf("first schema init: %v", err)
	}

	var userID int
	if err := pool.QueryRow(ctx, `INSERT INTO users (email, password_hash, email_verified, timezone)
		VALUES ('import-restart@example.test', 'x', true, 'UTC') RETURNING id`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	_, token, err := service.CreateAPIToken(ctx, pool, userID, "import-restart", service.AllScopes(), nil)
	if err != nil {
		t.Fatal(err)
	}
	v1 := &V1Handler{Pool: pool, BuildVersion: "test"}
	router := chi.NewRouter()
	router.Mount("/api/v1", v1.MountAPIV1(pool))

	req := httptest.NewRequest(http.MethodPatch, "/api/v1/me", strings.NewReader(`{"goals":{"calories":2000}}`)).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH goals.calories: status %d, body %s", rec.Code, rec.Body.String())
	}

	h := &EntriesHandler{Pool: pool, Broker: sse.NewBroker(pool)}
	if rec := importAs(t, ctx, h, userID,
		`{"user":{"daily_goal":1800},"entries":[{"date":"2026-12-01","amount":500}]}`); rec.Code != http.StatusOK {
		t.Fatalf("import: status %d, body %s", rec.Code, rec.Body.String())
	}

	// The next pod start.
	if err := database.InitSchemaWithRetry(ctx, pool, 1); err != nil {
		t.Errorf("schema init after the import fails, so the server cannot start: %v", err)
	}
}
