package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/middleware"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

// These tests hold the account export to its promise: whatever Export writes,
// Import restores whole, into the same account or another one.

func ieExport(t *testing.T, e *v1Env, id int) string {
	t.Helper()
	u, err := middleware.GetUserByID(e.Ctx, e.Pool, id)
	if err != nil {
		t.Fatalf("load user %d: %v", id, err)
	}
	h := &EntriesHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	req := httptest.NewRequest(http.MethodPost, "/settings/export", nil)
	req = req.WithContext(middleware.WithTestUser(req.Context(), u))
	rec := httptest.NewRecorder()
	h.Export(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("export status %d: %.300s", rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

// ieImport posts the file through a router built the way cmd/server builds
// it: the global body limit, with the import route exempt.
func ieImport(t *testing.T, e *v1Env, id int, content string, dryRun bool) *httptest.ResponseRecorder {
	t.Helper()
	fields := map[string]string{}
	if dryRun {
		fields["dry_run"] = "true"
	}
	return ieImportFields(t, e, id, content, fields)
}

func ieImportFields(t *testing.T, e *v1Env, id int, content string, fields map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	u, err := middleware.GetUserByID(e.Ctx, e.Pool, id)
	if err != nil {
		t.Fatalf("load user %d: %v", id, err)
	}
	h := &EntriesHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	r := chi.NewRouter()
	r.Use(middleware.MaxBodySizeExcept(15<<20, "/settings/import"))
	r.Post("/settings/import", func(w http.ResponseWriter, req *http.Request) {
		h.Import(w, req.WithContext(middleware.WithTestUser(req.Context(), u)))
	})
	req := buildImportRequestWithFields(t, content, fields)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func ieMustImport(t *testing.T, e *v1Env, id int, content string) {
	t.Helper()
	rec := ieImport(t, e, id, content, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("import status %d: %.500s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Skipped struct{ Total int } `json:"skipped"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Skipped.Total != 0 {
		t.Fatalf("import skipped %d rows: %s", resp.Skipped.Total, rec.Body.String())
	}
}

func ieExec(t *testing.T, e *v1Env, sql string, args ...any) {
	t.Helper()
	if _, err := e.Pool.Exec(e.Ctx, sql, args...); err != nil {
		t.Fatalf("%v\n%s", err, sql)
	}
}

func ieQueryString(t *testing.T, e *v1Env, sql string, args ...any) string {
	t.Helper()
	var s *string
	if err := e.Pool.QueryRow(e.Ctx, sql, args...).Scan(&s); err != nil {
		t.Fatalf("%v\n%s", err, sql)
	}
	if s == nil {
		return "<null>"
	}
	return *s
}

// ieComparable drops the fields that legitimately differ between two
// accounts' exports.
func ieComparable(t *testing.T, raw string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("export is not JSON: %v", err)
	}
	delete(m, "exported_at")
	if u, ok := m["user"].(map[string]any); ok {
		delete(u, "email")
	}
	return m
}

// ieSeedWholeAccount gives an account something in every part of the export.
func ieSeedWholeAccount(t *testing.T, e *v1Env, id int) {
	t.Helper()
	ieExec(t, e, `UPDATE users SET
		macros_enabled = '{"calories":true,"protein":true,"carbs":true,"fat":false,"fiber":true,"sugar":false,"auto_calc_calories":false}',
		macro_goals = '{"calories":2100,"calories_mode":"limit","protein":140,"protein_mode":"target","fiber":30}',
		daily_goal = NULL, goal_threshold = 15, weight_unit = 'lb', timezone = 'Europe/Berlin',
		timezone_manual = FALSE, language = 'de', week_start = 'sunday', todos_enabled = TRUE,
		notes_enabled = TRUE, body_fat_enabled = TRUE, height_cm = 181.5, birth_year = 1990,
		sex = 'male', activity_level = 'moderate',
		today_sections = '[{"id":"timeline","visible":false},{"id":"entries","visible":true},{"id":"todos"}]'
		WHERE id = $1`, id)
	ieExec(t, e, `INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name, created_at, protein_g, carbs_g, fat_g, fiber_g, sugar_g) VALUES
		($1, '2026-08-04', 650, 'Lunch', '2026-08-04T11:00:00.5+00', 40, 70, 20, 8, 5),
		($1, '2026-08-05', 0, 'Protein shake', '2026-08-05T07:00:00+00', 30, NULL, NULL, NULL, NULL),
		($1, '2026-08-05', 0, NULL, '2026-08-05T07:05:00+00', NULL, NULL, NULL, NULL, NULL),
		($1, '2026-08-05', -300, 'Run', '2026-08-05T23:30:00.654321+00', NULL, NULL, NULL, NULL, NULL),
		($1, '2026-08-05', 200, 'Later', '2026-08-05T23:30:00.123456+00', NULL, NULL, NULL, NULL, NULL)`, id)
	ieExec(t, e, `INSERT INTO weight_entries (user_id, entry_date, weight, body_fat) VALUES
		($1, '2026-08-04', 180.4, 21.3), ($1, '2026-08-05', 179.9, NULL)`, id)
	var daily, archived int
	if err := e.Pool.QueryRow(e.Ctx, `INSERT INTO todos (user_id, name, schedule, time_of_day, sort_order, created_at)
		VALUES ($1, 'Walk', '{"type":"daily"}', '07:30', 0, '2026-07-01T08:00:00.25+00') RETURNING id`, id).Scan(&daily); err != nil {
		t.Fatal(err)
	}
	if err := e.Pool.QueryRow(e.Ctx, `INSERT INTO todos (user_id, name, schedule, sort_order, archived, created_at)
		VALUES ($1, 'Old habit', '{"type":"weekdays","days":[1,3,5]}', 1, TRUE, '2026-06-01T08:00:00+00') RETURNING id`, id).Scan(&archived); err != nil {
		t.Fatal(err)
	}
	ieExec(t, e, `INSERT INTO todo_completions (todo_id, user_id, completion_date) VALUES
		($1, $3, '2026-08-04'), ($1, $3, '2026-08-05'), ($2, $3, '2026-06-03')`, daily, archived, id)
	ieExec(t, e, `INSERT INTO daily_notes (user_id, note_date, content) VALUES
		($1, '2026-08-04', 'Slept badly'), ($1, '2026-08-05', 'Long run, felt great')`, id)
	ieExec(t, e, `INSERT INTO saved_foods (user_id, name, emoji, amount, protein_g, carbs_g, fat_g, use_count, last_used_at, created_at) VALUES
		($1, 'Oats', '🥣', 380, 13, 60, 7, 12, '2026-08-05T06:00:00.75+00', '2026-01-02T03:04:05+00'),
		($1, 'Water', NULL, NULL, NULL, NULL, NULL, 0, NULL, '2026-02-02T03:04:05+00')`, id)
	ieExec(t, e, `INSERT INTO weight_goals (user_id, start_weight, start_date, target_weight, pace_mode, rate_kg_per_week, target_date, activity_level, status, achieved_at, created_at) VALUES
		($1, 190, '2026-01-01', 185, 'rate', 0.25, NULL, 'light', 'abandoned', NULL, '2026-01-01T10:00:00+00'),
		($1, 182, '2026-06-01', 170, 'date', NULL, '2026-12-31', NULL, 'active', NULL, '2026-06-01T10:00:00+00')`, id)
}

// ieSeedOtherData gives the target account data of its own in every list, so
// the round-trip proves replacement, not just insertion.
func ieSeedOtherData(t *testing.T, e *v1Env, id int) {
	t.Helper()
	ieExec(t, e, `INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name) VALUES ($1, '2025-01-01', 999, 'Stale')`, id)
	ieExec(t, e, `INSERT INTO weight_entries (user_id, entry_date, weight) VALUES ($1, '2025-01-01', 99)`, id)
	ieExec(t, e, `INSERT INTO todos (user_id, name) VALUES ($1, 'Stale todo')`, id)
	ieExec(t, e, `INSERT INTO daily_notes (user_id, note_date, content) VALUES ($1, '2025-01-01', 'Stale note')`, id)
	ieExec(t, e, `INSERT INTO saved_foods (user_id, name) VALUES ($1, 'Stale food')`, id)
	ieExec(t, e, `INSERT INTO weight_goals (user_id, start_weight, start_date, target_weight, pace_mode, rate_kg_per_week, status)
		VALUES ($1, 99, '2025-01-01', 90, 'rate', 0.5, 'active')`, id)
}

// entriesInIDOrder lists a user's entries in insertion order with full
// timestamps, so both the values and the order rows were made in compare.
func entriesInIDOrder(t *testing.T, e *v1Env, id int) string {
	t.Helper()
	return ieQueryString(t, e, `SELECT string_agg(concat_ws('|', entry_date, amount, entry_name, protein_g,
		to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US')), E'\n' ORDER BY id)
		FROM calorie_entries WHERE user_id = $1`, id)
}

// TestExportImportRoundTripsWholeAccount is the contract: export an account
// with something in every part, import the file into another account that has
// data of its own, and the second account's export is the first one's.
//
// It covers DATA-1 (macro settings and calorie goal), DATA-2 (0-calorie and
// macro-only entries), DATA-17 (todos, completions, notes, saved foods, goal
// threshold, feature flags, language, week start, body metrics, weight goals),
// DATA-31 (timezone_manual) and DATA-32 (sub-second timestamps and order).
func TestExportImportRoundTripsWholeAccount(t *testing.T) {
	e := newV1Env(t)
	ieSeedWholeAccount(t, e, e.UserID)
	first := ieExport(t, e, e.UserID)

	other, _ := e.seedUser("-target")
	ieSeedOtherData(t, e, other)
	ieMustImport(t, e, other, first)
	second := ieExport(t, e, other)

	a, b := ieComparable(t, first), ieComparable(t, second)
	// The source export carries everything seeded, so the comparison below
	// cannot pass on two empty lists.
	for key, want := range map[string]int{"entries": 5, "weights": 2, "todos": 2, "notes": 2, "saved_foods": 2, "weight_goals": 2} {
		if list, _ := a[key].([]any); len(list) != want {
			t.Errorf("source export has %d %s, want %d", len(list), key, want)
		}
	}
	if todos, _ := a["todos"].([]any); len(todos) > 0 {
		if c, _ := todos[0].(map[string]any)["completions"].([]any); len(c) != 2 {
			t.Errorf("first todo exports %d completions, want 2", len(c))
		}
	}
	for _, key := range []string{"goal_threshold", "timezone_manual", "language", "week_start", "today_sections", "todos_enabled",
		"notes_enabled", "body_fat_enabled", "height_cm", "birth_year", "sex", "activity_level"} {
		if u, _ := a["user"].(map[string]any); u == nil || u[key] == nil {
			t.Errorf("source export has no user.%s", key)
		}
	}
	for _, key := range []string{"format", "version", "user", "entries", "weights", "todos", "notes", "saved_foods", "weight_goals"} {
		if _, ok := a[key]; !ok {
			t.Errorf("export has no %q", key)
		}
		if !reflect.DeepEqual(a[key], b[key]) {
			ja, _ := json.Marshal(a[key])
			jb, _ := json.Marshal(b[key])
			t.Errorf("%s differs after the round-trip\nsource: %s\nrestored: %s", key, ja, jb)
		}
	}
	if !reflect.DeepEqual(a, b) {
		t.Errorf("exports differ outside the listed sections")
	}

	if src, dst := entriesInIDOrder(t, e, e.UserID), entriesInIDOrder(t, e, other); src != dst {
		t.Errorf("entries (in insertion order) differ\nsource:\n%s\nrestored:\n%s", src, dst)
	}
	if got := ieQueryString(t, e, `SELECT count(*)::text FROM calorie_entries WHERE user_id = $1 AND entry_name = 'Stale'`, other); got != "0" {
		t.Errorf("the target's own entry survived the import")
	}

	// The settings, read back the way the app reads them.
	u, err := middleware.GetUserByID(e.Ctx, e.Pool, other)
	if err != nil {
		t.Fatal(err)
	}
	mu := service.ParseMacroUser(u.MacrosEnabled, u.MacroGoals, u.DailyGoal, u.GoalThreshold)
	if g := service.GetCalorieGoal(mu); g == nil || *g != 2100 {
		t.Errorf("calorie goal = %v, want 2100", g)
	}
	if u.TimezoneManual || u.GoalThreshold != 15 || !u.TodosEnabled || !u.NotesEnabled || !u.BodyFatEnabled {
		t.Errorf("restored flags: tz_manual=%v threshold=%d todos=%v notes=%v body_fat=%v",
			u.TimezoneManual, u.GoalThreshold, u.TodosEnabled, u.NotesEnabled, u.BodyFatEnabled)
	}

	// PATCH /api/v1/me writes the goal with jsonb_set; it must work on a
	// restored account (DATA-1 knock-on: it answered 500).
	tok := e.tokenFor(other, service.AllScopes()...)
	if r := e.patch("/api/v1/me", tok, `{"daily_goal":1900}`); r.Code != http.StatusOK {
		t.Errorf("PATCH /api/v1/me after import: %d %s", r.Code, r.Body.String())
	}
}

// TestImportIsIdempotent: importing an account's own export into itself
// changes nothing.
func TestImportIsIdempotent(t *testing.T) {
	e := newV1Env(t)
	ieSeedWholeAccount(t, e, e.UserID)
	first := ieExport(t, e, e.UserID)
	ieMustImport(t, e, e.UserID, first)
	if !reflect.DeepEqual(ieComparable(t, first), ieComparable(t, ieExport(t, e, e.UserID))) {
		t.Errorf("re-importing an account's own export changed it")
	}
}

// legacyExport is a file in the original format, as servers before format
// version 2 wrote it: no version, newest first, second-precision timestamps,
// and only user, weights and entries.
const legacyExport = `{
"exported_at":"2026-08-06T10:00:00Z",
"user":{"email":"old@example.org","daily_goal":1800,"macros_enabled":{"calories":true,"protein":true},"macro_goals":{"calories":1800,"protein":120},"weight_unit":"kg","timezone":"Europe/Vienna"},
"weights":[{"date":"2026-08-05","weight":80.5,"body_fat":19.5},{"date":"2026-08-04","weight":81}],
"entries":[{"amount":200,"created_at":"2026-08-05T18:00:00Z","date":"2026-08-05","name":"Dinner"},{"amount":0,"created_at":"2026-08-05T07:00:00Z","date":"2026-08-05","name":"Shake","protein_g":30},{"amount":400,"created_at":"2026-08-04T12:00:00Z","date":"2026-08-04","name":"Lunch"}]
}`

// TestImportLegacyFileKeepsWorking: an old file still imports, restores what
// it carries, and leaves alone what it does not (todos, notes, saved foods,
// weight goals).
func TestImportLegacyFileKeepsWorking(t *testing.T) {
	e := newV1Env(t)
	ieSeedOtherData(t, e, e.UserID)
	ieExec(t, e, `UPDATE users SET timezone_manual = FALSE, notes_enabled = TRUE WHERE id = $1`, e.UserID)
	ieMustImport(t, e, e.UserID, legacyExport)

	// Inserted in the order they were made: the file is newest first.
	want := "2026-08-04|400|Lunch|2026-08-04T12:00:00.000000\n" +
		"2026-08-05|0|Shake|30|2026-08-05T07:00:00.000000\n" +
		"2026-08-05|200|Dinner|2026-08-05T18:00:00.000000"
	if got := entriesInIDOrder(t, e, e.UserID); got != want {
		t.Errorf("entries in insertion order:\n%s\nwant:\n%s", got, want)
	}
	if got := ieQueryString(t, e, `SELECT string_agg(entry_date || ':' || weight::float8 || ':' || coalesce(body_fat::float8::text, '-'), ',' ORDER BY entry_date) FROM weight_entries WHERE user_id = $1`, e.UserID); got != "2026-08-04:81:-,2026-08-05:80.5:19.5" {
		t.Errorf("weights = %s", got)
	}
	for table, want := range map[string]string{"todos": "1", "daily_notes": "1", "saved_foods": "1", "weight_goals": "1"} {
		if got := ieQueryString(t, e, fmt.Sprintf(`SELECT count(*)::text FROM %s WHERE user_id = $1`, table), e.UserID); got != want {
			t.Errorf("%s: %s rows after a legacy import, want the account's own %s kept", table, got, want)
		}
	}
	u, _ := middleware.GetUserByID(e.Ctx, e.Pool, e.UserID)
	// A legacy file has no timezone_manual: storing its zone pins it, as it
	// always did; the flags the file does not carry are untouched.
	if !u.TimezoneManual || !u.NotesEnabled || !u.BodyFatEnabled {
		t.Errorf("tz_manual=%v notes=%v body_fat=%v, want true/true/true", u.TimezoneManual, u.NotesEnabled, u.BodyFatEnabled)
	}
}

// TestImportGoalOnlyFilesKeepMacroSettings: a user object with only
// daily_goal, or a legacy top-level daily_goal, sets the calorie goal and
// leaves the macro settings alone. Both used to null macros_enabled and
// macro_goals and never apply the goal (DATA-1).
func TestImportGoalOnlyFilesKeepMacroSettings(t *testing.T) {
	for name, file := range map[string]string{
		"user.daily_goal":      `{"user":{"daily_goal":2000},"entries":[{"date":"2026-01-01","amount":100}]}`,
		"top-level daily_goal": `{"daily_goal":2000,"entries":[{"date":"2026-01-01","amount":100}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			e := newV1Env(t)
			ieExec(t, e, `UPDATE users SET macros_enabled = '{"calories":true,"protein":true}', macro_goals = '{"calories":1800,"protein":120}' WHERE id = $1`, e.UserID)
			ieMustImport(t, e, e.UserID, file)
			me := ieQueryString(t, e, `SELECT macros_enabled::text FROM users WHERE id = $1`, e.UserID)
			mg := ieQueryString(t, e, `SELECT macro_goals::text FROM users WHERE id = $1`, e.UserID)
			if me != `{"protein": true, "calories": true}` || mg != `{"protein": 120, "calories": 2000}` {
				t.Errorf("after import macros_enabled=%s macro_goals=%s", me, mg)
			}
			if r := e.patch("/api/v1/me", e.allScopesToken(), `{"daily_goal":1900}`); r.Code != http.StatusOK {
				t.Errorf("PATCH /api/v1/me after import: %d %s", r.Code, r.Body.String())
			}
		})
	}
}

// TestImportOneMacroColumnLeavesTheOther: a file with macro_goals but no
// macros_enabled must not store JSON null in macros_enabled.
func TestImportOneMacroColumnLeavesTheOther(t *testing.T) {
	e := newV1Env(t)
	ieExec(t, e, `UPDATE users SET macros_enabled = '{"protein":true}' WHERE id = $1`, e.UserID)
	ieMustImport(t, e, e.UserID, `{"user":{"macro_goals":{"calories":2000}}}`)
	if me := ieQueryString(t, e, `SELECT macros_enabled::text FROM users WHERE id = $1`, e.UserID); me != `{"protein": true}` {
		t.Errorf("macros_enabled = %s, want it untouched", me)
	}
	if r := e.patch("/api/v1/me", e.allScopesToken(), `{"daily_goal":1900}`); r.Code != http.StatusOK {
		t.Errorf("PATCH /api/v1/me after import: %d %s", r.Code, r.Body.String())
	}
}

// TestImportValidatesMacroGoals: out-of-range goals and unknown modes are
// dropped, not stored (DATA-30).
func TestImportValidatesMacroGoals(t *testing.T) {
	e := newV1Env(t)
	ieMustImport(t, e, e.UserID, `{"user":{"macros_enabled":{"calories":true,"bogus":"x"},"macro_goals":{"calories":1e15,"protein":-50,"fat":70,"calories_mode":"bogus","fat_mode":"limit","junk":1}}}`)
	if mg := ieQueryString(t, e, `SELECT macro_goals::text FROM users WHERE id = $1`, e.UserID); mg != `{"fat": 70, "fat_mode": "limit"}` {
		t.Errorf("macro_goals = %s", mg)
	}
	if me := ieQueryString(t, e, `SELECT macros_enabled::text FROM users WHERE id = $1`, e.UserID); me != `{"calories": true}` {
		t.Errorf("macros_enabled = %s", me)
	}
}

// TestImportNULByteDryRunMatchesRealRun: a NUL character is refused by both,
// with a 400, before anything is written. The dry run used to say 200 and the
// real import 500 (DATA-25).
func TestImportNULByteDryRunMatchesRealRun(t *testing.T) {
	e := newV1Env(t)
	ieExec(t, e, `INSERT INTO calorie_entries (user_id, entry_date, amount) VALUES ($1, '2026-01-01', 123)`, e.UserID)
	for _, f := range []string{
		`{"entries":[{"date":"2026-01-01","amount":100,"name":"a\u0000b"}]}`,
		`{"user":{"macro_goals":{"calories":2000,"x":"a\u0000b"},"macros_enabled":{}}}`,
		`{"version":2,"notes":[{"date":"2026-01-01","content":"a\u0000b"}]}`,
	} {
		dry := ieImport(t, e, e.UserID, f, true)
		real := ieImport(t, e, e.UserID, f, false)
		if dry.Code != http.StatusBadRequest || real.Code != http.StatusBadRequest {
			t.Errorf("dry=%d real=%d (%s), want 400 for both: %s", dry.Code, real.Code, real.Body.String(), f)
		}
	}
	if got := ieQueryString(t, e, `SELECT string_agg(amount::text, ',') FROM calorie_entries WHERE user_id = $1`, e.UserID); got != "123" {
		t.Errorf("entries after refused imports = %s, want the original 123", got)
	}
}

// TestImportSavedFoodsDuplicateNameDryRunMatchesRealRun: saved_foods has a
// unique index on (user_id, lower(name)). A file carrying the same name twice
// in different case used to pass the dry run and then fail the real import
// with a 500; the second occurrence is now skipped as duplicate_name, in both.
func TestImportSavedFoodsDuplicateNameDryRunMatchesRealRun(t *testing.T) {
	e := newV1Env(t)
	f := `{"version":2,"saved_foods":[{"name":"Apple","amount":95},{"name":"apple","amount":80},{"name":" APPLE ","amount":70},{"name":"Pear","amount":60}]}`
	for _, dryRun := range []bool{true, false} {
		rec := ieImport(t, e, e.UserID, f, dryRun)
		if rec.Code != http.StatusOK {
			t.Fatalf("dry_run=%v: status %d: %s", dryRun, rec.Code, rec.Body.String())
		}
		var resp struct {
			Skipped struct {
				Total int
				Rows  []skippedRow
			} `json:"skipped"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.Skipped.Total != 2 || resp.Skipped.Rows[0].Reason != "duplicate_name" || resp.Skipped.Rows[1].Index != 2 {
			t.Errorf("dry_run=%v: skipped %+v, want rows 1 and 2 as duplicate_name", dryRun, resp.Skipped)
		}
	}
	if got := ieQueryString(t, e, `SELECT string_agg(name || '=' || amount, ',' ORDER BY name) FROM saved_foods WHERE user_id = $1`, e.UserID); got != "Apple=95,Pear=60" {
		t.Errorf("saved foods after import = %s, want Apple=95,Pear=60", got)
	}
}

// TestImportRefusedFileWritesNothing: a file over the row cap, or from a newer
// format, is refused before the account's data is touched.
func TestImportRefusedFileWritesNothing(t *testing.T) {
	e := newV1Env(t)
	ieExec(t, e, `INSERT INTO calorie_entries (user_id, entry_date, amount) VALUES ($1, '2026-01-01', 123)`, e.UserID)
	var b strings.Builder
	b.WriteString(`{"entries":[`)
	for i := 0; i <= maxImportRows; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"date":"2026-01-02","amount":1}`)
	}
	b.WriteString(`]}`)
	for name, f := range map[string]string{
		"over the row cap": b.String(),
		"newer version":    `{"version":3,"entries":[{"date":"2026-01-02","amount":1}]}`,
	} {
		if rec := ieImport(t, e, e.UserID, f, false); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d %.200s, want 400", name, rec.Code, rec.Body.String())
		}
	}
	if got := ieQueryString(t, e, `SELECT string_agg(amount::text, ',') FROM calorie_entries WHERE user_id = $1`, e.UserID); got != "123" {
		t.Errorf("entries after refused imports = %s, want the original 123", got)
	}
}

// TestExportPastTheOldCliffsRestoresWhole: an account with more than 10,000
// entries, whose export is larger than the 15 MB global body limit, restores
// every entry, oldest included (DATA-16). The import used to keep 10,000 rows
// (and its 10 MB read limit cut such a file outright).
func TestExportPastTheOldCliffsRestoresWhole(t *testing.T) {
	e := newV1Env(t)
	const n = 66000
	ieExec(t, e, `INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name, protein_g, carbs_g, fat_g, fiber_g, sugar_g)
		SELECT $1, DATE '2000-01-01' + (g % 9000), 100 + g % 900, repeat('n', 120), 10, 20, 30, 4, 5
		FROM generate_series(1, $2) g`, e.UserID, n)
	file := ieExport(t, e, e.UserID)
	if len(file) <= 15<<20 {
		t.Fatalf("export is %d bytes; the test needs one past the 15 MB global limit", len(file))
	}

	other, _ := e.seedUser("-target")
	ieMustImport(t, e, other, file)
	got := ieQueryString(t, e, `SELECT count(*) || ' ' || min(entry_date) FROM calorie_entries WHERE user_id = $1`, other)
	want := ieQueryString(t, e, `SELECT count(*) || ' ' || min(entry_date) FROM calorie_entries WHERE user_id = $1`, e.UserID)
	if got != want {
		t.Errorf("restored %q, source has %q", got, want)
	}
}

// TestImportEmptyAccountExportClearsAccount: a version-2 file carries every
// list, so an empty list means "this account had none" and restoring it
// clears the target's.
func TestImportEmptyAccountExportClearsAccount(t *testing.T) {
	e := newV1Env(t)
	empty := ieExport(t, e, e.UserID)
	other, _ := e.seedUser("-target")
	ieSeedOtherData(t, e, other)
	ieMustImport(t, e, other, empty)
	a, b := ieComparable(t, empty), ieComparable(t, ieExport(t, e, other))
	for _, key := range []string{"entries", "weights", "todos", "notes", "saved_foods", "weight_goals"} {
		if !reflect.DeepEqual(a[key], b[key]) {
			jb, _ := json.Marshal(b[key])
			t.Errorf("%s after restoring an empty account: %s, want none", key, jb)
		}
	}
}

// TestImportUnreadableListLeavesAccountAlone: a list whose every row is
// unreadable is not a request to delete the account's rows.
func TestImportUnreadableListLeavesAccountAlone(t *testing.T) {
	e := newV1Env(t)
	ieSeedOtherData(t, e, e.UserID)
	rec := ieImport(t, e, e.UserID, `{"version":2,"user":{"weight_unit":"kg"},
		"entries":[{"date":"bad","amount":1}],"weights":[{"date":"2026-01-01","weight":"heavy"}],
		"todos":[{"name":""}],"notes":[{"date":"2026-01-01","content":""}],
		"saved_foods":["x"],"weight_goals":[{"start_weight":0}]}`, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("import status %d: %s", rec.Code, rec.Body.String())
	}
	for _, table := range []string{"calorie_entries", "weight_entries", "todos", "daily_notes", "saved_foods", "weight_goals"} {
		if got := ieQueryString(t, e, fmt.Sprintf(`SELECT count(*)::text FROM %s WHERE user_id = $1`, table), e.UserID); got != "1" {
			t.Errorf("%s: %s rows after a file whose rows were all unreadable, want the account's own 1 kept", table, got)
		}
	}
}

// TestImportWeightGoalEdgesDryRunMatchesRealRun: weight-goal values are
// checked after rounding to the column's precision, so a value that rounds out
// of range is dropped in the dry run too instead of failing the real import.
func TestImportWeightGoalEdgesDryRunMatchesRealRun(t *testing.T) {
	e := newV1Env(t)
	f := `{"version":2,"weight_goals":[
		{"start_weight":9999.999,"start_date":"2026-01-01","target_weight":80,"pace_mode":"rate","status":"abandoned"},
		{"start_weight":0.001,"start_date":"2026-01-01","target_weight":80,"pace_mode":"rate","status":"abandoned"},
		{"start_weight":90,"start_date":"2026-01-01","target_weight":80,"pace_mode":"rate","rate_kg_per_week":99.999}]}`
	dry := ieImport(t, e, e.UserID, f, true)
	real := ieImport(t, e, e.UserID, f, false)
	if dry.Code != http.StatusOK || real.Code != http.StatusOK || dry.Body.String() == "" {
		t.Fatalf("dry=%d real=%d: %s", dry.Code, real.Code, real.Body.String())
	}
	if got := ieQueryString(t, e, `SELECT count(*) || ':' || coalesce(max(rate_kg_per_week)::text, '-') FROM weight_goals WHERE user_id = $1`, e.UserID); got != "1:-" {
		t.Errorf("weight goals stored = %s, want only the third, without its out-of-range rate", got)
	}
}

// TestExportRefusesWhatImportCannotRestore: past the row cap or the byte cap,
// Export answers 413 instead of writing a file Import would have to cut.
func TestExportRefusesWhatImportCannotRestore(t *testing.T) {
	e := newV1Env(t)
	ieExec(t, e, `INSERT INTO calorie_entries (user_id, entry_date, amount)
		SELECT $1, DATE '2000-01-01' + (g % 9000), 1 FROM generate_series(1, $2) g`, e.UserID, maxImportRows+1)
	big, _ := e.seedUser("-notes")
	ieExec(t, e, `INSERT INTO daily_notes (user_id, note_date, content)
		SELECT $1, DATE '2000-01-01' + g, repeat('x', 10000) FROM generate_series(1, 3400) g`, big)
	for name, id := range map[string]int{"rows": e.UserID, "bytes": big} {
		u, err := middleware.GetUserByID(e.Ctx, e.Pool, id)
		if err != nil {
			t.Fatal(err)
		}
		h := &EntriesHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
		req := httptest.NewRequest(http.MethodPost, "/settings/export", nil)
		rec := httptest.NewRecorder()
		h.Export(rec, req.WithContext(middleware.WithTestUser(req.Context(), u)))
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s: export status %d (%d bytes), want 413", name, rec.Code, rec.Body.Len())
		}
	}
}

// TestImportCanLeaveSettingsAlone: with settings=skip (the SPA's default) the
// file's data is restored and the account's goals, macros, unit and timezone
// stay as they are; without it they are restored too (WEB-10).
func TestImportCanLeaveSettingsAlone(t *testing.T) {
	e := newV1Env(t)
	ieSeedWholeAccount(t, e, e.UserID)
	file := ieExport(t, e, e.UserID)

	settingsOf := func(id int) string {
		return ieQueryString(t, e, `SELECT concat_ws('|', macros_enabled::text, macro_goals::text, goal_threshold, weight_unit,
			timezone, timezone_manual, language, week_start, todos_enabled, height_cm) FROM users WHERE id = $1`, id)
	}
	other, _ := e.seedUser("-target")
	ieExec(t, e, `UPDATE users SET macros_enabled = '{"calories":true}', macro_goals = '{"calories":1500}', goal_threshold = 5,
		weight_unit = 'kg', timezone = 'Asia/Tokyo', timezone_manual = TRUE WHERE id = $1`, other)
	before := settingsOf(other)

	rec := ieImportFields(t, e, other, file, map[string]string{"settings": "skip"})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "user settings") {
		t.Fatalf("import status %d: %s", rec.Code, rec.Body.String())
	}
	if after := settingsOf(other); after != before {
		t.Errorf("settings changed with settings=skip\nbefore: %s\nafter:  %s", before, after)
	}
	if got := ieQueryString(t, e, `SELECT count(*)::text FROM calorie_entries WHERE user_id = $1`, other); got != "5" {
		t.Errorf("entries restored = %s, want 5", got)
	}

	ieMustImport(t, e, other, file)
	if after, src := settingsOf(other), settingsOf(e.UserID); after != src {
		t.Errorf("settings not restored without settings=skip\nsource:   %s\nrestored: %s", src, after)
	}
}
