package handler

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"schautrack/internal/service"
)

// maxFuzzImportBytes keeps generated files small. The 20 MB and 100,000-row
// caps are covered by table tests (entries_import_test.go); a fuzzer never
// produces inputs that large, and the runner's memory is shared.
const maxFuzzImportBytes = 64 << 10

// importSeedV2 is a realistic version-2 export, the shape the fuzzer mutates
// from. Every list is present, so each parser is reached from the first run.
const importSeedV2 = `{"format":"schautrack-export","version":2,"exported_at":"2026-12-24T10:00:00Z",
"user":{"timezone":"UTC","timezone_manual":false,"weight_unit":"kg","goal_threshold":10,
 "macros_enabled":{"calories":true,"protein":true},"macro_goals":{"calories":2200,"protein":150,"protein_mode":"target"},
 "language":"de","week_start":"monday","todos_enabled":true,"notes_enabled":true,"body_fat_enabled":true,
 "height_cm":180.5,"birth_year":1990,"sex":"other","activity_level":"light"},
"weights":[{"date":"2026-12-01","weight":80.25,"body_fat":18.5},{"date":"2026-12-02","weight":"79,9"}],
"entries":[{"date":"2026-12-01","amount":500,"name":"Pizza","created_at":"2026-12-01T12:30:00.123456Z","protein_g":20},
 {"date":"2026-12-01","amount":"100+50","name":null},{"entry_date":"2026-12-02","amount":0,"fat_g":"5"}],
"todos":[{"name":"Walk","schedule":{"type":"weekdays","days":[1,3,5]},"time_of_day":"7:05","sort_order":1,
 "archived":false,"completions":["2026-12-01","2026-12-01","2026-02-30"]}],
"notes":[{"date":"2026-12-01","content":"  felt good  "}],
"saved_foods":[{"name":"Apple","emoji":"🍎","amount":95,"carbs_g":25,"use_count":3,"last_used_at":"2026-12-01T00:00:00Z"},
 {"name":"apple","amount":80}],
"weight_goals":[{"start_weight":85,"start_date":"2026-01-01","target_weight":75,"pace_mode":"rate",
 "rate_kg_per_week":0.5,"status":"active"},{"start_weight":90,"start_date":"2025-01-01","target_weight":80,
 "pace_mode":"date","target_date":"2025-06-01","status":"active"}]}`

// FuzzParseImportData drives the account import's parse phase — everything
// POST /settings/import decides before it touches the database — with
// arbitrary JSON.
//
// The import deletes the account's rows and writes the file's in one
// transaction, so the parse phase has one job beyond not crashing: whatever
// it accepts must be writable. A row that passes here and fails a CHECK or a
// unique index there turns a dry run that said "fine" into a 500. The
// write-safety properties below are therefore taken from the schema
// (migrations.go), not from the parser's own rules.
//
// Properties asserted:
//
//   - never panics, and is deterministic;
//   - a rejected file carries no rows and no settings;
//   - entries: valid date, |amount| <= 9999, macros 0..999, name valid
//     UTF-8 of at most 120 bytes;
//   - weights: 0 < weight <= 9999.99 on two decimals, body fat in (0, 75];
//   - todos: a name, a schedule ValidateSchedule accepts, a canonical
//     time of day, unique completion dates (todo_completions_unique_idx);
//   - notes: valid date, non-empty content;
//   - saved foods: names unique case-insensitively (saved_foods_user_name_idx
//     on lower(name)) — a file with "Apple" and "apple" used to pass the dry
//     run and 500 on the real import — and every number inside its CHECK;
//   - weight goals: at most one active (weight_goals_one_active_idx), weights
//     inside NUMERIC(6,2) and > 0, rate inside NUMERIC(4,2);
//   - settings inside the users CHECKs, and a stored timezone ValidTimezone
//     accepts;
//   - the skip accounting adds up: every row of every list is either kept or
//     counted as skipped, and the reported detail is capped at
//     maxReportedSkips;
//   - the dry-run response (message and skipped payload) renders.
func FuzzParseImportData(f *testing.F) {
	for _, s := range []string{
		importSeedV2,
		`{"entries":[{"date":"2026-07-03","amount":500}]}`,
		`{"version":1,"daily_goal":2000,"weights":[]}`,
		`{"version":2,"entries":[],"weights":[],"todos":[],"notes":[],"saved_foods":[],"weight_goals":[]}`,
		`{"version":3}`, `{"version":"2"}`, `{"version":1.5}`, `{"version":-1}`, `{"version":1e400}`,
		`{"entries":{}}`, `{"entries":"x"}`, `{"entries":[1,"a",null,[],{}]}`,
		`{"entries":[{"date":"2026-07-03","amount":1e21}]}`,
		`{"entries":[{"date":"2026-07-03","amount":"NaN"},{"date":"2026-07-03","amount":"Infinity"}]}`,
		`{"entries":[{"date":"2026-07-03","amount":-0,"protein_g":1e6}]}`,
		`{"entries":[{"date":"0000-01-01","amount":1},{"date":"2026-7-3","amount":1},{"date":"2200-12-31","amount":1}]}`,
		`{"entries":[{"date":"2026-07-03","amount":1,"created_at":"9999-12-31T23:59:59.999999999+14:00"}]}`,
		`{"entries":[{"date":"2026-07-03","amount":1,"name":"𐀀\ud800"}]}`,
		`{"entries":[{"date":"2026-07-03","amount":1,"name":"a\u0000b"}]}`,
		`{"weights":[{"date":"2026-07-03","weight":"0x1p6"},{"date":"2026-07-03","weight":1e-9},{"date":"2026-07-03","weight":1500.004}]}`,
		`{"weights":[{"date":"2026-07-03","weight":80},{"date":"2026-07-03","weight":81}]}`,
		`{"user":{"timezone":"Not/AZone"}}`, `{"user":{"timezone":"  "}}`, `{"user":{"timezone":"Local"}}`,
		`{"user":{"timezone":5}}`, `{"user":{"height_cm":299.96,"birth_year":2200.0,"goal_threshold":99}}`,
		`{"user":{"macro_goals":{"calories":1e15,"protein":-1,"fat_mode":"over"}}}`,
		`{"todos":[{"name":"  ","schedule":{"type":"daily"}},{"name":"x","schedule":{"type":"weekdays","days":[0,8,"1"]}}]}`,
		`{"saved_foods":[{"name":"Apple"},{"name":"APPLE "},{"name":"apple"}]}`,
		`{"saved_foods":[{"name":"` + strings.Repeat("é", 50) + `x"},{"name":"` + strings.Repeat("é", 50) + `y"}]}`,
		`{"saved_foods":[{"name":"Straße"},{"name":"STRASSE"},{"name":"ǅ"},{"name":"ǆ"}]}`,
		`{"weight_goals":[{"start_weight":9999.995,"start_date":"2026-01-01","target_weight":0.004,"pace_mode":"rate"}]}`,
		`{"weight_goals":[{"start_weight":80,"start_date":"2026-01-01","target_weight":70,"pace_mode":"rate","rate_kg_per_week":99.995}]}`,
		strings.Repeat(`{"a":[`, 300) + strings.Repeat(`]}`, 300),
	} {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > maxFuzzImportBytes {
			return
		}
		var parsed map[string]any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return // Import answers 400 "Invalid JSON file."
		}
		tzOK := importTimezoneValid(parsed)
		d := parseImportData(parsed)
		if again := parseImportData(parsed); !reflect.DeepEqual(again, d) {
			t.Fatalf("parseImportData is not deterministic for %s", raw)
		}
		checkImportData(t, raw, d, tzOK)

		// The response the dry run sends must render.
		msg := importMessage(dryRunParts(d), d.skippedTotal())
		if _, err := json.Marshal(map[string]any{"message": msg, "skipped": importSkippedPayload(d)}); err != nil {
			t.Fatalf("dry-run response does not marshal: %v", err)
		}
		d.dropSettings()
		if d.hasUserSettings || d.settings.any() {
			t.Fatalf("dropSettings left settings behind")
		}
	})
}

// checkImportData asserts the write-safety and accounting properties listed
// on FuzzParseImportData.
func checkImportData(t *testing.T, raw []byte, d importData, tzOK bool) {
	t.Helper()
	fail := func(format string, args ...any) {
		t.Helper()
		t.Fatalf("file %.400s\n"+format, append([]any{raw}, args...)...)
	}
	if d.rejected != "" {
		if len(d.entries) != 0 || len(d.weights) != 0 || d.hasUserSettings || d.settings.any() ||
			d.todos.present || d.notes.present || d.savedFoods.present || d.weightGoals.present {
			fail("rejected (%q) but still carries data", d.rejected)
		}
		return
	}
	if d.version < 1 || d.version > exportFormatVersion {
		fail("accepted with version %d", d.version)
	}

	twoDecimals := func(v float64) bool { return math.Abs(v*100-math.Round(v*100)) < 1e-6 }
	validText := func(s string) bool { return utf8.ValidString(s) && !strings.ContainsRune(s, 0) }

	for i, e := range d.entries {
		if !isValidDate(e.date) || e.amount < -MaxEntryCalories || e.amount > MaxEntryCalories {
			fail("entry %d: date %q amount %d outside the column's range", i, e.date, e.amount)
		}
		for k, v := range e.macros {
			if v == nil || *v < 0 || *v > MaxEntryMacro {
				fail("entry %d: macro %s = %v outside 0..%d", i, k, v, MaxEntryMacro)
			}
		}
		if e.name != nil && (*e.name == "" || len(*e.name) > MaxEntryNameBytes || !validText(*e.name)) {
			fail("entry %d: name %q is not storable", i, *e.name)
		}
	}
	for i, w := range d.weights {
		if !isValidDate(w.date) || !(w.weight > 0) || w.weight > 9999.99 || !twoDecimals(w.weight) {
			fail("weight %d: %q %v does not fit NUMERIC(6,2) > 0", i, w.date, w.weight)
		}
		if w.bodyFat != nil && (!(*w.bodyFat > 0) || *w.bodyFat > 75) {
			fail("weight %d: body fat %v outside (0, 75]", i, *w.bodyFat)
		}
	}
	for i, td := range d.todos.rows {
		if strings.TrimSpace(td.name) == "" || !validText(td.name) || utf8.RuneCountInString(td.name) > maxTodoName {
			fail("todo %d: name %q", i, td.name)
		}
		var sched any
		if err := json.Unmarshal(td.schedule, &sched); err != nil || !service.ValidateSchedule(sched).Ok {
			fail("todo %d: schedule %s", i, td.schedule)
		}
		if td.timeOfDay != nil {
			if back := service.ValidateTimeOfDay(*td.timeOfDay); back == nil || *back != *td.timeOfDay {
				fail("todo %d: time of day %q", i, *td.timeOfDay)
			}
		}
		seen := map[string]bool{}
		for _, c := range td.completions {
			if !isValidDate(c) || seen[c] {
				fail("todo %d: completion %q invalid or repeated", i, c)
			}
			seen[c] = true
		}
	}
	for i, n := range d.notes.rows {
		if !isValidDate(n.date) || strings.TrimSpace(n.content) == "" || !validText(n.content) {
			fail("note %d: %q %q", i, n.date, n.content)
		}
	}
	names := map[string]int{}
	for i, sf := range d.savedFoods.rows {
		if sf.name == "" || !validText(sf.name) || len(sf.name) > MaxSavedFoodName {
			fail("saved food %d: name %q", i, sf.name)
		}
		key := strings.ToLower(sf.name)
		if j, dup := names[key]; dup {
			fail("saved foods %d and %d share lower(name) %q: saved_foods_user_name_idx rejects the import", j, i, key)
		}
		names[key] = i
		if sf.amount != nil && (*sf.amount < -MaxEntryCalories || *sf.amount > MaxEntryCalories) {
			fail("saved food %d: amount %d", i, *sf.amount)
		}
		for k, v := range sf.macros {
			if v == nil || *v < 0 || *v > MaxEntryMacro {
				fail("saved food %d: macro %s = %v", i, k, v)
			}
		}
		if sf.useCount < 0 || sf.useCount > math.MaxInt32 {
			fail("saved food %d: use_count %d", i, sf.useCount)
		}
		if sf.emoji != nil && (*sf.emoji == "" || !validText(*sf.emoji) || len(*sf.emoji) > MaxSavedFoodEmoji) {
			fail("saved food %d: emoji %q", i, *sf.emoji)
		}
	}
	active := 0
	for i, g := range d.weightGoals.rows {
		for _, v := range []float64{g.startWeight, g.targetWeight} {
			if !(v > 0) || v > 9999.99 || !twoDecimals(v) {
				fail("weight goal %d: weight %v does not fit NUMERIC(6,2) > 0", i, v)
			}
		}
		if g.rateKgPerWeek != nil && (*g.rateKgPerWeek < 0 || *g.rateKgPerWeek > 99.99 || !twoDecimals(*g.rateKgPerWeek)) {
			fail("weight goal %d: rate %v does not fit NUMERIC(4,2)", i, *g.rateKgPerWeek)
		}
		if !isValidDate(g.startDate) || (g.targetDate != nil && !isValidDate(*g.targetDate)) ||
			(g.paceMode != "rate" && g.paceMode != "date") {
			fail("weight goal %d: %+v", i, g)
		}
		switch g.status {
		case "active":
			active++
		case "achieved", "abandoned":
		default:
			fail("weight goal %d: status %q", i, g.status)
		}
		if g.activityLevel != nil && !validActivityLevels[*g.activityLevel] {
			fail("weight goal %d: activity level %q", i, *g.activityLevel)
		}
	}
	if active > 1 {
		fail("%d active weight goals: weight_goals_one_active_idx rejects the import", active)
	}

	s := d.settings
	if s.goalThreshold != nil && (*s.goalThreshold < 0 || *s.goalThreshold > 99) {
		fail("goal_threshold %d", *s.goalThreshold)
	}
	if s.calorieGoal != nil && (*s.calorieGoal < 0 || *s.calorieGoal > maxImportGoal) {
		fail("calorie goal %d", *s.calorieGoal)
	}
	for k, v := range s.macroGoals {
		if n, ok := v.(int); ok && (n < 0 || n > maxImportGoal) {
			fail("macro goal %s = %d", k, n)
		}
	}
	if s.heightCm.v != nil && (*s.heightCm.v < 50 || *s.heightCm.v > 300) {
		fail("height_cm %v outside users_height_cm_range", *s.heightCm.v)
	}
	if s.birthYear.v != nil && (*s.birthYear.v < 1900 || *s.birthYear.v > 2200) {
		fail("birth_year %d outside users_birth_year_range", *s.birthYear.v)
	}
	if s.sex.v != nil && !validSexes[*s.sex.v] {
		fail("sex %q", *s.sex.v)
	}
	if s.activityLevel.v != nil && !validActivityLevels[*s.activityLevel.v] {
		fail("activity_level %q", *s.activityLevel.v)
	}
	if s.weightUnit != "" && s.weightUnit != "kg" && s.weightUnit != "lb" {
		fail("weight_unit %q", s.weightUnit)
	}
	// Import refuses a file whose zone does not load before this point; the
	// zone it would store must then be one ValidTimezone accepts.
	if tzOK && s.timezone != "" && !service.ValidTimezone(s.timezone) {
		fail("timezone %q would be stored but does not load", s.timezone)
	}

	// Accounting.
	if d.entriesRaw != len(d.entries)+d.skippedEntries {
		fail("entries: %d in the file, %d kept, %d skipped", d.entriesRaw, len(d.entries), d.skippedEntries)
	}
	if d.weightsRaw != len(d.weights)+d.skippedWeights {
		fail("weights: %d in the file, %d kept, %d skipped", d.weightsRaw, len(d.weights), d.skippedWeights)
	}
	other := (d.todos.raw - len(d.todos.rows)) + (d.notes.raw - len(d.notes.rows)) +
		(d.savedFoods.raw - len(d.savedFoods.rows)) + (d.weightGoals.raw - len(d.weightGoals.rows))
	if other != d.skippedOther {
		fail("version-2 lists drop %d rows but count %d skipped", other, d.skippedOther)
	}
	want := d.skippedTotal()
	if want > maxReportedSkips {
		want = maxReportedSkips
	}
	if len(d.skipped) != want {
		fail("%d rows skipped, %d reported (cap %d)", d.skippedTotal(), len(d.skipped), maxReportedSkips)
	}
}

// byteGen turns the fuzzer's bytes into bounded choices. Running out of bytes
// yields zeros, so every input generates something.
type byteGen struct{ b []byte }

func (g *byteGen) u8() int {
	if len(g.b) == 0 {
		return 0
	}
	v := int(g.b[0])
	g.b = g.b[1:]
	return v
}

func (g *byteGen) u16() int   { return g.u8()<<8 | g.u8() }
func (g *byteGen) flag() bool { return g.u8()&1 == 1 }

// between returns an int in [lo, hi].
func (g *byteGen) between(lo, hi int) int {
	v := g.u16()<<8 | g.u8()
	return lo + v%(hi-lo+1)
}

// date returns a date inside the app's 1900..2200 range.
func (g *byteGen) date() string {
	start := time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC)
	return start.AddDate(0, 0, g.between(0, 109_000)).Format("2006-01-02")
}

// text cuts a piece out of s, the way a person's text would reach the
// database: valid UTF-8 (a JSON body cannot carry anything else), no NUL (every
// write path refuses one).
func (g *byteGen) text(s string) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "�"), "\x00", "")
	if s == "" {
		return s
	}
	from := g.u16() % len(s)
	for from > 0 && !utf8.RuneStart(s[from]) {
		from--
	}
	return s[from:]
}

// FuzzImportExportRoundTrip holds the export to its promise: whatever the
// database can hold, Export writes and Import restores unchanged.
//
// There is no CSV export — the account export is the version-2 JSON file —
// so the round trip is export file -> JSON -> parseImportData. Rows are
// generated from the schema's domain (the CHECKs, the unique indexes, and
// the trimming and length caps every write path applies), not from the
// import validator's, so the test cannot pass by agreeing with itself.
// Weights stay within service.MaxWeight: no write path stores more.
//
// Properties asserted: the file parses with no rejection and no skipped row,
// and every entry, weight, note, saved food, todo (with completions) and
// weight goal comes back field for field, in order.
func FuzzImportExportRoundTrip(f *testing.F) {
	f.Add([]byte{3, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 255, 254, 253}, "Pizza Margherita", "felt good today")
	f.Add([]byte{8, 200, 100, 50, 25, 12, 6, 3, 1, 0, 9, 9, 9}, "  Äpfel 🍎  ", "line one\nline two")
	f.Add([]byte{}, "", "")
	f.Add([]byte{255, 255, 255, 255, 255, 255}, strings.Repeat("ß", 200), strings.Repeat("x ", 6000))
	f.Add([]byte{5, 0, 0, 0, 1, 0, 0, 2}, "Apple", "APPLE apple Apple")

	f.Fuzz(func(t *testing.T, seed []byte, name, text string) {
		g := &byteGen{b: seed}
		file := exportFile{Format: exportFormatName, Version: exportFormatVersion,
			ExportedAt: "2026-12-24T00:00:00Z", User: map[string]any{},
			// As buildExport: every list present, so an empty one clears.
			Weights: []exportWeight{}, Entries: []exportEntry{}, Todos: []exportTodo{},
			Notes: []exportNote{}, SavedFoods: []exportSavedFood{}, WeightGoals: []exportWeightGoal{}}

		for n := g.u8() % 6; n > 0; n-- {
			e := exportEntry{Date: g.date(), Amount: g.between(-MaxEntryCalories, MaxEntryCalories)}
			if nm := truncateUTF8(strings.TrimSpace(g.text(name)), MaxEntryNameBytes); nm != "" && g.flag() {
				e.Name = &nm
			}
			if g.flag() {
				at := time.UnixMicro(int64(g.between(0, 1<<30)) * 1_000_003).UTC()
				e.CreatedAt = exportStamp(&at)
			}
			for _, p := range []**int{&e.ProteinG, &e.CarbsG, &e.FatG, &e.FiberG, &e.SugarG} {
				if g.flag() {
					v := g.between(0, MaxEntryMacro)
					*p = &v
				}
			}
			file.Entries = append(file.Entries, e)
		}
		weightDays := map[string]bool{}
		for n := g.u8() % 6; n > 0; n-- {
			w := exportWeight{Date: g.date(), Weight: float64(g.between(1, int(service.MaxWeight*100))) / 100}
			if weightDays[w.Date] {
				continue // weight_unique_per_day_idx
			}
			weightDays[w.Date] = true
			if g.flag() {
				bf := float64(g.between(1, 750)) / 10
				w.BodyFat = &bf
			}
			file.Weights = append(file.Weights, w)
		}
		noteDays := map[string]bool{}
		for n := g.u8() % 4; n > 0; n-- {
			nt := exportNote{Date: g.date(), Content: truncateRunes(strings.TrimSpace(g.text(text)), maxNoteLen)}
			if nt.Content == "" || noteDays[nt.Date] {
				continue // daily_notes_user_date_idx; empty notes are deleted
			}
			noteDays[nt.Date] = true
			file.Notes = append(file.Notes, nt)
		}
		foodNames := map[string]bool{}
		for n := g.u8() % 5; n > 0; n-- {
			nm := truncateUTF8(strings.TrimSpace(g.text(name)), MaxSavedFoodName)
			if nm == "" || foodNames[strings.ToLower(nm)] {
				continue // saved_foods_user_name_idx
			}
			foodNames[strings.ToLower(nm)] = true
			sf := exportSavedFood{Name: nm, UseCount: g.between(0, 1_000_000)}
			if em := truncateUTF8(strings.TrimSpace(g.text(text)), MaxSavedFoodEmoji); em != "" && g.flag() {
				sf.Emoji = &em
			}
			if g.flag() {
				a := g.between(-MaxEntryCalories, MaxEntryCalories)
				sf.Amount = &a
			}
			for _, p := range []**int{&sf.ProteinG, &sf.CarbsG, &sf.FatG, &sf.FiberG, &sf.SugarG} {
				if g.flag() {
					v := g.between(0, MaxEntryMacro)
					*p = &v
				}
			}
			if g.flag() {
				at := time.UnixMicro(int64(g.between(0, 1<<30)) * 999_983).UTC()
				sf.LastUsedAt = exportStamp(&at)
			}
			file.SavedFoods = append(file.SavedFoods, sf)
		}
		for n := g.u8() % 4; n > 0; n-- {
			nm := truncateRunes(strings.TrimSpace(g.text(text)), maxTodoName)
			if nm == "" {
				continue
			}
			sched := map[string]any{"type": "daily"}
			if g.flag() {
				var days []any
				for d := 1; d <= 7; d++ {
					if g.flag() {
						days = append(days, float64(d))
					}
				}
				if len(days) > 0 {
					sched = map[string]any{"type": "weekdays", "days": days}
				}
			}
			td := exportTodo{Name: nm, Schedule: service.ValidateSchedule(sched).Schedule,
				SortOrder: g.between(-1000, 1000), Archived: g.flag(), Completions: []string{}}
			if g.flag() {
				tod := time.Date(2000, 1, 1, g.between(0, 23), g.between(0, 59), 0, 0, time.UTC).Format("15:04")
				td.TimeOfDay = &tod
			}
			seen := map[string]bool{}
			for c := g.u8() % 5; c > 0; c-- {
				if d := g.date(); !seen[d] {
					seen[d] = true
					td.Completions = append(td.Completions, d)
				}
			}
			file.Todos = append(file.Todos, td)
		}
		haveActive := false
		for n := g.u8() % 3; n > 0; n-- {
			wg := exportWeightGoal{StartWeight: float64(g.between(1, 999_999)) / 100, StartDate: g.date(),
				TargetWeight: float64(g.between(1, 999_999)) / 100, PaceMode: []string{"rate", "date"}[g.u8()%2],
				Status: []string{"active", "achieved", "abandoned"}[g.u8()%3]}
			if wg.Status == "active" {
				if haveActive {
					wg.Status = "abandoned" // weight_goals_one_active_idx
				}
				haveActive = true
			}
			if g.flag() {
				r := float64(g.between(0, 9999)) / 100
				wg.RateKgPerWeek = &r
			}
			if g.flag() {
				td := g.date()
				wg.TargetDate = &td
			}
			if g.flag() {
				al := []string{"sedentary", "light", "moderate", "active", "very_active"}[g.u8()%5]
				wg.ActivityLevel = &al
			}
			file.WeightGoals = append(file.WeightGoals, wg)
		}

		raw, err := json.Marshal(file)
		if err != nil {
			t.Fatalf("marshal export: %v", err)
		}
		var parsed map[string]any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatalf("export is not valid JSON: %v", err)
		}
		d := parseImportData(parsed)
		if d.rejected != "" || d.skippedTotal() != 0 {
			t.Fatalf("export of %s: rejected %q, skipped %+v", raw, d.rejected, d.skipped)
		}
		checkImportData(t, raw, d, importTimezoneValid(parsed))
		compareRoundTrip(t, raw, file, d)
	})
}

func compareRoundTrip(t *testing.T, raw []byte, file exportFile, d importData) {
	t.Helper()
	fail := func(format string, args ...any) {
		t.Helper()
		t.Fatalf("export %.600s\n"+format, append([]any{raw}, args...)...)
	}
	intPtrEq := func(a, b *int) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }
	strPtrEq := func(a, b *string) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }
	floatPtrEq := func(a, b *float64) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }
	stampEq := func(s string, tm *time.Time) bool {
		if s == "" {
			return tm == nil
		}
		want, err := time.Parse(time.RFC3339Nano, s)
		return err == nil && tm != nil && tm.Equal(want)
	}

	if len(d.entries) != len(file.Entries) {
		fail("%d entries exported, %d imported", len(file.Entries), len(d.entries))
	}
	for i, e := range file.Entries {
		got := d.entries[i]
		macros := []*int{e.ProteinG, e.CarbsG, e.FatG, e.FiberG, e.SugarG}
		if got.date != e.Date || got.amount != e.Amount || !strPtrEq(got.name, e.Name) || !stampEq(e.CreatedAt, got.createdAt) {
			fail("entry %d: exported %+v, imported %+v", i, e, got)
		}
		for j, k := range service.MacroKeys {
			if !intPtrEq(got.macros[k], macros[j]) {
				fail("entry %d: macro %s exported %v, imported %v", i, k, macros[j], got.macros[k])
			}
		}
	}
	if len(d.weights) != len(file.Weights) {
		fail("%d weights exported, %d imported", len(file.Weights), len(d.weights))
	}
	for i, w := range file.Weights {
		got := d.weights[i]
		if got.date != w.Date || got.weight != w.Weight || !floatPtrEq(got.bodyFat, w.BodyFat) {
			fail("weight %d: exported %+v, imported %+v", i, w, got)
		}
	}
	if !d.notes.present || len(d.notes.rows) != len(file.Notes) {
		fail("%d notes exported, %d imported", len(file.Notes), len(d.notes.rows))
	}
	for i, n := range file.Notes {
		if got := d.notes.rows[i]; got.date != n.Date || got.content != n.Content {
			fail("note %d: exported %+v, imported %+v", i, n, got)
		}
	}
	if !d.savedFoods.present || len(d.savedFoods.rows) != len(file.SavedFoods) {
		fail("%d saved foods exported, %d imported", len(file.SavedFoods), len(d.savedFoods.rows))
	}
	for i, sf := range file.SavedFoods {
		got := d.savedFoods.rows[i]
		macros := []*int{sf.ProteinG, sf.CarbsG, sf.FatG, sf.FiberG, sf.SugarG}
		if got.name != sf.Name || !strPtrEq(got.emoji, sf.Emoji) || !intPtrEq(got.amount, sf.Amount) ||
			got.useCount != sf.UseCount || !stampEq(sf.LastUsedAt, got.lastUsedAt) {
			fail("saved food %d: exported %+v, imported %+v", i, sf, got)
		}
		for j, k := range service.MacroKeys {
			if !intPtrEq(got.macros[k], macros[j]) {
				fail("saved food %d: macro %s exported %v, imported %v", i, k, macros[j], got.macros[k])
			}
		}
	}
	if !d.todos.present || len(d.todos.rows) != len(file.Todos) {
		fail("%d todos exported, %d imported", len(file.Todos), len(d.todos.rows))
	}
	for i, td := range file.Todos {
		got := d.todos.rows[i]
		if got.name != td.Name || !bytes.Equal(got.schedule, td.Schedule) || !strPtrEq(got.timeOfDay, td.TimeOfDay) ||
			got.sortOrder != td.SortOrder || got.archived != td.Archived ||
			!reflect.DeepEqual(append([]string{}, got.completions...), td.Completions) {
			fail("todo %d: exported %+v, imported %+v", i, td, got)
		}
	}
	if !d.weightGoals.present || len(d.weightGoals.rows) != len(file.WeightGoals) {
		fail("%d weight goals exported, %d imported", len(file.WeightGoals), len(d.weightGoals.rows))
	}
	for i, wg := range file.WeightGoals {
		got := d.weightGoals.rows[i]
		if got.startWeight != wg.StartWeight || got.startDate != wg.StartDate || got.targetWeight != wg.TargetWeight ||
			got.paceMode != wg.PaceMode || got.status != wg.Status || !floatPtrEq(got.rateKgPerWeek, wg.RateKgPerWeek) ||
			!strPtrEq(got.targetDate, wg.TargetDate) || !strPtrEq(got.activityLevel, wg.ActivityLevel) {
			fail("weight goal %d: exported %+v, imported %+v", i, wg, got)
		}
	}
}
