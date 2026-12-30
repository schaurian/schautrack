package handler

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	"schautrack/internal/service"
)

// The account export is a contract with the user's own past: a file written
// today has to import on every later version. The constants below are shared
// by Export and Import so the two sides cannot drift into a file the server
// writes but will not read back (DATA-16: export wrote up to 100,000 entries,
// import kept 10,000 and dropped the oldest after deleting the account's own).
const (
	// exportFormatName and exportFormatVersion identify the file. A file with
	// no "version" is the original format (version 1: user, entries, weights).
	// Version 2 adds the remaining sections and makes a present section
	// authoritative even when it is empty.
	exportFormatName    = "schautrack-export"
	exportFormatVersion = 2

	// maxImportRows bounds every list in the file. Export refuses an account
	// that has more rather than write a file Import would have to cut.
	maxImportRows = 100000

	// maxImportSmallRows bounds the lists the app itself keeps short (20
	// active todos, 200 saved foods), so a crafted file cannot plant 100,000
	// of them. It is far above those caps on purpose: a concurrent create
	// can overshoot them, archived todos accumulate, and an account the app
	// let grow past its cap must still restore.
	maxImportSmallRows = 1000

	// MaxImportBytes is the largest import file. Export refuses to produce a
	// larger one, and the route is exempt from the global body limit so this
	// is the limit that applies (plus multipart overhead, importBodySlack).
	MaxImportBytes = 20 << 20

	// importBodySlack covers the multipart envelope around the file.
	importBodySlack = 1 << 20

	// maxImportGoal bounds an imported calorie or macro goal. The Settings
	// form has no upper bound, so this is deliberately loose; it only keeps
	// nonsense (1e15 kcal) out of the account (DATA-30).
	maxImportGoal = 99999
)

// Todo names reuse maxTodoName from v1_todos.go and note length maxNoteLen
// from the v1 notes handler.

// importOpt is a setting the file may or may not carry. set=false leaves the
// account's value alone; set=true with v=nil clears it.
type importOpt[T any] struct {
	set bool
	v   *T
}

func optSet[T any](v *T) importOpt[T] { return importOpt[T]{set: true, v: v} }

// importSettings is the validated user object. Every field is applied on its
// own: a key the file lacks, or one with a value the server would not have
// written, leaves the account's current value in place. The old import wrote
// macros_enabled and macro_goals together, so a file with only one of them (or
// only daily_goal) stored the other as JSON null and broke every later
// jsonb_set on it (DATA-1).
type importSettings struct {
	macrosEnabled  map[string]any // nil = not in the file
	macroGoals     map[string]any // nil = not in the file
	calorieGoal    *int           // legacy daily_goal, applied when macro_goals carries no calories
	goalThreshold  *int
	weightUnit     string
	timezone       string
	timezoneManual *bool
	language       importOpt[string]
	weekStart      importOpt[string]
	todaySections  importOpt[[]byte] // the stored users.today_sections; nil = the default order
	todosEnabled   *bool
	notesEnabled   *bool
	bodyFatEnabled *bool
	heightCm       importOpt[float64]
	birthYear      importOpt[int]
	sex            importOpt[string]
	activityLevel  importOpt[string]
}

func (s importSettings) any() bool {
	return s.macrosEnabled != nil || s.macroGoals != nil || s.calorieGoal != nil ||
		s.goalThreshold != nil || s.weightUnit != "" || s.timezone != "" ||
		s.timezoneManual != nil || s.language.set || s.weekStart.set || s.todaySections.set ||
		s.todosEnabled != nil || s.notesEnabled != nil || s.bodyFatEnabled != nil ||
		s.heightCm.set || s.birthYear.set || s.sex.set || s.activityLevel.set
}

// validSexes and validActivityLevels come from plan.go, weekStarts from settings.go.

// jsonInt reads a whole number from a decoded JSON value.
func jsonInt(v any) (int, bool) {
	f, ok := v.(float64)
	if !ok || f != math.Trunc(f) || math.Abs(f) > 1e9 {
		return 0, false
	}
	return int(f), true
}

func jsonBool(v any) (*bool, bool) {
	b, ok := v.(bool)
	if !ok {
		return nil, false
	}
	return &b, true
}

// jsonTime reads an RFC 3339 timestamp, with or without fractional seconds.
func jsonTime(v any) *time.Time {
	s, ok := v.(string)
	if !ok || s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return nil
	}
	return &t
}

// sanitizeMacrosEnabled keeps only the switches the app itself stores.
func sanitizeMacrosEnabled(in map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range append([]string{"calories", "auto_calc_calories"}, service.MacroKeys...) {
		if b, ok := in[k].(bool); ok {
			out[k] = b
		}
	}
	return out
}

// sanitizeMacroGoals keeps the goals and modes the app itself stores, each in
// range (DATA-30). A value out of range is dropped, not clamped: a clamped goal
// is one the user never set.
func sanitizeMacroGoals(in map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range append([]string{"calories"}, service.MacroKeys...) {
		if n, ok := jsonInt(in[k]); ok && n >= 0 && n <= maxImportGoal {
			out[k] = n
		}
		if m, ok := in[k+"_mode"].(string); ok && (m == "limit" || m == "target") {
			out[k+"_mode"] = m
		}
	}
	return out
}

// parseImportSettings reads the user object. goalCandidate is the calorie goal
// parseImportData already resolved from the file's various goal locations.
func parseImportSettings(userObj map[string]any, goalCandidate *float64) importSettings {
	var s importSettings
	if userObj == nil {
		userObj = map[string]any{}
	}
	if m, ok := userObj["macros_enabled"].(map[string]any); ok {
		s.macrosEnabled = sanitizeMacrosEnabled(m)
	}
	if m, ok := userObj["macro_goals"].(map[string]any); ok {
		s.macroGoals = sanitizeMacroGoals(m)
	}
	if goalCandidate != nil {
		if n, ok := jsonInt(*goalCandidate); ok && n >= 0 && n <= maxImportGoal {
			if s.macroGoals != nil {
				if _, has := s.macroGoals["calories"]; !has {
					s.macroGoals["calories"] = n
				}
			} else {
				s.calorieGoal = &n
			}
		}
	}
	if n, ok := jsonInt(userObj["goal_threshold"]); ok && n >= 0 && n <= 99 {
		s.goalThreshold = &n
	}
	if wu, ok := userObj["weight_unit"].(string); ok && (wu == "kg" || wu == "lb") {
		s.weightUnit = wu
	}
	s.timezone = importTimezone(userObj)
	s.timezoneManual, _ = jsonBool(userObj["timezone_manual"])
	if raw, present := userObj["language"]; present {
		if raw == nil {
			s.language = optSet[string](nil)
		} else if str, ok := raw.(string); ok {
			if lang := normalizeLanguage(str); lang != "" {
				s.language = optSet(&lang)
			} else if strings.TrimSpace(str) == "" {
				s.language = optSet[string](nil)
			}
		}
	}
	if raw, present := userObj["week_start"]; present {
		if raw == nil {
			s.weekStart = optSet[string](nil)
		} else if str, ok := raw.(string); ok && weekStarts[str] {
			s.weekStart = optSet(&str)
		}
	}
	if raw, present := userObj["today_sections"]; present {
		s.todaySections = importTodaySections(raw)
	}
	s.todosEnabled, _ = jsonBool(userObj["todos_enabled"])
	s.notesEnabled, _ = jsonBool(userObj["notes_enabled"])
	s.bodyFatEnabled, _ = jsonBool(userObj["body_fat_enabled"])
	if raw, present := userObj["height_cm"]; present {
		if raw == nil {
			s.heightCm = optSet[float64](nil)
		} else if f, ok := raw.(float64); ok && f >= 50 && f <= 300 {
			f = math.Round(f*10) / 10
			s.heightCm = optSet(&f)
		}
	}
	if raw, present := userObj["birth_year"]; present {
		if raw == nil {
			s.birthYear = optSet[int](nil)
		} else if n, ok := jsonInt(raw); ok && n >= 1900 && n <= 2200 {
			s.birthYear = optSet(&n)
		}
	}
	optEnum := func(key string, allowed map[string]bool) importOpt[string] {
		raw, present := userObj[key]
		if !present {
			return importOpt[string]{}
		}
		if raw == nil {
			return optSet[string](nil)
		}
		if str, ok := raw.(string); ok && allowed[str] {
			return optSet(&str)
		}
		return importOpt[string]{}
	}
	s.sex = optEnum("sex", validSexes)
	s.activityLevel = optEnum("activity_level", validActivityLevels)
	return s
}

// importTodo is one validated todo with its completion dates.
type importTodo struct {
	name        string
	schedule    json.RawMessage
	timeOfDay   *string
	sortOrder   int
	archived    bool
	createdAt   *time.Time
	completions []string
}

type importNote struct {
	date    string
	content string
}

type importSavedFood struct {
	name       string
	emoji      *string
	amount     *int
	macros     map[string]*int
	useCount   int
	lastUsedAt *time.Time
	createdAt  *time.Time
}

type importWeightGoal struct {
	startWeight   float64
	startDate     string
	targetWeight  float64
	paceMode      string
	rateKgPerWeek *float64
	targetDate    *string
	activityLevel *string
	status        string
	achievedAt    *time.Time
	createdAt     *time.Time
}

// importSection is one of the version-2 lists. present says the file had the
// key; raw is how many elements it held, so "present and empty" (clear it) can
// be told apart from "present, every row unreadable" (leave it alone).
type importSection[T any] struct {
	present bool
	raw     int
	rows    []T
}

// replaces reports whether Import should swap the account's rows for this
// section's. A section whose every row was unreadable is not a request to
// delete the account's data.
func (s importSection[T]) replaces() bool {
	return s.present && (len(s.rows) > 0 || s.raw == 0)
}

// sectionList reads a top-level list. A key holding something other than a
// list is a file this server did not write, and the whole import is refused.
func sectionList(parsed map[string]any, key string, limit int) ([]any, bool, string) {
	raw, present := parsed[key]
	if !present || raw == nil {
		return nil, false, ""
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, false, fmt.Sprintf("Invalid import file: %q must be a list.", key)
	}
	if len(list) > limit {
		return nil, false, fmt.Sprintf("Import file has more than %d %s; nothing was imported.", limit, strings.ReplaceAll(key, "_", " "))
	}
	return list, true, ""
}

func (d *importData) skipOther(kind string, index int, date, reason string) {
	d.skippedOther++
	d.record(kind, index, date, reason)
}

func parseImportTodos(d *importData, list []any) []importTodo {
	var out []importTodo
	for i, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			d.skipOther("todo", i, "", "not_an_object")
			continue
		}
		nameRaw, _ := m["name"].(string)
		name := truncateRunes(strings.TrimSpace(nameRaw), maxTodoName)
		if name == "" {
			d.skipOther("todo", i, "", "invalid_name")
			continue
		}
		sched := service.ValidateSchedule(m["schedule"])
		if !sched.Ok {
			d.skipOther("todo", i, "", "invalid_schedule")
			continue
		}
		t := importTodo{name: name, schedule: sched.Schedule, createdAt: jsonTime(m["created_at"])}
		if tod, ok := m["time_of_day"].(string); ok {
			t.timeOfDay = service.ValidateTimeOfDay(tod)
		}
		if n, ok := jsonInt(m["sort_order"]); ok {
			t.sortOrder = n
		}
		if b, ok := m["archived"].(bool); ok {
			t.archived = b
		}
		if dates, ok := m["completions"].([]any); ok {
			seen := map[string]bool{}
			for _, dv := range dates {
				ds, _ := dv.(string)
				if isValidDate(ds) && !seen[ds] && len(t.completions) < maxImportRows {
					seen[ds] = true
					t.completions = append(t.completions, ds)
				}
			}
		}
		out = append(out, t)
	}
	return out
}

func parseImportNotes(d *importData, list []any) []importNote {
	var out []importNote
	for i, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			d.skipOther("note", i, "", "not_an_object")
			continue
		}
		date, _ := m["date"].(string)
		if !isValidDate(date) {
			d.skipOther("note", i, "", "invalid_date")
			continue
		}
		content, _ := m["content"].(string)
		content = truncateRunes(strings.TrimSpace(content), maxNoteLen)
		if content == "" {
			d.skipOther("note", i, date, "invalid_content")
			continue
		}
		out = append(out, importNote{date: date, content: content})
	}
	return out
}

// parseImportSavedFoods keeps the first saved food of each name, compared
// case-insensitively. saved_foods has a unique index on (user_id, lower(name)),
// and Import inserts with no ON CONFLICT, so a file carrying "Apple" and
// "apple" (or two names equal once trimmed and cut to MaxSavedFoodName) passed
// the dry run and then failed the real import with a 500 — found by
// FuzzParseImportData. strings.ToLower folds at least as much as the
// database's lower() does under the C and C.UTF-8 locales, so a name kept here
// cannot collide there.
func parseImportSavedFoods(d *importData, list []any) []importSavedFood {
	var out []importSavedFood
	seen := map[string]bool{}
	for i, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			d.skipOther("saved_food", i, "", "not_an_object")
			continue
		}
		nameRaw, _ := m["name"].(string)
		name := truncateUTF8(strings.TrimSpace(nameRaw), MaxSavedFoodName)
		if name == "" {
			d.skipOther("saved_food", i, "", "invalid_name")
			continue
		}
		key := strings.ToLower(name)
		if seen[key] {
			d.skipOther("saved_food", i, "", "duplicate_name")
			continue
		}
		seen[key] = true
		f := importSavedFood{name: name, macros: map[string]*int{},
			lastUsedAt: jsonTime(m["last_used_at"]), createdAt: jsonTime(m["created_at"])}
		if e, ok := m["emoji"].(string); ok {
			if e = truncateUTF8(strings.TrimSpace(e), MaxSavedFoodEmoji); e != "" {
				f.emoji = &e
			}
		}
		if n, ok := jsonInt(m["amount"]); ok && n >= -MaxEntryCalories && n <= MaxEntryCalories {
			f.amount = &n
		}
		for _, k := range service.MacroKeys {
			if n, ok := jsonInt(m[k+"_g"]); ok && n >= 0 && n <= MaxEntryMacro {
				f.macros[k] = &n
			}
		}
		if n, ok := jsonInt(m["use_count"]); ok && n >= 0 {
			f.useCount = n
		}
		out = append(out, f)
	}
	return out
}

// parseImportWeightGoals mirrors the weight_goals CHECK constraints, and keeps
// at most one active goal (the table allows only one), so a file that parses
// can never fail on write.
func parseImportWeightGoals(d *importData, list []any) []importWeightGoal {
	var out []importWeightGoal
	active := false
	// Rounded to the column's two decimals first, then checked, so the value
	// checked is the value written: 0.001 would round to 0 and fail the
	// table's > 0 CHECK, 9999.999 would overflow NUMERIC(6,2).
	weight := func(v any) (float64, bool) {
		f, ok := v.(float64)
		f = math.Round(f*100) / 100
		return f, ok && f > 0 && f < 10000
	}
	for i, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			d.skipOther("weight_goal", i, "", "not_an_object")
			continue
		}
		start, ok1 := weight(m["start_weight"])
		target, ok2 := weight(m["target_weight"])
		startDate, _ := m["start_date"].(string)
		pace, _ := m["pace_mode"].(string)
		status, _ := m["status"].(string)
		if status == "" {
			status = "active"
		}
		if !ok1 || !ok2 || !isValidDate(startDate) || (pace != "rate" && pace != "date") ||
			(status != "active" && status != "achieved" && status != "abandoned") {
			d.skipOther("weight_goal", i, "", "invalid_value")
			continue
		}
		if status == "active" {
			if active {
				d.skipOther("weight_goal", i, startDate, "duplicate_active")
				continue
			}
			active = true
		}
		g := importWeightGoal{startWeight: start, startDate: startDate, targetWeight: target,
			paceMode: pace, status: status, achievedAt: jsonTime(m["achieved_at"]), createdAt: jsonTime(m["created_at"])}
		if f, ok := m["rate_kg_per_week"].(float64); ok {
			if r := math.Round(f*100) / 100; r >= 0 && r < 100 {
				g.rateKgPerWeek = &r
			}
		}
		if td, ok := m["target_date"].(string); ok && isValidDate(td) {
			g.targetDate = &td
		}
		if al, ok := m["activity_level"].(string); ok && validActivityLevels[al] {
			g.activityLevel = &al
		}
		out = append(out, g)
	}
	return out
}

// containsNUL reports a NUL character anywhere in a decoded JSON value.
// Postgres refuses NUL in text, so such a file used to pass the dry run and
// then fail the real import with a 500 (DATA-25). Nothing the server exports
// can hold one, so the file is refused up front instead.
func containsNUL(v any) bool {
	switch x := v.(type) {
	case string:
		return strings.ContainsRune(x, 0)
	case map[string]any:
		for k, vv := range x {
			if strings.ContainsRune(k, 0) || containsNUL(vv) {
				return true
			}
		}
	case []any:
		for _, vv := range x {
			if containsNUL(vv) {
				return true
			}
		}
	}
	return false
}

// importFormatVersion reads the file's version. A file without one is the
// original format. Anything newer than this server knows is refused rather
// than half-imported.
func importFormatVersion(parsed map[string]any) (int, string) {
	raw, present := parsed["version"]
	if !present || raw == nil {
		return 1, ""
	}
	n, ok := jsonInt(raw)
	if !ok || n < 1 {
		return 0, "Invalid import file: unknown format version."
	}
	if n > exportFormatVersion {
		return 0, "This file was exported by a newer version of Schautrack and cannot be imported here."
	}
	return n, ""
}

// importTodaySections reads an export's user.today_sections. null restores the
// default order; a valid list keeps its order and the visibility of the
// sections it owns (todos and notes come from todos_enabled / notes_enabled);
// anything else leaves the setting alone, as for the other optional settings.
func importTodaySections(raw any) importOpt[[]byte] {
	if raw == nil {
		return optSet[[]byte](nil)
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return importOpt[[]byte]{}
	}
	var list []service.TodaySection
	if json.Unmarshal(b, &list) != nil || service.ValidateTodaySections(list) != nil {
		return importOpt[[]byte]{}
	}
	stored, err := service.StoredTodaySections(list)
	if err != nil {
		return importOpt[[]byte]{}
	}
	return optSet(&stored)
}
