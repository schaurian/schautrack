package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
)

// execBatch sends a pgx batch on the transaction and returns the first error
// encountered, draining the batch results before returning so the connection
// is safe to use (e.g. for rollback) afterwards.
func execBatch(ctx context.Context, tx pgx.Tx, batch *pgx.Batch) error {
	br := tx.SendBatch(ctx, batch)
	var firstErr error
	for i := 0; i < batch.Len(); i++ {
		if _, err := br.Exec(); err != nil {
			firstErr = err
			break
		}
	}
	if err := br.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// exportEntry, exportWeight and friends are the file's rows. Field names are
// the format: renaming one breaks every file already written.
type exportEntry struct {
	Date      string  `json:"date"`
	Amount    int     `json:"amount"`
	Name      *string `json:"name"`
	CreatedAt string  `json:"created_at,omitempty"`
	ProteinG  *int    `json:"protein_g,omitempty"`
	CarbsG    *int    `json:"carbs_g,omitempty"`
	FatG      *int    `json:"fat_g,omitempty"`
	FiberG    *int    `json:"fiber_g,omitempty"`
	SugarG    *int    `json:"sugar_g,omitempty"`
}

type exportWeight struct {
	Date   string  `json:"date"`
	Weight float64 `json:"weight"`
	// Omitted rather than exported as null, so an export from before body
	// fat existed and one from a user who never measures it look identical.
	BodyFat *float64 `json:"body_fat,omitempty"`
}

type exportTodo struct {
	Name        string          `json:"name"`
	Schedule    json.RawMessage `json:"schedule"`
	TimeOfDay   *string         `json:"time_of_day"`
	SortOrder   int             `json:"sort_order"`
	Archived    bool            `json:"archived"`
	CreatedAt   string          `json:"created_at,omitempty"`
	Completions []string        `json:"completions"`
}

type exportNote struct {
	Date    string `json:"date"`
	Content string `json:"content"`
}

type exportSavedFood struct {
	Name       string  `json:"name"`
	Emoji      *string `json:"emoji"`
	Amount     *int    `json:"amount"`
	ProteinG   *int    `json:"protein_g"`
	CarbsG     *int    `json:"carbs_g"`
	FatG       *int    `json:"fat_g"`
	FiberG     *int    `json:"fiber_g"`
	SugarG     *int    `json:"sugar_g"`
	UseCount   int     `json:"use_count"`
	LastUsedAt string  `json:"last_used_at,omitempty"`
	CreatedAt  string  `json:"created_at,omitempty"`
}

type exportWeightGoal struct {
	StartWeight   float64  `json:"start_weight"`
	StartDate     string   `json:"start_date"`
	TargetWeight  float64  `json:"target_weight"`
	PaceMode      string   `json:"pace_mode"`
	RateKgPerWeek *float64 `json:"rate_kg_per_week"`
	TargetDate    *string  `json:"target_date"`
	ActivityLevel *string  `json:"activity_level"`
	Status        string   `json:"status"`
	AchievedAt    string   `json:"achieved_at,omitempty"`
	CreatedAt     string   `json:"created_at,omitempty"`
}

type exportFile struct {
	Format      string             `json:"format"`
	Version     int                `json:"version"`
	ExportedAt  string             `json:"exported_at"`
	User        map[string]any     `json:"user"`
	Weights     []exportWeight     `json:"weights"`
	Entries     []exportEntry      `json:"entries"`
	Todos       []exportTodo       `json:"todos"`
	Notes       []exportNote       `json:"notes"`
	SavedFoods  []exportSavedFood  `json:"saved_foods"`
	WeightGoals []exportWeightGoal `json:"weight_goals"`
}

// errExportTooLarge means the account holds more than one import file can.
var errExportTooLarge = errors.New("export exceeds the import limits")

// exportStamp writes a timestamp with its full precision. RFC3339 without
// fractions put same-second entries in an arbitrary order after a round-trip
// (DATA-32).
func exportStamp(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// exportRows runs a query and scans each row, refusing more than limit (the
// same limit Import applies to that list): a file Import would have to cut is
// not a backup.
func exportRows(ctx context.Context, pool *pgxpool.Pool, limit int, sql string, userID int, scan func(pgx.Rows) error) error {
	rows, err := pool.Query(ctx, sql, userID)
	if err != nil {
		return err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		if n++; n > limit {
			return errExportTooLarge
		}
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// buildExport reads everything the user owns that the import can restore.
// Credentials (password, 2FA, passkeys, API tokens, the personal AI key) and
// account links are deliberately not part of it: a backup file must not be a
// way to take over or re-link an account.
func buildExport(ctx context.Context, pool *pgxpool.Pool, user *model.User, now time.Time) (*exportFile, error) {
	mu := service.ParseMacroUser(user.MacrosEnabled, user.MacroGoals, user.DailyGoal, user.GoalThreshold)

	// GetTimezone drops a stored name the server cannot load, so a bad
	// value reads as the UTC actually in force (and a Settings save fixes it).
	tz := user.GetTimezone()
	if tz == "" {
		tz = "UTC"
	}
	var macrosEnabled, macroGoals map[string]any
	_ = json.Unmarshal(user.MacrosEnabled, &macrosEnabled)
	_ = json.Unmarshal(user.MacroGoals, &macroGoals)
	if macrosEnabled == nil {
		macrosEnabled = map[string]any{}
	}
	if macroGoals == nil {
		macroGoals = map[string]any{}
	}

	f := &exportFile{
		Format: exportFormatName, Version: exportFormatVersion,
		ExportedAt: now.UTC().Format(time.RFC3339),
		User: map[string]any{
			"email": user.Email, "daily_goal": service.GetCalorieGoal(mu),
			"macros_enabled": macrosEnabled, "macro_goals": macroGoals,
			"goal_threshold": user.GoalThreshold,
			"weight_unit":    user.WeightUnit, "timezone": tz, "timezone_manual": user.TimezoneManual,
			"language": user.Language, "week_start": user.WeekStart,
			"today_sections": todaySectionsOf(user),
			"todos_enabled":  user.TodosEnabled, "notes_enabled": user.NotesEnabled,
			"body_fat_enabled": user.BodyFatEnabled,
			"height_cm":        user.HeightCm, "birth_year": user.BirthYear,
			"sex": user.Sex, "activity_level": user.ActivityLevel,
		},
		Weights: []exportWeight{}, Entries: []exportEntry{}, Todos: []exportTodo{},
		Notes: []exportNote{}, SavedFoods: []exportSavedFood{}, WeightGoals: []exportWeightGoal{},
	}

	// Oldest first, in insertion order, so Import recreates the rows in the
	// order they were made (ids, and with them same-timestamp ordering).
	if err := exportRows(ctx, pool, maxImportRows,
		`SELECT entry_date::text, amount, entry_name, created_at, protein_g, carbs_g, fat_g, fiber_g, sugar_g
		 FROM calorie_entries WHERE user_id = $1 ORDER BY entry_date, id`, user.ID,
		func(rows pgx.Rows) error {
			var e exportEntry
			var createdAt *time.Time
			if err := rows.Scan(&e.Date, &e.Amount, &e.Name, &createdAt, &e.ProteinG, &e.CarbsG, &e.FatG, &e.FiberG, &e.SugarG); err != nil {
				return err
			}
			e.CreatedAt = exportStamp(createdAt)
			f.Entries = append(f.Entries, e)
			return nil
		}); err != nil {
		return nil, err
	}

	if err := exportRows(ctx, pool, maxImportRows,
		`SELECT entry_date::text, weight::float8, body_fat::float8 FROM weight_entries WHERE user_id = $1 ORDER BY entry_date`, user.ID,
		func(rows pgx.Rows) error {
			var w exportWeight
			if err := rows.Scan(&w.Date, &w.Weight, &w.BodyFat); err != nil {
				return err
			}
			f.Weights = append(f.Weights, w)
			return nil
		}); err != nil {
		return nil, err
	}

	// Archived todos are included: their completions are the history of past
	// days.
	if err := exportRows(ctx, pool, maxImportSmallRows,
		`SELECT t.name, t.schedule, t.time_of_day, COALESCE(t.sort_order, 0), COALESCE(t.archived, FALSE), t.created_at,
		        COALESCE((SELECT array_agg(c.completion_date::text ORDER BY c.completion_date)
		                  FROM todo_completions c WHERE c.todo_id = t.id), '{}')
		 FROM todos t WHERE t.user_id = $1 ORDER BY t.id`, user.ID,
		func(rows pgx.Rows) error {
			var t exportTodo
			var createdAt *time.Time
			if err := rows.Scan(&t.Name, &t.Schedule, &t.TimeOfDay, &t.SortOrder, &t.Archived, &createdAt, &t.Completions); err != nil {
				return err
			}
			if len(t.Completions) > maxImportRows {
				return errExportTooLarge
			}
			t.CreatedAt = exportStamp(createdAt)
			f.Todos = append(f.Todos, t)
			return nil
		}); err != nil {
		return nil, err
	}

	if err := exportRows(ctx, pool, maxImportRows,
		`SELECT note_date::text, content FROM daily_notes WHERE user_id = $1 AND content <> '' ORDER BY note_date`, user.ID,
		func(rows pgx.Rows) error {
			var n exportNote
			if err := rows.Scan(&n.Date, &n.Content); err != nil {
				return err
			}
			f.Notes = append(f.Notes, n)
			return nil
		}); err != nil {
		return nil, err
	}

	if err := exportRows(ctx, pool, maxImportSmallRows,
		`SELECT name, emoji, amount, protein_g, carbs_g, fat_g, fiber_g, sugar_g, use_count, last_used_at, created_at
		 FROM saved_foods WHERE user_id = $1 ORDER BY id`, user.ID,
		func(rows pgx.Rows) error {
			var s exportSavedFood
			var lastUsed, createdAt *time.Time
			if err := rows.Scan(&s.Name, &s.Emoji, &s.Amount, &s.ProteinG, &s.CarbsG, &s.FatG, &s.FiberG, &s.SugarG, &s.UseCount, &lastUsed, &createdAt); err != nil {
				return err
			}
			s.LastUsedAt, s.CreatedAt = exportStamp(lastUsed), exportStamp(createdAt)
			f.SavedFoods = append(f.SavedFoods, s)
			return nil
		}); err != nil {
		return nil, err
	}

	if err := exportRows(ctx, pool, maxImportRows,
		`SELECT start_weight::float8, start_date::text, target_weight::float8, pace_mode, rate_kg_per_week::float8,
		        target_date::text, activity_level, status, achieved_at, created_at
		 FROM weight_goals WHERE user_id = $1 ORDER BY id`, user.ID,
		func(rows pgx.Rows) error {
			var g exportWeightGoal
			var achieved, createdAt *time.Time
			if err := rows.Scan(&g.StartWeight, &g.StartDate, &g.TargetWeight, &g.PaceMode, &g.RateKgPerWeek,
				&g.TargetDate, &g.ActivityLevel, &g.Status, &achieved, &createdAt); err != nil {
				return err
			}
			g.AchievedAt, g.CreatedAt = exportStamp(achieved), exportStamp(createdAt)
			f.WeightGoals = append(f.WeightGoals, g)
			return nil
		}); err != nil {
		return nil, err
	}
	return f, nil
}

// Export handles POST /settings/export.
// Returns the user's full data set as a JSON download. Authorization is via
// the step-up middleware on the route — the caller has already proven
// identity. POST (not GET) so CSRF protection applies and the client can
// retry through the step-up modal interceptor.
//
// The file is built in memory before anything is sent, so a failure is an
// error status rather than a truncated download, and so its size can be held
// to what Import accepts: whatever this writes, Import reads back whole.
func (h *EntriesHandler) Export(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)

	f, err := buildExport(r.Context(), h.Pool, user, time.Now())
	if errors.Is(err, errExportTooLarge) {
		ErrorJSON(w, http.StatusRequestEntityTooLarge,
			"This account has more rows in one list than one backup file can restore.")
		return
	}
	if err != nil {
		slog.Error("export failed", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Export failed")
		return
	}
	body, err := json.Marshal(f)
	if err != nil {
		slog.Error("export marshal failed", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Export failed")
		return
	}
	if len(body) > MaxImportBytes {
		ErrorJSON(w, http.StatusRequestEntityTooLarge,
			fmt.Sprintf("This account's data is larger than one backup file can restore (%d MB).", MaxImportBytes>>20))
		return
	}

	filename := exportFilename(time.Now(), getUserTimezone(r, user))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Write(body)
}

// importTimezoneValid reports whether an import file's user.timezone, when
// present and non-empty, is a zone time.LoadLocation accepts. A non-string
// value is invalid too: it is ignored today, but a file that has one is not
// one this server wrote.
func importTimezoneValid(parsed map[string]any) bool {
	userObj, ok := parsed["user"].(map[string]any)
	if !ok {
		return true
	}
	raw, present := userObj["timezone"]
	if !present || raw == nil {
		return true
	}
	tz, ok := raw.(string)
	if !ok {
		return false
	}
	return tz == "" || service.ValidTimezone(tz)
}

// importTimezone returns the import file's user.timezone, trimmed, or "" when
// it is absent, empty or not a string. Validity is checked up front by
// importTimezoneValid; this only decides whether there is a zone to write.
func importTimezone(userObj map[string]any) string {
	tz, _ := userObj["timezone"].(string)
	return strings.TrimSpace(tz)
}

// exportFilename names an export after the user's calendar day. The server's
// own date (UTC in the container) named an Auckland user's morning export after
// yesterday and a Los Angeles user's evening export after tomorrow.
func exportFilename(now time.Time, tz string) string {
	return fmt.Sprintf("schautrack-export-%s.json", service.FormatDateInTz(now, tz))
}

// importEntry is a single calorie entry that survived import validation and is
// ready to be inserted into calorie_entries.
type importEntry struct {
	date      string
	amount    int
	name      *string
	createdAt *time.Time
	macros    map[string]*int
}

// importWeight is a single weight entry that survived import validation.
type importWeight struct {
	date    string
	weight  float64
	bodyFat *float64
}

// importData is the fully validated payload extracted from an import file:
// only rows/settings safe to write survive here. It is produced by
// parseImportData with no database, request, or user access so the
// destructive-import parse phase can be unit tested in isolation.
type importData struct {
	entries         []importEntry
	weights         []importWeight
	goalCandidate   *float64
	hasUserSettings bool

	// version is the file's format version (1 when it has none).
	version int
	// rejected, when set, is why the whole file is refused. It is decided in
	// the parse phase so the dry run and the real import give the same answer,
	// and it is always decided before anything is written.
	rejected string
	// entriesPresent/weightsPresent and their raw counts let a version-2 file
	// clear a list by carrying it empty; a version-1 file never did.
	entriesPresent, weightsPresent bool
	entriesRaw, weightsRaw         int

	settings    importSettings
	todos       importSection[importTodo]
	notes       importSection[importNote]
	savedFoods  importSection[importSavedFood]
	weightGoals importSection[importWeightGoal]
	// skippedOther counts dropped rows of the version-2 lists.
	skippedOther int
	// skippedEntries and skippedWeights count the rows that were present in
	// the file but did not survive validation. Import reports the total so a partial import stops
	// being indistinguishable from a complete one — a row with an amount the
	// server could not parse used to just vanish, and the response still said
	// the import succeeded (#351).
	skippedEntries int
	skippedWeights int

	// skipped names the dropped rows: which one, and why. The counts above
	// say a partial import happened; this says what to fix (#409). With a
	// 500-row export and seven bad amounts, "7 rows" is enough to know
	// something is wrong and not enough to do anything about it — and the
	// import DELETEs the user's existing entries first, so there is no second
	// chance to diff against the original.
	//
	// Capped at maxReportedSkips so a hostile file cannot turn a 10,000-row
	// rejection into a 10,000-element response; the skipped counters remain
	// the true totals.
	skipped []skippedRow
}

// maxReportedSkips bounds the per-row detail. Fifty is well past the point
// where a human is reading individual rows and still small enough that the
// response stays a response.
const maxReportedSkips = 50

// skippedRow is one dropped import row. Reason is a stable code rather than
// prose so a client can group or translate it; the wire shape is documented on
// the ImportResult schema.
type skippedRow struct {
	// Kind is "entry", "weight", "todo", "note", "saved_food" or
	// "weight_goal" — each array is indexed separately, so an index alone
	// would be ambiguous.
	Kind string `json:"kind"`
	// Index is the row's position in its array in the uploaded file, so the
	// user can go straight to it.
	Index int `json:"index"`
	// Date is the row's date when it had a readable one. Absent when the date
	// itself is why the row was dropped.
	Date string `json:"date,omitempty"`
	// Reason is one of: not_an_object, invalid_date, invalid_amount,
	// invalid_weight, invalid_name, invalid_schedule, invalid_content,
	// invalid_value, duplicate_active, duplicate_name.
	Reason string `json:"reason"`
}

// record appends a skip, up to the cap. Callers still bump the counters, so
// the totals stay accurate past it.
func (d *importData) record(kind string, index int, date, reason string) {
	if len(d.skipped) >= maxReportedSkips {
		return
	}
	d.skipped = append(d.skipped, skippedRow{Kind: kind, Index: index, Date: date, Reason: reason})
}

// replacesEntries reports whether Import swaps the account's entries for the
// file's. A list whose every row was unreadable never does; an empty list does
// only in a version-2 file, which always carries every list.
func (d importData) replacesEntries() bool {
	return len(d.entries) > 0 || (d.version >= 2 && d.entriesPresent && d.entriesRaw == 0)
}

func (d importData) replacesWeights() bool {
	return len(d.weights) > 0 || (d.version >= 2 && d.weightsPresent && d.weightsRaw == 0)
}

// isEmpty reports whether the import carries nothing worth writing. Import
// returns 400 — and, critically, performs no destructive DELETE — when this is
// true, so a garbage or all-invalid file can never wipe the user's data.
func (d importData) isEmpty() bool {
	return !d.replacesEntries() && !d.replacesWeights() && !d.hasUserSettings &&
		!d.todos.replaces() && !d.notes.replaces() && !d.savedFoods.replaces() && !d.weightGoals.replaces()
}

// dropSettings makes the import leave the account's settings alone. The
// body-fat opt-in a version-1 file's readings switch on is kept: without it
// the restored readings would be hidden.
func (d *importData) dropSettings() {
	d.settings = importSettings{}
	d.hasUserSettings = false
}

// skippedTotal is every dropped row, across all lists.
func (d importData) skippedTotal() int {
	return d.skippedEntries + d.skippedWeights + d.skippedOther
}

// parseImportData validates and extracts the importable payload from an
// already-JSON-decoded import file. It is a pure function (no DB, no request,
// no user) so the validation that guards the destructive import — the loop
// that rejects bad dates, unparseable or oversized amounts, malformed
// timestamps and out-of-range macros — can be table-tested directly. Invalid
// rows are skipped rather than failing the import, but they are counted into
// the skipped totals so Import can say so. A list longer than maxImportRows,
// a NUL character or an unknown format version refuses the whole file
// (rejected): Export never writes such a file, and cutting it would delete
// the account's rows and restore only some.
func parseImportData(parsed map[string]any) importData {
	var rec importData
	version, reject := importFormatVersion(parsed)
	if reject == "" && containsNUL(parsed) {
		reject = "Invalid import file: it contains a NUL character."
	}
	if reject != "" {
		return importData{rejected: reject}
	}
	rec.version = version

	// Extract calorie goal from various formats
	var goalCandidate *float64
	userObj, _ := parsed["user"].(map[string]any)
	if userObj != nil {
		if mg, ok := userObj["macro_goals"].(map[string]any); ok {
			if v, ok := mg["calories"].(float64); ok {
				goalCandidate = &v
			}
		}
	}
	if goalCandidate == nil {
		if v, ok := parsed["daily_goal"].(float64); ok {
			goalCandidate = &v
		}
	}
	if goalCandidate == nil && userObj != nil {
		if v, ok := userObj["daily_goal"].(float64); ok {
			goalCandidate = &v
		}
	}

	// Parse entries
	//
	// rec collects the per-row detail as we go; the counters stay the source of
	// truth for the totals, because rec stops appending at maxReportedSkips.
	var toInsert []importEntry
	var skippedEntries int
	entries, entriesPresent, reject := sectionList(parsed, "entries", maxImportRows)
	if reject != "" {
		return importData{rejected: reject}
	}
	for i, e := range entries {
		entry, ok := e.(map[string]any)
		if !ok {
			skippedEntries++
			rec.record("entry", i, "", "not_an_object")
			continue
		}
		dateStr := ""
		if v, ok := entry["date"].(string); ok {
			dateStr = v
		} else if v, ok := entry["entry_date"].(string); ok {
			dateStr = v
		}
		if !isValidDate(dateStr) {
			// No date reported: the date is why this row was dropped, and
			// echoing an unparseable one back would suggest it was read.
			skippedEntries++
			rec.record("entry", i, "", "invalid_date")
			continue
		}
		macros := map[string]*int{}
		for _, key := range service.MacroKeys {
			field := key + "_g"
			if v, ok := entry[field]; ok {
				vStr := fmt.Sprintf("%v", v)
				if n, err := strconv.Atoi(vStr); err == nil && n >= 0 && n <= MaxEntryMacro {
					macros[key] = &n
				}
			}
		}
		// Zero is a real amount: the app stores 0 for a macro-only entry and
		// v1 accepts calories:0 outright, and Export writes both. Skipping
		// them lost those entries on every round-trip (DATA-2). An absent
		// amount still needs a macro, as on create.
		amount := 0
		if raw, present := entry["amount"]; present && raw != nil {
			amountResult := service.ParseAmount(fmt.Sprintf("%v", raw), MaxEntryCalories)
			if !amountResult.Ok {
				skippedEntries++
				rec.record("entry", i, dateStr, "invalid_amount")
				continue
			}
			amount = amountResult.Value
		} else if len(macros) == 0 {
			skippedEntries++
			rec.record("entry", i, dateStr, "invalid_amount")
			continue
		}
		var name *string
		if n, ok := entry["name"].(string); ok && n != "" {
			s := truncateUTF8(n, 120)
			name = &s
		} else if n, ok := entry["entry_name"].(string); ok && n != "" {
			s := truncateUTF8(n, 120)
			name = &s
		}
		toInsert = append(toInsert, importEntry{date: dateStr, amount: amount, name: name, createdAt: jsonTime(entry["created_at"]), macros: macros})
	}

	// Parse weight entries
	var weightToInsert []importWeight
	var skippedWeights int
	weights, weightsPresent, reject := sectionList(parsed, "weights", maxImportRows)
	if reject != "" {
		return importData{rejected: reject}
	}
	for i, w := range weights {
		wEntry, ok := w.(map[string]any)
		if !ok {
			skippedWeights++
			rec.record("weight", i, "", "not_an_object")
			continue
		}
		dateStr := ""
		if v, ok := wEntry["date"].(string); ok {
			dateStr = v
		} else if v, ok := wEntry["entry_date"].(string); ok {
			dateStr = v
		}
		if !isValidDate(dateStr) {
			skippedWeights++
			rec.record("weight", i, "", "invalid_date")
			continue
		}
		wr := service.ParseWeight(fmt.Sprintf("%v", wEntry["weight"]))
		if !wr.Ok {
			skippedWeights++
			rec.record("weight", i, dateStr, "invalid_weight")
			continue
		}
		// An unparseable body fat drops just that field — the weight is
		// still worth restoring, matching how a bad macro drops a macro
		// rather than the whole entry.
		var bodyFat *float64
		if raw, exists := wEntry["body_fat"]; exists && raw != nil {
			if pct, ok := service.ParseBodyFat(fmt.Sprintf("%v", raw)); ok {
				bodyFat = &pct
			}
		}
		weightToInsert = append(weightToInsert, importWeight{date: dateStr, weight: wr.Value, bodyFat: bodyFat})
	}

	// The version-2 lists. Absent means untouched, so a version-1 file
	// leaves todos, notes, saved foods and weight goals exactly as they are.
	if list, present, reject := sectionList(parsed, "todos", maxImportSmallRows); reject != "" {
		return importData{rejected: reject}
	} else if present {
		rec.todos = importSection[importTodo]{present: true, raw: len(list), rows: parseImportTodos(&rec, list)}
	}
	if list, present, reject := sectionList(parsed, "notes", maxImportRows); reject != "" {
		return importData{rejected: reject}
	} else if present {
		rec.notes = importSection[importNote]{present: true, raw: len(list), rows: parseImportNotes(&rec, list)}
	}
	if list, present, reject := sectionList(parsed, "saved_foods", maxImportSmallRows); reject != "" {
		return importData{rejected: reject}
	} else if present {
		rec.savedFoods = importSection[importSavedFood]{present: true, raw: len(list), rows: parseImportSavedFoods(&rec, list)}
	}
	if list, present, reject := sectionList(parsed, "weight_goals", maxImportRows); reject != "" {
		return importData{rejected: reject}
	} else if present {
		rec.weightGoals = importSection[importWeightGoal]{present: true, raw: len(list), rows: parseImportWeightGoals(&rec, list)}
	}

	settings := parseImportSettings(userObj, goalCandidate)

	rec.entries = toInsert
	rec.weights = weightToInsert
	rec.goalCandidate = goalCandidate
	// A legacy top-level daily_goal counts: it was parsed and then never
	// applied (DATA-1).
	rec.hasUserSettings = settings.any()
	rec.settings = settings
	rec.skippedEntries = skippedEntries
	rec.skippedWeights = skippedWeights
	rec.entriesPresent, rec.entriesRaw = entriesPresent, len(entries)
	rec.weightsPresent, rec.weightsRaw = weightsPresent, len(weights)
	return rec
}

// isTruthyFormValue reads a multipart flag. Accepts the spellings an HTML form
// and a scripted client each produce, rather than only Go's strconv set.
func isTruthyFormValue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// importSkippedPayload renders the per-row diagnostics.
//
// total is reported separately from the list because the list is capped: a
// file with 10,000 unreadable rows reports all 10,000 in `total` and the first
// maxReportedSkips in `rows`, so the number is never quietly wrong and the
// response never grows with a hostile file.
func importSkippedPayload(d importData) map[string]any {
	rows := d.skipped
	if rows == nil {
		rows = []skippedRow{}
	}
	return map[string]any{
		"total":    d.skippedTotal(),
		"reported": len(rows),
		"rows":     rows,
	}
}

// dryRunParts describes what an import writes. The dry run and the real
// import both use it, so the rehearsal and the performance describe the same
// file identically.
func dryRunParts(d importData) []string {
	var parts []string
	if d.replacesEntries() {
		parts = append(parts, fmt.Sprintf("%d entries", len(d.entries)))
	}
	if d.replacesWeights() {
		parts = append(parts, fmt.Sprintf("%d weight records", len(d.weights)))
	}
	if d.todos.replaces() {
		parts = append(parts, fmt.Sprintf("%d todos", len(d.todos.rows)))
	}
	if d.notes.replaces() {
		parts = append(parts, fmt.Sprintf("%d notes", len(d.notes.rows)))
	}
	if d.savedFoods.replaces() {
		parts = append(parts, fmt.Sprintf("%d saved foods", len(d.savedFoods.rows)))
	}
	if d.weightGoals.replaces() {
		parts = append(parts, fmt.Sprintf("%d weight goals", len(d.weightGoals.rows)))
	}
	if d.hasUserSettings {
		parts = append(parts, "user settings")
	}
	return parts
}

// importMessage renders the success text for a completed import.
//
// The skipped count is the point of it. parseImportData drops any row it
// cannot read — an unparseable amount, a bad date — and the response used to report an unqualified success, so a file whose
// amounts the server could not parse imported as "Imported 3 entries." with no
// hint that seven more rows were thrown away (#351). Saying how many were
// dropped costs nothing and turns silent data loss into something the user can
// act on.
//
// This stays inside the existing `message` string rather than adding a field
// to the response: Account.tsx renders `message` verbatim, so it reaches the
// user with no client, OpenAPI or i18n change. Per-row diagnostics (which rows,
// and why) would need a real response-shape change and are filed as #409.
func importMessage(parts []string, skipped int) string {
	msg := fmt.Sprintf("Imported %s.", strings.Join(parts, " and "))
	if skipped > 0 {
		unit := "rows"
		if skipped == 1 {
			unit = "row"
		}
		msg += fmt.Sprintf(" Skipped %d %s that could not be read.", skipped, unit)
	}
	return msg
}

// importOptions are the form fields that steer an import.
type importOptions struct {
	// dryRun parses and reports without writing.
	dryRun bool
	// skipSettings ("settings=skip") restores the file's data but leaves the
	// account's settings as they are. The SPA asks the user and always sends
	// one or the other; a caller that sends neither gets the settings
	// restored, as before (WEB-10).
	skipSettings bool
}

// readImportUpload streams the multipart body: the import_file part, held to
// MaxImportBytes, and the dry_run and settings fields (form fields, or the
// query string).
// It does not use ParseMultipartForm, which would spill a large file to a
// temp file on disk — the container's filesystem may be read-only — and keep
// a second copy of it besides. On failure it returns the status and message
// to answer with.
func readImportUpload(w http.ResponseWriter, r *http.Request) (raw []byte, opts importOptions, status int, msg string) {
	tooBig := func() ([]byte, importOptions, int, string) {
		return nil, opts, http.StatusRequestEntityTooLarge, fmt.Sprintf("The file is larger than %d MB.", MaxImportBytes>>20)
	}
	tooSlow := func() ([]byte, importOptions, int, string) {
		return nil, opts, http.StatusRequestTimeout, UploadTimeoutMessage
	}
	// The route is exempt from the global body limit (see main.go); this is
	// the limit that applies.
	r.Body = http.MaxBytesReader(w, r.Body, MaxImportBytes+importBodySlack)
	opts.dryRun = isTruthyFormValue(r.URL.Query().Get("dry_run"))
	opts.skipSettings = r.URL.Query().Get("settings") == "skip"
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, opts, http.StatusBadRequest, "No file uploaded."
	}
	haveFile := false
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				return tooBig()
			}
			if isReadTimeout(err) {
				return tooSlow()
			}
			return nil, opts, http.StatusBadRequest, "No file uploaded."
		}
		switch part.FormName() {
		case "import_file":
			if haveFile {
				continue
			}
			// One byte past the limit, so an oversized file is refused as
			// such instead of being cut and reported as invalid JSON.
			raw, err = io.ReadAll(io.LimitReader(part, MaxImportBytes+1))
			if err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					return tooBig()
				}
				if isReadTimeout(err) {
					return tooSlow()
				}
				return nil, opts, http.StatusBadRequest, "Could not read file."
			}
			if len(raw) > MaxImportBytes {
				return tooBig()
			}
			haveFile = true
		case "dry_run":
			v, _ := io.ReadAll(io.LimitReader(part, 16))
			opts.dryRun = opts.dryRun || isTruthyFormValue(string(v))
		case "settings":
			v, _ := io.ReadAll(io.LimitReader(part, 16))
			opts.skipSettings = opts.skipSettings || strings.TrimSpace(string(v)) == "skip"
		}
		_ = part.Close()
	}
	if !haveFile {
		return nil, opts, http.StatusBadRequest, "No file uploaded."
	}
	return raw, opts, 0, ""
}

// Import handles POST /settings/import
//
// Everything happens in one transaction, after the whole file has been parsed
// and validated: a file is either restored whole or not at all, and the
// account's rows are only deleted inside the transaction that writes their
// replacements.
func (h *EntriesHandler) Import(w http.ResponseWriter, r *http.Request) {
	// The route's longer read and write deadlines (a file near the size limit
	// outlasts the server's 15 s ReadTimeout on a slow connection) are set by
	// middleware.UploadDeadline in main.go, ahead of everything that could
	// read the body.
	raw, opts, status, msg := readImportUpload(w, r)
	if status != 0 {
		ErrorJSON(w, status, msg)
		return
	}

	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid JSON file.")
		return
	}

	// Validate and extract the importable payload before touching the
	// database. The emptiness guard below must run before any DELETE so a
	// garbage file can never wipe the user's existing data.
	// A timezone the server cannot load would be stored as-is and then
	// silently count every day in UTC. Refuse the file before the destructive
	// part rather than restore the data under the wrong day boundaries.
	if !importTimezoneValid(parsed) {
		ErrorJSON(w, http.StatusBadRequest, "Invalid timezone in import file.")
		return
	}

	data := parseImportData(parsed)
	if opts.skipSettings {
		data.dropSettings()
	}
	if data.rejected != "" {
		ErrorJSON(w, http.StatusBadRequest, data.rejected)
		return
	}
	if data.isEmpty() {
		ErrorJSON(w, http.StatusBadRequest, "No valid entries found in import file.")
		return
	}

	// Dry run: report exactly what a real import would do, and write nothing
	// (#409).
	//
	// Deliberately placed after isEmpty and the rejections: a file with
	// nothing importable is a 400 whether or not this is a rehearsal, and
	// answering "nothing would be written" with 200 would read as success.
	if opts.dryRun {
		JSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"dry_run": true,
			"message": importMessage(dryRunParts(data), data.skippedTotal()) + " Nothing was written.",
			"skipped": importSkippedPayload(data),
		})
		return
	}

	user := middleware.GetCurrentUser(r)

	tx, err := h.Pool.Begin(r.Context())
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Import failed.")
		return
	}
	defer tx.Rollback(r.Context())

	if err := writeImport(r.Context(), tx, user.ID, data); err != nil {
		slog.Error("import failed", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Import failed.")
		return
	}

	if err := tx.Commit(r.Context()); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Import failed — the file may contain invalid data.")
		return
	}

	JSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"dry_run": false,
		"message": importMessage(dryRunParts(data), data.skippedTotal()),
		"skipped": importSkippedPayload(data),
	})
}

// writeImport applies a parsed file inside the caller's transaction. Each list
// the file replaces is deleted and rewritten; everything else is left alone.
func writeImport(ctx context.Context, tx pgx.Tx, userID int, data importData) error {
	if err := writeImportSettings(ctx, tx, userID, data.settings); err != nil {
		return err
	}

	if data.replacesEntries() {
		batch := &pgx.Batch{}
		batch.Queue("DELETE FROM calorie_entries WHERE user_id = $1", userID)
		// A version-1 file lists entries newest first; inserting those in
		// reverse recreates them in the order they were made, as a version-2
		// file (oldest first) already is.
		order := data.entries
		if data.version < 2 {
			order = make([]importEntry, len(data.entries))
			for i, e := range data.entries {
				order[len(data.entries)-1-i] = e
			}
		}
		for _, entry := range order {
			cols := "user_id, entry_date, amount, entry_name"
			vals := "$1, $2, $3, $4"
			args := []any{userID, entry.date, entry.amount, entry.name}
			idx := 5
			if entry.createdAt != nil {
				cols += ", created_at"
				vals += fmt.Sprintf(", $%d", idx)
				args = append(args, *entry.createdAt)
				idx++
			}
			for _, key := range service.MacroKeys {
				if v, ok := entry.macros[key]; ok {
					cols += ", " + key + "_g"
					vals += fmt.Sprintf(", $%d", idx)
					args = append(args, v)
					idx++
				}
			}
			batch.Queue(fmt.Sprintf("INSERT INTO calorie_entries (%s) VALUES (%s)", cols, vals), args...)
		}
		if err := execBatch(ctx, tx, batch); err != nil {
			return err
		}
	}

	// This inlines the upsert statement from service.UpsertWeightEntry
	// (minus the unused RETURNING clause) because a batch queues raw SQL.
	if data.replacesWeights() {
		batch := &pgx.Batch{}
		batch.Queue("DELETE FROM weight_entries WHERE user_id = $1", userID)
		importedBodyFat := false
		for _, we := range data.weights {
			batch.Queue(`
				INSERT INTO weight_entries (user_id, entry_date, weight, body_fat)
				VALUES ($1, $2, $3, $4)
				ON CONFLICT (user_id, entry_date)
					DO UPDATE SET weight = EXCLUDED.weight, body_fat = EXCLUDED.body_fat, updated_at = NOW()`,
				userID, we.date, we.weight, we.bodyFat)
			importedBodyFat = importedBodyFat || we.bodyFat != nil
		}
		// Turn the opt-in on when the file carries body fat but not the
		// preference itself (a version-1 file), so the restored readings are
		// visible instead of sitting behind a preference the user never set.
		if importedBodyFat && data.settings.bodyFatEnabled == nil {
			batch.Queue("UPDATE users SET body_fat_enabled = TRUE WHERE id = $1", userID)
		}
		if err := execBatch(ctx, tx, batch); err != nil {
			return err
		}
	}

	if data.todos.replaces() {
		// Completions cascade with their todo.
		if _, err := tx.Exec(ctx, "DELETE FROM todos WHERE user_id = $1", userID); err != nil {
			return err
		}
		ids := make([]int, len(data.todos.rows))
		batch := &pgx.Batch{}
		for i, t := range data.todos.rows {
			batch.Queue(`INSERT INTO todos (user_id, name, schedule, time_of_day, sort_order, archived, created_at)
				VALUES ($1, $2, $3, $4, $5, $6, COALESCE($7, NOW())) RETURNING id`,
				userID, t.name, t.schedule, t.timeOfDay, t.sortOrder, t.archived, t.createdAt).
				QueryRow(func(row pgx.Row) error { return row.Scan(&ids[i]) })
		}
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			return err
		}
		completions := &pgx.Batch{}
		for i, t := range data.todos.rows {
			if len(t.completions) == 0 {
				continue
			}
			completions.Queue(`INSERT INTO todo_completions (todo_id, user_id, completion_date)
				SELECT $1, $2, d::date FROM unnest($3::text[]) AS d`, ids[i], userID, t.completions)
		}
		if err := execBatch(ctx, tx, completions); err != nil {
			return err
		}
	}

	if data.notes.replaces() {
		batch := &pgx.Batch{}
		batch.Queue("DELETE FROM daily_notes WHERE user_id = $1", userID)
		for _, n := range data.notes.rows {
			batch.Queue(`INSERT INTO daily_notes (user_id, note_date, content) VALUES ($1, $2, $3)
				ON CONFLICT (user_id, note_date) DO UPDATE SET content = EXCLUDED.content, updated_at = NOW()`,
				userID, n.date, n.content)
		}
		if err := execBatch(ctx, tx, batch); err != nil {
			return err
		}
	}

	if data.savedFoods.replaces() {
		batch := &pgx.Batch{}
		batch.Queue("DELETE FROM saved_foods WHERE user_id = $1", userID)
		for _, f := range data.savedFoods.rows {
			batch.Queue(`INSERT INTO saved_foods
				(user_id, name, emoji, amount, protein_g, carbs_g, fat_g, fiber_g, sugar_g, use_count, last_used_at, created_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, COALESCE($12, NOW()))`,
				userID, f.name, f.emoji, f.amount, f.macros["protein"], f.macros["carbs"], f.macros["fat"],
				f.macros["fiber"], f.macros["sugar"], f.useCount, f.lastUsedAt, f.createdAt)
		}
		if err := execBatch(ctx, tx, batch); err != nil {
			return err
		}
	}

	if data.weightGoals.replaces() {
		batch := &pgx.Batch{}
		batch.Queue("DELETE FROM weight_goals WHERE user_id = $1", userID)
		for _, g := range data.weightGoals.rows {
			// The pool's DATE codec takes a string, not a *string.
			var targetDate any
			if g.targetDate != nil {
				targetDate = *g.targetDate
			}
			batch.Queue(`INSERT INTO weight_goals
				(user_id, start_weight, start_date, target_weight, pace_mode, rate_kg_per_week, target_date,
				 activity_level, status, achieved_at, created_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, COALESCE($11, NOW()))`,
				userID, g.startWeight, g.startDate, g.targetWeight, g.paceMode, g.rateKgPerWeek, targetDate,
				g.activityLevel, g.status, g.achievedAt, g.createdAt)
		}
		if err := execBatch(ctx, tx, batch); err != nil {
			return err
		}
	}
	return nil
}

// writeImportSettings writes each setting the file carries, and only those.
// The JSON columns are never written as JSON null: COALESCE does not see a
// JSON null, so every later jsonb_set on it failed and PATCH /api/v1/me
// answered 500 (DATA-1).
func writeImportSettings(ctx context.Context, tx pgx.Tx, userID int, s importSettings) error {
	var sets []string
	var args []any
	set := func(expr string, v any) {
		args = append(args, v)
		sets = append(sets, fmt.Sprintf(expr, len(args)))
	}
	if s.macrosEnabled != nil {
		b, _ := json.Marshal(s.macrosEnabled)
		set("macros_enabled = $%d::jsonb", b)
	}
	if s.macroGoals != nil {
		b, _ := json.Marshal(s.macroGoals)
		set("macro_goals = $%d::jsonb", b)
	} else if s.calorieGoal != nil {
		set("macro_goals = jsonb_set(CASE WHEN jsonb_typeof(macro_goals) = 'object' THEN macro_goals ELSE '{}'::jsonb END, '{calories}', to_jsonb($%d::int))", *s.calorieGoal)
	}
	if s.macroGoals != nil || s.calorieGoal != nil {
		// The calorie goal lives in macro_goals; the legacy column would
		// otherwise shadow nothing but confuse readers that still fall back
		// to it.
		sets = append(sets, "daily_goal = NULL")
	}
	if s.goalThreshold != nil {
		set("goal_threshold = $%d", *s.goalThreshold)
	}
	if s.weightUnit != "" {
		set("weight_unit = $%d", s.weightUnit)
	}
	if s.timezone != "" {
		set("timezone = $%d", s.timezone)
		// A version-1 file has no timezone_manual; storing its zone pinned
		// it, as before. A version-2 file restores the flag (DATA-31).
		manual := true
		if s.timezoneManual != nil {
			manual = *s.timezoneManual
		}
		set("timezone_manual = $%d", manual)
	}
	if s.language.set {
		set("language = $%d", s.language.v)
	}
	if s.weekStart.set {
		set("week_start = $%d", s.weekStart.v)
	}
	if s.todaySections.set {
		set("today_sections = $%d", s.todaySections.v)
	}
	if s.todosEnabled != nil {
		set("todos_enabled = $%d", *s.todosEnabled)
	}
	if s.notesEnabled != nil {
		set("notes_enabled = $%d", *s.notesEnabled)
	}
	if s.bodyFatEnabled != nil {
		set("body_fat_enabled = $%d", *s.bodyFatEnabled)
	}
	if s.heightCm.set {
		set("height_cm = $%d", s.heightCm.v)
	}
	if s.birthYear.set {
		set("birth_year = $%d", s.birthYear.v)
	}
	if s.sex.set {
		set("sex = $%d", s.sex.v)
	}
	if s.activityLevel.set {
		set("activity_level = $%d", s.activityLevel.v)
	}
	if len(sets) == 0 {
		return nil
	}
	args = append(args, userID)
	_, err := tx.Exec(ctx, fmt.Sprintf("UPDATE users SET %s WHERE id = $%d", strings.Join(sets, ", "), len(args)), args...)
	return err
}
