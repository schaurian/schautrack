package handler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
)

const (
	MaxHistoryDays   = 180
	DefaultRangeDays = 14
	MaxEntryCalories = 9999
	MaxEntryMacro    = 999
	// MaxEntryNameBytes bounds entry_name. Enforced in bytes rather than
	// runes because that is what the column is sized in.
	MaxEntryNameBytes = 120
)

var dateRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// amountDecision is how an entry request's raw `amount` field was interpreted.
type amountDecision struct {
	Value int
	// HasCalorieEntry is false when the request carries no calorie component
	// at all — either the field was absent, or it parsed to zero.
	HasCalorieEntry bool
	// Reject means the field was present and unparseable: answer 400.
	Reject bool
	// RejectMsg is the 400's message: a range message only when the value
	// parsed and is out of range, otherwise InvalidNumberFormatMsg.
	RejectMsg string
}

// InvalidNumberFormatMsg answers an amount that is not a number or expression
// at all ("abc", or "12,5" — a comma is only a thousands separator). It used
// to share the range message, which told the caller to fix a bound they had
// not exceeded.
const InvalidNumberFormatMsg = "Invalid number format"

// amountRejectMsg is the 400 message for a failed ParseAmount.
func amountRejectMsg(res service.ParseAmountResult) string {
	if res.OutOfRange {
		return fmt.Sprintf("Calories must be between -%d and %d", MaxEntryCalories, MaxEntryCalories)
	}
	return InvalidNumberFormatMsg
}

// classifyAmount interprets the raw `amount` field of an entry request.
//
// rawAmount comes from optionalString, so an absent or null JSON key arrives
// here as the empty string — never the "<nil>" sentinel the old
// fmt.Sprintf("%v", …) coercion produced. A JSON number >= 1e6 still arrives in
// scientific notation ("1e+06"), which ParseAmount rejects on syntax. That
// rejection is the right answer, because any such value is far past
// MaxEntryCalories, but it is worth knowing the 400 is not a range check.
//
// The decision this function records (issue #304): a successful parse whose
// value is zero is NOT an error, even when the input was not literally "0".
//
//   - Zero is the established "no calorie component" sentinel across this
//     handler and UpdateEntry, which special-cases the string "0" to write
//     amount = 0. Making CreateEntry 400 on a zero while UpdateEntry stores
//     one would be incoherent.
//   - After ParseAmount learned to reject hex literals, every remaining
//     Ok/zero result comes from arithmetic the user actually wrote — "0",
//     "0.0", "10-10", "0*5". Those are honest zeros, and a weight-only or
//     macro-only entry submitted with a zeroed calorie box is a real flow.
//   - Separating "meant zero" from "accidentally became zero" needs a
//     heuristic over the input text, and that heuristic is exactly the kind
//     of thing that silently changes what the app accepts. The fix for
//     "0x10" belongs in the parser, where the artefact is created, and that
//     is where it now lives.
func classifyAmount(rawAmount string, maxAbs int) amountDecision {
	res := service.ParseAmount(rawAmount, maxAbs)
	d := amountDecision{
		Value:           res.Value,
		HasCalorieEntry: res.Ok && res.Value != 0,
		Reject:          !res.Ok && rawAmount != "",
	}
	if d.Reject {
		d.RejectMsg = amountRejectMsg(res)
	}
	return d
}

type dailyStat struct {
	Date          string `json:"date"`
	Total         int    `json:"total"`
	Status        string `json:"status"`
	OverThreshold bool   `json:"overThreshold"`
	// Reason names the metric that decided an amber or red dot. The dot takes
	// the worst status across calories and every macro while the ring shows
	// calories only, so without it a red dot under an amber ring is a mystery.
	Reason *dotReason `json:"reason,omitempty"`

	// Goals is every goal the account sets, calories first and then the
	// macros in service.MacroKeys order, each with the day's total and its
	// own verdict: the Timeline draws one ring per goal. A day with nothing
	// logged lists them all with total 0 and status "zero". Goals are
	// nutrition data: a linked account's days are only built when it shares
	// nutrition, and only its enabled macros take part.
	Goals []dayGoal `json:"goals"`

	// decider is the metric behind Reason, with its exact total and goal.
	// Never serialised: the dashboard sends only the percentage (see
	// dotReason). GET /api/v1/days reports the numbers, because there the
	// caller already receives the day's totals and the goal they were judged
	// against.
	decider *dotCandidate
}

// dayGoal is one goal on one day. Status is the metric's own dot status
// (zero|pending|under|over|over_threshold), judged as the day's dot is.
type dayGoal struct {
	Metric string `json:"metric"` // "calories" or a macro key
	Total  int    `json:"total"`
	Goal   int    `json:"goal"`
	Mode   string `json:"mode"` // "limit" or "target"
	Status string `json:"status"`
}

// dotReason is what the client shows: which metric, and how far off in
// percent. The exact total and goal are deliberately not sent — the dots
// travel to linked accounts too, and the percentage is all the UI needs.
type dotReason struct {
	Metric    string `json:"metric"`    // "calories" or a macro key
	Mode      string `json:"mode"`      // "limit" or "target"
	Pct       int    `json:"pct"`       // distance from the goal, rounded, at least 1
	Direction string `json:"direction"` // "over" or "under"
}

// dotCandidate is one metric's day total against its goal, compared while
// picking the reason and then reduced to a dotReason.
type dotCandidate struct {
	Metric      string
	Total, Goal int
	Mode        string
}

func (c dotCandidate) reason() *dotReason {
	diff := c.Total - c.Goal
	dir := "over"
	if diff < 0 {
		diff, dir = -diff, "under"
	}
	// Round half up in integers; a coloured dot is always a real miss, so
	// never report 0%.
	pct := (diff*200 + c.Goal) / (2 * c.Goal)
	if pct < 1 {
		pct = 1
	}
	return &dotReason{Metric: c.Metric, Mode: c.Mode, Pct: pct, Direction: dir}
}

// worseReason reports whether candidate (with dot status cs) explains the day
// better than the current pick: a worse status wins, and on a tie the larger
// relative distance from the goal does.
func worseReason(cs string, c dotCandidate, bs string, b *dotCandidate) bool {
	if b == nil || service.DotStatusRank[cs] != service.DotStatusRank[bs] {
		return b == nil || service.DotStatusRank[cs] > service.DotStatusRank[bs]
	}
	dev := func(r dotCandidate) int64 {
		d := int64(r.Total - r.Goal)
		if d < 0 {
			d = -d
		}
		return d
	}
	// |c.Total-c.Goal|/c.Goal > |b.Total-b.Goal|/b.Goal, cross-multiplied.
	return dev(c)*int64(b.Goal) > dev(*b)*int64(c.Goal)
}

func getUserTimezone(r *http.Request, user interface{ GetTimezone() string }) string {
	if tz := user.GetTimezone(); tz != "" {
		return tz
	}
	if tz := middleware.GetClientTimezone(r); tz != "" {
		return tz
	}
	return "UTC"
}

func sanitizeDateRange(startStr, endStr string, fallbackDays int, userTz string) (string, string) {
	todayStr := service.FormatDateInTz(time.Now(), userTz)
	endDate := todayStr
	if endStr != "" && isValidDate(strings.TrimSpace(endStr)) {
		e := strings.TrimSpace(endStr)
		if e <= todayStr {
			endDate = e
		}
	}

	fallbackStart := service.SubtractDaysUTC(endDate, fallbackDays-1)
	startDate := fallbackStart
	if startStr != "" && isValidDate(strings.TrimSpace(startStr)) {
		startDate = strings.TrimSpace(startStr)
	}
	if startDate > endDate {
		startDate = endDate
	}
	maxLookback := service.SubtractDaysUTC(endDate, MaxHistoryDays-1)
	if startDate < maxLookback {
		startDate = maxLookback
	}
	return startDate, endDate
}

func getTotalsByDate(r *http.Request, pool *pgxpool.Pool, userID int, oldest, newest string) (map[string]int, error) {
	rows, err := pool.Query(r.Context(),
		"SELECT entry_date, SUM(amount) AS total FROM calorie_entries WHERE user_id = $1 AND entry_date BETWEEN $2 AND $3 GROUP BY entry_date",
		userID, oldest, newest)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]int{}
	for rows.Next() {
		var date string
		var total int
		if err := rows.Scan(&date, &total); err != nil {
			continue
		}
		result[date] = total
	}
	// A mid-iteration error would otherwise silently yield partial totals
	// that callers present as complete data.
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// getTotalsAndMacrosByDate scans the calorie_entries range a single time and
// returns both the per-day calorie totals and the per-day macro totals. It
// replaces two separate range scans (a calorie and a macro SUM per date)
// on the Dashboard and /overview. The macro map is always populated; callers with
// no macros enabled simply ignore it. The results are byte-for-byte identical to
// the two-query version (SUM(amount) and the COALESCE'd macro SUMs, grouped by
// entry_date over the same user_id/date range).
func getTotalsAndMacrosByDate(ctx context.Context, pool *pgxpool.Pool, userID int, oldest, newest string) (map[string]int, map[string]map[string]int, error) {
	totals, macros, _, err := getDayRollup(ctx, pool, userID, oldest, newest)
	return totals, macros, err
}

// getDayRollup is getTotalsAndMacrosByDate plus the number of entries per day,
// from the same single grouped scan. GET /api/v1/days reports the count.
func getDayRollup(ctx context.Context, pool *pgxpool.Pool, userID int, oldest, newest string) (map[string]int, map[string]map[string]int, map[string]int, error) {
	all, err := getDayRollups(ctx, pool, []int{userID}, oldest, newest)
	if err != nil {
		return nil, nil, nil, err
	}
	d := all[userID]
	return d.totals, d.macros, d.counts, nil
}

// dayRollup is one account's per-day sums over a date range, keyed by date.
type dayRollup struct {
	totals map[string]int
	macros map[string]map[string]int
	counts map[string]int
}

// getDayRollups is getDayRollup for several accounts in one grouped scan. The
// dashboard draws a day strip for each linked friend; one query per friend
// made the request cost 1 + friends queries (up to MaxLinks) and as many pool
// connections at once. Every requested account gets an entry, with empty
// (non-nil) maps when it has no entries in the range.
func getDayRollups(ctx context.Context, pool *pgxpool.Pool, userIDs []int, oldest, newest string) (map[int]dayRollup, error) {
	out := make(map[int]dayRollup, len(userIDs))
	for _, id := range userIDs {
		out[id] = dayRollup{totals: map[string]int{}, macros: map[string]map[string]int{}, counts: map[string]int{}}
	}
	if len(userIDs) == 0 {
		return out, nil
	}
	rows, err := pool.Query(ctx, `
		SELECT user_id, entry_date,
			COUNT(*)::int AS entry_count,
			SUM(amount) AS total,
			COALESCE(SUM(protein_g), 0) AS protein,
			COALESCE(SUM(carbs_g), 0) AS carbs,
			COALESCE(SUM(fat_g), 0) AS fat,
			COALESCE(SUM(fiber_g), 0) AS fiber,
			COALESCE(SUM(sugar_g), 0) AS sugar
		FROM calorie_entries
		WHERE user_id = ANY($1) AND entry_date BETWEEN $2 AND $3
		GROUP BY user_id, entry_date`, userIDs, oldest, newest)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var userID int
		var date string
		var count, total, protein, carbs, fat, fiber, sugar int
		if err := rows.Scan(&userID, &date, &count, &total, &protein, &carbs, &fat, &fiber, &sugar); err != nil {
			continue
		}
		d, ok := out[userID]
		if !ok {
			continue
		}
		d.totals[date] = total
		d.counts[date] = count
		d.macros[date] = map[string]int{
			"protein": protein, "carbs": carbs, "fat": fat, "fiber": fiber, "sugar": sugar,
		}
	}
	// Propagate mid-iteration errors instead of returning partial totals.
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// buildDailyStats rates each day. today is the account's own current date (in
// its timezone): that day is still running, so a goal whose outcome is open
// there is "pending", not a verdict (service.ComputeDayStatus).
func buildDailyStats(dayOptions []string, totalsByDate map[string]int, dailyGoal *int, enabledMacros []string, macroGoals map[string]int, macroModes map[string]string, macroTotalsByDate map[string]map[string]int, threshold int, today string) []dailyStat {
	stats := make([]dailyStat, 0, len(dayOptions))
	for _, dateStr := range dayOptions {
		total := totalsByDate[dateStr]
		_, hasEntries := totalsByDate[dateStr]
		// Only a day BEFORE today is over: a future day (pre-logged, or a
		// viewer whose zone is behind) is as open as today is. An empty today
		// (unknown) keeps judging every day.
		dayOver := today == "" || dateStr < today
		var statuses []string
		var pick *dotCandidate
		reasonStatus := ""
		consider := func(dot string, c dotCandidate) {
			if worseReason(dot, c, reasonStatus, pick) {
				pick, reasonStatus = &c, dot
			}
		}

		goals := []dayGoal{}

		if dailyGoal != nil {
			calMode := "limit"
			if m, ok := macroModes["calories"]; ok {
				calMode = m
			}
			if !hasEntries {
				statuses = append(statuses, "zero")
				if *dailyGoal > 0 {
					goals = append(goals, dayGoal{Metric: "calories", Goal: *dailyGoal, Mode: calMode, Status: "zero"})
				}
			} else {
				cs := service.ComputeDayStatus(total, dailyGoal, calMode, threshold, dayOver)
				dot := service.ComputeDotStatus(cs.StatusClass)
				statuses = append(statuses, dot)
				if *dailyGoal > 0 {
					consider(dot, dotCandidate{Metric: "calories", Total: total, Goal: *dailyGoal, Mode: calMode})
					goals = append(goals, dayGoal{Metric: "calories", Total: total, Goal: *dailyGoal, Mode: calMode, Status: dot})
				}
			}
		}

		if macroTotalsByDate != nil && len(enabledMacros) > 0 {
			dayMacros := macroTotalsByDate[dateStr]
			for _, key := range enabledMacros {
				goal, ok := macroGoals[key]
				if !ok || goal == 0 {
					continue
				}
				mode := macroModes[key]
				if mode == "" {
					mode = "limit"
				}
				if !hasEntries {
					goals = append(goals, dayGoal{Metric: key, Goal: goal, Mode: mode, Status: "zero"})
					continue
				}
				macroTotal := 0
				if dayMacros != nil {
					macroTotal = dayMacros[key]
				}
				ms := service.ComputeDayStatus(macroTotal, &goal, mode, threshold, dayOver)
				dot := service.ComputeDotStatus(ms.StatusClass)
				statuses = append(statuses, dot)
				consider(dot, dotCandidate{Metric: key, Total: macroTotal, Goal: goal, Mode: mode})
				goals = append(goals, dayGoal{Metric: key, Total: macroTotal, Goal: goal, Mode: mode, Status: dot})
			}
		}

		status := "none"
		if len(statuses) > 0 {
			status = service.WorstDotStatus(statuses)
		}

		// Only amber and red dots need explaining; green, empty and goalless
		// days say everything in their status label.
		var reason *dotReason
		var decider *dotCandidate
		if pick != nil && (status == "over" || status == "over_threshold") {
			reason = pick.reason()
			decider = pick
		}

		stats = append(stats, dailyStat{
			Date: dateStr, Total: total, Status: status,
			OverThreshold: status == "over_threshold",
			Reason:        reason,
			Goals:         goals,
			decider:       decider,
		})
	}
	return stats
}

func getEntriesForDate(r *http.Request, pool *pgxpool.Pool, userID int, dateStr string, enabledMacros []string, tz string) []map[string]any {
	rows, err := pool.Query(r.Context(),
		"SELECT id, entry_date, amount, entry_name, created_at, protein_g, carbs_g, fat_g, fiber_g, sugar_g FROM calorie_entries WHERE user_id = $1 AND entry_date = $2 ORDER BY created_at DESC",
		userID, dateStr)
	if err != nil {
		slog.Error("failed to fetch entries", "error", err)
		return []map[string]any{}
	}
	defer rows.Close()

	var result []map[string]any
	for rows.Next() {
		var id int
		var entryDate string
		var amount int
		var entryName *string
		var createdAt time.Time
		var proteinG, carbsG, fatG, fiberG, sugarG *int
		if err := rows.Scan(&id, &entryDate, &amount, &entryName, &createdAt, &proteinG, &carbsG, &fatG, &fiberG, &sugarG); err != nil {
			continue
		}
		macros := buildMacroMap(enabledMacros, proteinG, carbsG, fatG, fiberG, sugarG)
		entry := map[string]any{
			"id": id, "date": entryDate, "amount": amount,
			"time": service.FormatTimeInTz(createdAt, tz),
			"name": entryName, "macros": macros,
		}
		result = append(result, entry)
	}
	if result == nil {
		result = []map[string]any{}
	}
	return result
}

func buildMacroMap(enabledMacros []string, proteinG, carbsG, fatG, fiberG, sugarG *int) map[string]any {
	if len(enabledMacros) == 0 {
		return nil
	}
	macros := map[string]any{}
	macroVals := map[string]*int{
		"protein": proteinG, "carbs": carbsG, "fat": fatG, "fiber": fiberG, "sugar": sugarG,
	}
	for _, key := range enabledMacros {
		macros[key] = macroVals[key]
	}
	if len(macros) == 0 {
		return nil
	}
	return macros
}

// optionalString reads key out of a JSON body that was decoded into a
// map[string]any and reports the three states a field can be in: absent
// (present=false), explicitly null (present=true, value=nil), or present with
// a value (present=true, value non-nil).
//
// It is the map[string]any counterpart of Optional[T] (v1_common.go), which
// the v1 PATCH handlers use to make the same distinction from a typed struct.
// The legacy SPA surface decodes into a bare map, so the distinction has to be
// recovered from the map itself: a missing key is absent, and a key holding a
// nil interface value is an explicit JSON null.
//
// Checking that interface for nil BEFORE coercing is the whole point. The call
// sites used to do it the other way around — fmt.Sprintf("%v", v) first — which
// renders a JSON null as the literal string "<nil>". Some of them then compared
// against that "<nil>" sentinel to detect a null, and one (the entry-name path
// in UpdateEntry) did not, so POST /entries/:id/update with {"name": null}
// renamed the entry to the four characters <nil> instead of clearing it. The
// sentinel was never sound either way: a user who legitimately types <nil> as
// an entry name is indistinguishable from a null once the type is thrown away.
//
// The returned value is whitespace-trimmed. Non-string JSON values (numbers,
// booleans, objects, arrays) are still rendered with %v, matching what this
// loosely-typed surface has always accepted from clients that send numbers as
// numbers on one screen and as strings on another.
func optionalString(body map[string]any, key string) (value *string, present bool) {
	raw, present := body[key]
	if !present || raw == nil {
		return nil, present
	}
	s := strings.TrimSpace(fmt.Sprintf("%v", raw))
	return &s, true
}

// optionalEntryName layers the entry-name rules on top of optionalString: cap
// the value at MaxEntryNameBytes on a UTF-8 rune boundary, then collapse an
// empty result to nil so the column is cleared rather than storing "".
//
// The three states map onto the column as:
//
//	present=false             -> key absent; leave the stored name alone
//	present=true, value=nil   -> clear the name (explicit null, "", or blanks)
//	present=true, value!=nil  -> set the name
func optionalEntryName(body map[string]any, key string) (value *string, present bool) {
	raw, present := optionalString(body, key)
	if !present || raw == nil {
		return nil, present
	}
	return nilString(truncateUTF8(*raw, MaxEntryNameBytes)), true
}

// buildEntryUpdates turns a decoded POST /entries/:id/update body into the SET
// fragments and bind values of the UPDATE statement, using $1..$n in the order
// the fragments are returned.
//
// It is deliberately pure — no request, no pool — so the absent/null/present
// semantics of every field can be asserted without a database. Needing one is
// exactly why the "<nil>" entry-name bug shipped untested.
//
// The third return value is a client-facing message, empty on success; a
// non-empty message always means 400. This mirrors parseSavedFoodPayload, the
// same-shaped validator on the saved-foods handler.
func buildEntryUpdates(body map[string]any) ([]string, []any, string) {
	var updates []string
	var values []any
	idx := 1

	if name, present := optionalEntryName(body, "name"); present {
		updates = append(updates, fmt.Sprintf("entry_name = $%d", idx))
		values = append(values, name)
		idx++
	}

	// Under auto-calc UpdateEntry decides after the UPDATE whether a supplied
	// amount stands: kept on an entry without protein, carbs or fat, refused
	// on one with them.
	if raw, present := optionalString(body, "amount"); present {
		amount := 0
		if raw != nil && *raw != "" && *raw != "0" {
			result := service.ParseAmount(*raw, MaxEntryCalories)
			if !result.Ok {
				return nil, nil, amountRejectMsg(result)
			}
			amount = result.Value
		}
		updates = append(updates, fmt.Sprintf("amount = $%d", idx))
		values = append(values, amount)
		idx++
	}

	for _, key := range service.MacroKeys {
		fieldName := key + "_g"
		raw, present := optionalString(body, fieldName)
		if !present {
			continue
		}
		// A cleared macro becomes NULL, not 0 — the column is nullable and
		// "no reading" is not the same as "zero grams". A literal "0" clears
		// too: this surface has always read an entered zero as "remove it",
		// which is what the SPA relies on (EntryList sends null for "0").
		//
		// The zero test is on the parsed number, not the text: "00", "+0" and
		// "-0" are zero too, and used to store 0 grams where "0" cleared the
		// macro — the same typed value, two results (FuzzBuildEntryUpdates).
		var value any
		if raw != nil && *raw != "" {
			n, err := strconv.Atoi(*raw)
			if err != nil || n < 0 || n > MaxEntryMacro {
				return nil, nil, fmt.Sprintf("Macro values must be between 0 and %d", MaxEntryMacro)
			}
			if n != 0 {
				value = n
			}
		}
		updates = append(updates, fmt.Sprintf("%s = $%d", fieldName, idx))
		values = append(values, value)
		idx++
	}

	return updates, values, ""
}

func nilString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func nilInt(n int) any {
	if n == 0 {
		return nil
	}
	return n
}

func intAbs(x int) int {
	return int(math.Abs(float64(x)))
}

// energyMacros are an entry's protein, carbs and fat in grams (NULL as 0):
// the macros auto-calc derives calories from.
type energyMacros struct{ protein, carbs, fat int }

func energyMacrosOf(protein, carbs, fat *int) energyMacros {
	return energyMacros{intOrZero(protein), intOrZero(carbs), intOrZero(fat)}
}

func (m energyMacros) any() bool { return m.protein+m.carbs+m.fat > 0 }

// lockEntryEnergyMacros locks the caller's entry row for the rest of tx and
// returns its protein, carbs and fat as they are before the edit. A missing
// row reads as none; the UPDATE that follows answers the 404.
func lockEntryEnergyMacros(ctx context.Context, tx pgx.Tx, id, userID int) (energyMacros, error) {
	var m energyMacros
	err := tx.QueryRow(ctx, `
		SELECT COALESCE(protein_g, 0), COALESCE(carbs_g, 0), COALESCE(fat_g, 0)
		FROM calorie_entries WHERE id = $1 AND user_id = $2 FOR UPDATE`, id, userID).Scan(&m.protein, &m.carbs, &m.fat)
	if errors.Is(err, pgx.ErrNoRows) {
		return energyMacros{}, nil
	}
	return m, err
}

// autoCalcAmount is the calorie value an auto-calc account's entry must hold
// after an edit, and whether it must be written. before is the entry's
// protein, carbs and fat before the edit; protein, carbs and fat are after.
//
// Only an edit that changes protein, carbs or fat recomputes. A rename, a
// note, a fiber or sugar change leaves the stored calories alone: they may
// differ from 4/4/9 on purpose (Undo restores the calories a deleted entry
// had, an entry may predate auto-calc or come from a barcode), and an edit
// that did not touch what they are derived from has no grounds to replace
// them.
//
// When an edit changes them, calories follow protein, carbs and fat while any
// of them is set. When it clears the last of them the derived calories go
// with them (0): keeping the old value would leave a number nothing on the
// entry explains. The entry then has no protein, carbs or fat, so its
// calories can be set by hand again — in that same edit or a later one; the
// caller skips this write when the edit supplied calories.
func autoCalcAmount(before energyMacros, protein, carbs, fat *int) (int, bool) {
	if energyMacrosOf(protein, carbs, fat) == before {
		return 0, false
	}
	if computed := service.ComputeCaloriesFromMacros(intOrZero(protein), intOrZero(carbs), intOrZero(fat)); computed != nil {
		return *computed, true
	}
	if before.any() {
		return 0, true
	}
	return 0, false
}

// hasEnergyMacros reports whether an entry carries protein, carbs or fat —
// the macros auto-calc derives calories from. It is the condition under which
// an auto-calc account's calories are computed rather than taken as given.
func hasEnergyMacros(protein, carbs, fat *int) bool {
	return service.ComputeCaloriesFromMacros(intOrZero(protein), intOrZero(carbs), intOrZero(fat)) != nil
}

// userAutoCalc reports whether the account computes entry calories from
// protein, carbs and fat.
func userAutoCalc(user *model.User) bool {
	return service.IsAutoCalcCalories(service.ParseMacroUser(user.MacrosEnabled, user.MacroGoals, user.DailyGoal, user.GoalThreshold))
}

func intOrZero(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// linkViewLabel is the name a linked account is shown under on the dashboard:
// the label the viewer gave the link, else the email's local part. A full
// address is long, reads as account plumbing and clips mid-character in the
// person picker and the entries header; the saved-food owner chip
// (savedFoodOwnerLabel) already falls back the same way. Settings → Sharing
// still lists the full email, where it identifies the link.
func linkViewLabel(email string, label *string) string {
	if label != nil && strings.TrimSpace(*label) != "" {
		return *label
	}
	if at := strings.IndexByte(email, '@'); at > 0 {
		return email[:at]
	}
	return email
}
