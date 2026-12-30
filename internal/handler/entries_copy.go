package handler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"schautrack/internal/apierr"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
)

// Copying entries ("log it again") and the recent-foods list behind it.
//
// Both surfaces — the session routes the web app uses and /api/v1 — call the
// same two functions below, so a copy made in the browser and one made by the
// app or a script cannot differ.
//
// Copies only ever come from the caller's OWN entries. A linked friend's day
// is readable, but not copyable: what the caller sees of it has the macros the
// friend does not share masked out, so a copy would either silently drop them
// or (copied from the database) hand the caller values the friend chose to
// hide; and the friend's calories follow the friend's auto-calc setting, not
// the caller's. Saved foods a friend shares are the deliberate path for that.

// maxCopyEntries caps one copy: a whole day, or one selection. A real day has
// a few dozen entries at most; the cap keeps one request's transaction small.
const maxCopyEntries = 100

// recentFoodsWindowDays is how far back the recent-foods list looks, counting
// today: today and the 29 days before it.
const recentFoodsWindowDays = 30

// recentFoodsDefaultLimit and recentFoodsMaxLimit bound the list's length.
const (
	recentFoodsDefaultLimit = 20
	recentFoodsMaxLimit     = 50
)

// copySource names what to copy: a set of entry ids, or every entry of one
// day. Exactly one of the two is set.
type copySource struct {
	IDs  []int
	Date string
}

var (
	// errCopyNotFound: an id is not one of the caller's entries. Nothing is
	// copied — a selection is copied whole or not at all.
	errCopyNotFound = errors.New("copy: entry not found")
	// errCopyNothing: the source day has no entries.
	errCopyNothing = errors.New("copy: nothing to copy")
	// errCopyTooMany: the source day has more entries than one copy takes.
	errCopyTooMany = errors.New("copy: too many entries")
	// errCopyOutOfRange: under auto-calc, the calories computed from an
	// entry's macros exceed the per-entry maximum.
	errCopyOutOfRange = errors.New("copy: computed calories out of range")
)

// validateCopySource checks the shape of a copy request: exactly one source,
// a real date, and a bounded list of positive ids an int4 column can hold
// (duplicates collapse, so selecting an entry twice copies it once). The upper
// bound is model.MaxID for the reason model.ParseID gives: a larger id is not
// a row that does not exist but a driver encoding error, which would surface
// as a 500 instead of a refused request. It returns the cleaned source and
// a message for the caller when the request is malformed.
func validateCopySource(ids []int, sourceDate *string) (copySource, string, string) {
	hasIDs := len(ids) > 0
	hasDate := sourceDate != nil && strings.TrimSpace(*sourceDate) != ""
	switch {
	case hasIDs && hasDate:
		return copySource{}, "entry_ids", "Send entry_ids or source_date, not both."
	case !hasIDs && !hasDate:
		return copySource{}, "entry_ids", "Send entry_ids or source_date."
	case hasDate:
		d := strings.TrimSpace(*sourceDate)
		if !isValidDate(d) {
			return copySource{}, "source_date", "The source date is not a valid calendar date."
		}
		return copySource{Date: d}, "", ""
	}
	clean := make([]int, 0, len(ids))
	for _, id := range ids {
		if id <= 0 || id > model.MaxID {
			return copySource{}, "entry_ids", "Entry ids must be positive integers."
		}
		if !slices.Contains(clean, id) {
			clean = append(clean, id)
		}
	}
	if len(clean) > maxCopyEntries {
		return copySource{}, "entry_ids", fmt.Sprintf("At most %d entries can be copied at once.", maxCopyEntries)
	}
	return copySource{IDs: clean}, "", ""
}

// copyEntries copies the source entries of userID to target inside tx and
// returns the new rows, in the source's logged order.
//
// Each copy keeps the source's name, calories and all five macro columns —
// read from the database, so a macro the account has since hidden is carried
// along rather than lost. The calories follow the rules of a NEW entry (the
// same as tracking a saved food, buildTrackedEntry): when the account computes
// calories from macros and the entry has protein, carbs or fat, the computed
// value replaces the stored one; otherwise the stored calories are kept. Only
// Undo's restore keeps a stored value against auto-calc, because it puts back
// the same entry; a copy is a new one.
//
// The copies are logged now, a microsecond apart in source order, so the day
// lists them in the order they were eaten.
func copyEntries(ctx context.Context, tx pgx.Tx, userID int, src copySource, target string, autoCalc bool, now time.Time, tz string) ([]v1Entry, error) {
	const cols = `entry_name, amount, protein_g, carbs_g, fat_g, fiber_g, sugar_g`
	var rows pgx.Rows
	var err error
	if src.Date != "" {
		// One more than the cap, to tell "exactly the cap" from "over it".
		rows, err = tx.Query(ctx, `SELECT `+cols+` FROM calorie_entries
			WHERE user_id = $1 AND entry_date = $2 ORDER BY created_at, id LIMIT $3`,
			userID, src.Date, maxCopyEntries+1)
	} else {
		rows, err = tx.Query(ctx, `SELECT `+cols+` FROM calorie_entries
			WHERE user_id = $1 AND id = ANY($2) ORDER BY created_at, id`,
			userID, src.IDs)
	}
	if err != nil {
		return nil, err
	}
	type sourceRow struct {
		name                              *string
		amount                            int
		protein, carbs, fat, fiber, sugar *int
	}
	var source []sourceRow
	for rows.Next() {
		var s sourceRow
		if err := rows.Scan(&s.name, &s.amount, &s.protein, &s.carbs, &s.fat, &s.fiber, &s.sugar); err != nil {
			rows.Close()
			return nil, err
		}
		source = append(source, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	switch {
	case src.Date == "" && len(source) != len(src.IDs):
		return nil, errCopyNotFound
	case len(source) == 0:
		return nil, errCopyNothing
	case len(source) > maxCopyEntries:
		return nil, errCopyTooMany
	}

	out := make([]v1Entry, 0, len(source))
	for i, s := range source {
		name := ""
		if s.name != nil {
			name = *s.name
		}
		amount := s.amount
		te, _, ok := buildTrackedEntry(name, nil, &amount, s.protein, s.carbs, s.fat, s.fiber, s.sugar, 1, autoCalc)
		if !ok {
			return nil, errCopyOutOfRange
		}
		e, err := scanEntry(tx.QueryRow(ctx, `
			INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name, created_at, protein_g, carbs_g, fat_g, fiber_g, sugar_g)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING `+entrySelect,
			userID, target, te.amount, nilString(te.name), now.Add(time.Duration(i)*time.Microsecond),
			te.protein, te.carbs, te.fat, te.fiber, te.sugar), tz)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, nil
}

// v1RecentFood is one line of the recent-foods list: a distinct entry (same
// name, calories and macros) logged in the last 30 days.
type v1RecentFood struct {
	// EntryID is the most recently logged entry with these values. Logging the
	// food again is copying it: POST /entries/copy with entry_ids [EntryID].
	EntryID  int      `json:"entry_id"`
	Name     string   `json:"name"`
	Calories int      `json:"calories"`
	Macros   v1Macros `json:"macros"`
	// Count is how many times it was logged in the window.
	Count int `json:"count"`
	// LastDate is the latest day it was logged on.
	LastDate string `json:"last_date"`
}

// recentFoods lists the caller's distinct named entries of the last 30 days
// (today included), most often logged first and, among equals, most recently
// logged first. Entries without a name are left out: "350 kcal" is not a food
// anyone picks from a list.
//
// It reads one account's rows for a 30-day range, which the
// calorie_entries_user_date_totals_idx (user_id, entry_date) index answers directly;
// the grouping is over at most a few hundred rows.
func recentFoods(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, userID int, today string, limit int) ([]v1RecentFood, error) {
	rows, err := q.Query(ctx, `
		SELECT (array_agg(id ORDER BY created_at DESC, id DESC))[1],
		       entry_name, amount, protein_g, carbs_g, fat_g, fiber_g, sugar_g,
		       COUNT(*), MAX(entry_date)
		FROM calorie_entries
		WHERE user_id = $1
		  AND entry_date > $2::date - $3::int AND entry_date <= $2::date
		  AND btrim(entry_name) <> ''
		GROUP BY entry_name, amount, protein_g, carbs_g, fat_g, fiber_g, sugar_g
		ORDER BY COUNT(*) DESC, MAX(created_at) DESC
		LIMIT $4`, userID, today, recentFoodsWindowDays, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []v1RecentFood{}
	for rows.Next() {
		var f v1RecentFood
		if err := rows.Scan(&f.EntryID, &f.Name, &f.Calories,
			&f.Macros.ProteinG, &f.Macros.CarbsG, &f.Macros.FatG, &f.Macros.FiberG, &f.Macros.SugarG,
			&f.Count, &f.LastDate); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// --- session surface --------------------------------------------------------

type copyEntriesBody struct {
	EntryIDs   []int   `json:"entry_ids"`
	SourceDate *string `json:"source_date"`
	// TargetDate defaults to today in the account's time zone.
	TargetDate *string `json:"target_date"`
}

// CopyEntries handles POST /entries/copy: copy some of the caller's entries,
// or a whole day of them, to another day (today by default), atomically.
func (h *EntriesHandler) CopyEntries(w http.ResponseWriter, r *http.Request) {
	var body copyEntriesBody
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}
	src, _, msg := validateCopySource(body.EntryIDs, body.SourceDate)
	if msg != "" {
		ErrorJSON(w, http.StatusBadRequest, msg)
		return
	}
	user := middleware.GetCurrentUser(r)
	tz := getUserTimezone(r, user)
	target := service.FormatDateInTz(time.Now(), tz)
	if body.TargetDate != nil && strings.TrimSpace(*body.TargetDate) != "" {
		target = strings.TrimSpace(*body.TargetDate)
		if !isValidDate(target) {
			ErrorJSON(w, http.StatusBadRequest, "Invalid date")
			return
		}
	}

	tx, err := h.Pool.Begin(r.Context())
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to copy entries")
		return
	}
	defer tx.Rollback(r.Context())
	copies, err := copyEntries(r.Context(), tx, user.ID, src, target, userAutoCalc(user), time.Now(), tz)
	if err == nil {
		err = tx.Commit(r.Context())
	}
	switch {
	case errors.Is(err, errCopyNotFound):
		ErrorJSON(w, http.StatusNotFound, "Entry not found")
		return
	case errors.Is(err, errCopyNothing):
		ErrorJSON(w, http.StatusBadRequest, "No entries to copy")
		return
	case errors.Is(err, errCopyTooMany):
		ErrorJSON(w, http.StatusBadRequest, fmt.Sprintf("At most %d entries can be copied at once.", maxCopyEntries))
		return
	case errors.Is(err, errCopyOutOfRange):
		ErrorJSON(w, http.StatusBadRequest, fmt.Sprintf("Calories computed from macros exceed the maximum of %d", MaxEntryCalories))
		return
	case err != nil:
		slog.Error("copy entries", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to copy entries")
		return
	}

	ids := make([]int, len(copies))
	for i, c := range copies {
		ids[i] = c.ID
	}
	h.Broker.BroadcastEntryChange(user.ID)
	OkJSON(w, map[string]any{"date": target, "ids": ids})
}

// RecentFoods handles GET /entries/recent: the caller's own recent foods.
func (h *EntriesHandler) RecentFoods(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	today := service.FormatDateInTz(time.Now(), getUserTimezone(r, user))
	foods, err := recentFoods(r.Context(), h.Pool, user.ID, today, recentFoodsDefaultLimit)
	if err != nil {
		slog.Error("recent foods", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to load recent foods")
		return
	}
	JSON(w, http.StatusOK, map[string]any{"ok": true, "recent": foods})
}

// --- /api/v1 ----------------------------------------------------------------

type v1CopyInput struct {
	EntryIDs   []int   `json:"entry_ids"`
	SourceDate *string `json:"source_date"`
	// Date is the day the copies are logged on, as on POST /entries.
	Date *string `json:"date"`
}

// CopyEntriesV1 handles POST /api/v1/entries/copy. Wrapped in withIdempotency:
// a retried copy would otherwise log the whole selection twice.
func (h *V1Handler) CopyEntriesV1(w http.ResponseWriter, r *http.Request) {
	var in v1CopyInput
	if prob := decodeV1(w, r, &in); prob != nil {
		apierr.Write(w, r, prob)
		return
	}
	src, field, msg := validateCopySource(in.EntryIDs, in.SourceDate)
	if msg != "" {
		apierr.Write(w, r, apierr.Unprocessable(msg, apierr.InvalidParam{Name: field, Reason: msg}))
		return
	}
	target := v1Today(r)
	if in.Date != nil {
		if !isValidDate(*in.Date) {
			apierr.Write(w, r, apierr.Unprocessable("The date is not a valid calendar date.",
				apierr.InvalidParam{Name: "date", Reason: "must be YYYY-MM-DD"}))
			return
		}
		target = *in.Date
	}

	user := v1User(r)
	tx, err := h.Pool.Begin(r.Context())
	if err != nil {
		apierr.Write(w, r, dbFail("begin copy", err))
		return
	}
	defer tx.Rollback(r.Context())
	copies, err := copyEntries(r.Context(), tx, user.ID, src, target, userAutoCalc(user), time.Now(), v1Tz(r))
	if err == nil {
		err = tx.Commit(r.Context())
	}
	switch {
	case errors.Is(err, errCopyNotFound):
		apierr.Write(w, r, apierr.NotFound("One or more of those entries do not exist. Nothing was copied."))
		return
	case errors.Is(err, errCopyNothing):
		apierr.Write(w, r, apierr.Unprocessable("That day has no entries to copy.",
			apierr.InvalidParam{Name: "source_date", Reason: "no entries on that day"}))
		return
	case errors.Is(err, errCopyTooMany):
		apierr.Write(w, r, apierr.Unprocessable(
			fmt.Sprintf("At most %d entries can be copied at once.", maxCopyEntries),
			apierr.InvalidParam{Name: "source_date", Reason: fmt.Sprintf("more than %d entries", maxCopyEntries)}))
		return
	case errors.Is(err, errCopyOutOfRange):
		apierr.Write(w, r, apierr.Unprocessable(
			fmt.Sprintf("Calories computed from an entry's macros exceed the maximum of %d.", MaxEntryCalories),
			apierr.InvalidParam{Name: "entry_ids", Reason: "computed calories out of range"}))
		return
	case err != nil:
		apierr.Write(w, r, dbFail("copy entries", err))
		return
	}

	h.broadcastEntries(user.ID)
	writeV1(w, http.StatusCreated, v1List[v1Entry]{Data: copies})
}

// RecentFoodsV1 handles GET /api/v1/entries/recent.
func (h *V1Handler) RecentFoodsV1(w http.ResponseWriter, r *http.Request) {
	limit := recentFoodsDefaultLimit
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > recentFoodsMaxLimit {
			apierr.Write(w, r, apierr.Unprocessable("The limit is out of range.",
				apierr.InvalidParam{Name: "limit", Reason: fmt.Sprintf("must be between 1 and %d", recentFoodsMaxLimit)}))
			return
		}
		limit = n
	}
	user := v1User(r)
	foods, err := recentFoods(r.Context(), h.Pool, user.ID, v1Today(r), limit)
	if err != nil {
		apierr.Write(w, r, dbFail("recent foods", err))
		return
	}
	writeV1(w, http.StatusOK, v1List[v1RecentFood]{Data: foods})
}
