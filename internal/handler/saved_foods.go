package handler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

const (
	MaxSavedFoods     = 200
	MaxSavedFoodName  = 80
	MaxSavedFoodEmoji = 16
)

type SavedFoodsHandler struct {
	Pool   *pgxpool.Pool
	Broker *sse.Broker
}

type savedFoodView struct {
	ID         int             `json:"id"`
	Name       string          `json:"name"`
	Emoji      *string         `json:"emoji"`
	Amount     *int            `json:"amount"`
	Macros     map[string]*int `json:"macros"`
	UseCount   int             `json:"use_count"`
	LastUsedAt *time.Time      `json:"last_used_at"`
	// Owner is nil for the caller's own foods and the friend's link label for
	// a borrowed one. omitempty is deliberately absent: the client
	// distinguishes "mine" from "theirs" on this field, and a missing key and
	// an explicit null must not mean different things to it.
	Owner *string `json:"owner"`
}

func toSavedFoodView(id int, name string, emoji *string, amount, protein, carbs, fat, fiber, sugar *int,
	useCount int, lastUsedAt *time.Time) savedFoodView {
	return savedFoodView{
		ID: id, Name: name, Emoji: emoji, Amount: amount,
		Macros: map[string]*int{
			"protein": protein, "carbs": carbs, "fat": fat, "fiber": fiber, "sugar": sugar,
		},
		UseCount: useCount, LastUsedAt: lastUsedAt,
	}
}

// maxBorrowedPerLink caps how many of one friend's quick-adds reach the
// caller's chip row.
//
// The unpaginated list is justified by a hard ceiling: every insert path
// refuses past MaxSavedFoods (200), so the whole set always fits one response.
// Sharing multiplies that by the link cap (MaxLinks, 10), which would put the
// worst case at 2200 rows in a payload whose schema deliberately carries no
// has_more and no next_cursor. Borrowed foods are a convenience, not an
// archive, so each friend contributes their top few by the usual ranking.
const maxBorrowedPerLink = 20

// List handles GET /api/saved-foods.
//
// scope=mine (the default) returns the caller's own foods only. scope=all adds
// those shared toward the caller by linked friends, each tagged with `owner`.
//
// The default matters: one endpoint and one React Query key feed the quick-add
// chip row, the Manage dialog and the "you have N saved foods" counter. Only
// the chip row wants borrowed items — Manage would offer them for editing (and
// 404 on save) and the counter would bill a friend's foods against the caller's
// own 200-item cap. So opting in is the caller's job, and every existing client
// keeps the behaviour it has.
//
// Ordering is savedFoodRank, shared with ListSavedFoodsV1 so the app and the
// API cannot disagree; own foods sort ahead of borrowed ones so a friend adding
// a food never reshuffles chips the caller has muscle memory for.
func (h *SavedFoodsHandler) List(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	includeShared := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("scope")), "all")

	query := `
		SELECT id, name, emoji, amount, protein_g, carbs_g, fat_g, fiber_g, sugar_g,
		       use_count, last_used_at, NULL::text AS owner
		FROM saved_foods
		WHERE user_id = $1
		ORDER BY ` + savedFoodRank
	if includeShared {
		query = `
		SELECT id, name, emoji, amount, protein_g, carbs_g, fat_g, fiber_g, sugar_g,
		       use_count, last_used_at, owner
		FROM (
			SELECT saved_foods.*, ` + savedFoodOwnerLabel + ` AS owner,
			       CASE WHEN saved_foods.user_id = $1 THEN 0 ELSE 1 END AS own_rank,
			       CASE WHEN saved_foods.user_id = $1 THEN 0
			            ELSE row_number() OVER (
			                PARTITION BY saved_foods.user_id
			                ORDER BY ` + savedFoodRank + `) END AS per_owner
			FROM saved_foods
			WHERE ` + savedFoodVisibleTo + `
		) ranked
		WHERE per_owner <= ` + strconv.Itoa(maxBorrowedPerLink) + `
		ORDER BY own_rank, ` + savedFoodRank
	}

	rows, err := h.Pool.Query(r.Context(), query, user.ID)
	if err != nil {
		slog.Error("saved_foods list", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to load saved foods")
		return
	}
	defer rows.Close()

	out := []savedFoodView{}
	for rows.Next() {
		var id, useCount int
		var name string
		var emoji *string
		var amount, protein, carbs, fat, fiber, sugar *int
		var lastUsedAt *time.Time
		var owner *string
		if err := rows.Scan(&id, &name, &emoji, &amount, &protein, &carbs, &fat, &fiber, &sugar,
			&useCount, &lastUsedAt, &owner); err != nil {
			continue
		}
		v := toSavedFoodView(id, name, emoji, amount, protein, carbs, fat, fiber, sugar,
			useCount, lastUsedAt)
		v.Owner = owner
		out = append(out, v)
	}

	JSON(w, http.StatusOK, map[string]any{"ok": true, "savedFoods": out})
}

// parseSavedFoodPayload pulls name, emoji, amount, and macro values from a
// JSON body. Returns the parsed values or an error message + status code.
// Used by both Create and Update; pass forCreate=true to require a non-empty name.
type savedFoodInput struct {
	hasName   bool
	name      string
	hasEmoji  bool
	emoji     *string
	hasAmount bool
	amount    *int
	macros    map[string]*int // only keys present in body are populated
}

// Every field below reads through optionalString (entries_helpers.go), which
// separates "key absent" from "key holding a JSON null" by inspecting the
// interface before coercing it. This function used to coerce first, with
// fmt.Sprintf("%v", v), which renders a null as the four characters <nil>, and
// then compare against that string to recover the null it had just destroyed.
//
// The name path did not even do that, which is #341's live bug: POST
// /api/saved-foods with {"name": null} produced the name "<nil>", and because
// those four characters are a non-empty string it sailed past the "Name is
// required" check and created a saved food literally called <nil>. The same
// shape as #303 on the entries handler, fixed the same way.
//
// saved_foods.name is NOT NULL, so there is no "clear the name" state to route
// a null into: null joins "" and "   " as a 400. The nullable fields keep the
// clearing behaviour they had. A literal "<nil>" is now taken at face value —
// stored verbatim as a name or emoji, rejected as an unparseable amount or
// macro, matching what #338 settled on for the entry amount and macros.
func parseSavedFoodPayload(body map[string]any, forCreate bool) (*savedFoodInput, int, string) {
	out := &savedFoodInput{macros: map[string]*int{}}

	if name, present := optionalString(body, "name"); present {
		out.hasName = true
		if name != nil {
			out.name = truncateRunes(*name, MaxSavedFoodName)
		}
		if out.name == "" {
			return nil, http.StatusBadRequest, "Name is required"
		}
	} else if forCreate {
		return nil, http.StatusBadRequest, "Name is required"
	}

	if emoji, present := optionalString(body, "emoji"); present {
		out.hasEmoji = true
		if emoji != nil && *emoji != "" {
			raw := truncateRunes(*emoji, MaxSavedFoodEmoji)
			out.emoji = &raw
		}
	}

	// An explicit null clears the amount, exactly like an empty string (#388).
	//
	// Null used to leave hasAmount false, so Update omitted the column and — if
	// nothing else was in the body — answered 400 "No updates provided" while
	// the stored calories stayed put. That is precisely what the UI sends when
	// the field is emptied (SavedFoodsModal: `payload.amount = raw.trim() === ''
	// ? null : Number(raw)`), so clearing a saved food's calories reported an
	// error and silently did nothing.
	//
	// The macro fields below already treated null and "" the same way; amount
	// was the odd one out.
	if amount, present := optionalString(body, "amount"); present {
		out.hasAmount = true
		if amount != nil && *amount != "" {
			parsed := service.ParseAmount(*amount, MaxEntryCalories)
			if !parsed.Ok {
				return nil, http.StatusBadRequest, amountRejectMsg(parsed)
			}
			n := parsed.Value
			out.amount = &n
		}
	}

	for _, key := range service.MacroKeys {
		raw, present := optionalString(body, key+"_g")
		if !present {
			continue
		}
		if raw == nil || *raw == "" {
			out.macros[key] = nil
			continue
		}
		n, err := strconv.Atoi(*raw)
		if err != nil || n < 0 || n > MaxEntryMacro {
			return nil, http.StatusBadRequest, fmt.Sprintf("Macro values must be between 0 and %d", MaxEntryMacro)
		}
		val := n
		out.macros[key] = &val
	}

	return out, 0, ""
}

func (h *SavedFoodsHandler) Create(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	input, status, msg := parseSavedFoodPayload(body, true)
	if status != 0 {
		ErrorJSON(w, status, msg)
		return
	}

	// use_count and last_used_at decide where the chip ranks (savedFoodRank).
	// Undo sends them back so a restored food returns to its old place rather
	// than the bottom of the row; a plain create leaves them at 0 / NULL.
	useCount, ok := optionalCount(body, "use_count", math.MaxInt32)
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid use_count")
		return
	}
	lastUsedAt, ok := optionalPastTimestamp(body, "last_used_at", time.Now())
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid last_used_at")
		return
	}

	user := middleware.GetCurrentUser(r)

	var id int
	var createdAt, updatedAt time.Time
	err := withUserCap(r.Context(), h.Pool, service.LockSavedFoods, user.ID, countSavedFoodsSQL, MaxSavedFoods,
		func(tx pgx.Tx, _ int) error {
			return tx.QueryRow(r.Context(), `
				INSERT INTO saved_foods (user_id, name, emoji, amount, protein_g, carbs_g, fat_g, fiber_g, sugar_g, use_count, last_used_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
				RETURNING id, created_at, updated_at`,
				user.ID, input.name, input.emoji, input.amount,
				input.macros["protein"], input.macros["carbs"], input.macros["fat"],
				input.macros["fiber"], input.macros["sugar"], useCount, lastUsedAt,
			).Scan(&id, &createdAt, &updatedAt)
		})
	if errors.Is(err, errAtCap) {
		ErrorJSON(w, http.StatusBadRequest, fmt.Sprintf("Maximum %d saved foods allowed", MaxSavedFoods))
		return
	}
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			ErrorJSON(w, http.StatusConflict, "A saved food with that name already exists")
			return
		}
		slog.Error("saved_foods insert", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to save food")
		return
	}

	h.Broker.BroadcastSavedFoodChange(user.ID)
	JSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"savedFood": toSavedFoodView(id, input.name, input.emoji, input.amount,
			input.macros["protein"], input.macros["carbs"], input.macros["fat"],
			input.macros["fiber"], input.macros["sugar"],
			useCount, lastUsedAt),
	})
}

func (h *SavedFoodsHandler) Update(w http.ResponseWriter, r *http.Request) {
	id, ok := model.ParseID(chi.URLParam(r, "id"))
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid id")
		return
	}

	var body map[string]any
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	input, status, msg := parseSavedFoodPayload(body, false)
	if status != 0 {
		ErrorJSON(w, status, msg)
		return
	}

	user := middleware.GetCurrentUser(r)

	var updates []string
	var values []any
	idx := 1

	if input.hasName {
		updates = append(updates, fmt.Sprintf("name = $%d", idx))
		values = append(values, input.name)
		idx++
	}
	if input.hasEmoji {
		updates = append(updates, fmt.Sprintf("emoji = $%d", idx))
		values = append(values, input.emoji)
		idx++
	}
	if input.hasAmount {
		updates = append(updates, fmt.Sprintf("amount = $%d", idx))
		values = append(values, input.amount)
		idx++
	}
	for _, key := range service.MacroKeys {
		if v, ok := input.macros[key]; ok || hasKey(body, key+"_g") {
			updates = append(updates, fmt.Sprintf("%s_g = $%d", key, idx))
			values = append(values, v)
			idx++
		}
	}
	if len(updates) == 0 {
		ErrorJSON(w, http.StatusBadRequest, "No updates provided")
		return
	}

	updates = append(updates, "updated_at = NOW()")

	query := fmt.Sprintf(`
		UPDATE saved_foods SET %s
		WHERE id = $%d AND user_id = $%d
		RETURNING id, name, emoji, amount, protein_g, carbs_g, fat_g, fiber_g, sugar_g, use_count, last_used_at`,
		strings.Join(updates, ", "), idx, idx+1)
	values = append(values, id, user.ID)

	var name string
	var emoji *string
	var amount, protein, carbs, fat, fiber, sugar *int
	var useCount int
	var lastUsedAt *time.Time
	err := h.Pool.QueryRow(r.Context(), query, values...).Scan(
		&id, &name, &emoji, &amount, &protein, &carbs, &fat, &fiber, &sugar,
		&useCount, &lastUsedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			ErrorJSON(w, http.StatusNotFound, "Saved food not found")
			return
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			ErrorJSON(w, http.StatusConflict, "A saved food with that name already exists")
			return
		}
		slog.Error("saved_foods update", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to update saved food")
		return
	}

	h.Broker.BroadcastSavedFoodChange(user.ID)
	JSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"savedFood": toSavedFoodView(id, name, emoji, amount, protein, carbs, fat, fiber, sugar,
			useCount, lastUsedAt),
	})
}

func (h *SavedFoodsHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id, ok := model.ParseID(chi.URLParam(r, "id"))
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid id")
		return
	}
	user := middleware.GetCurrentUser(r)
	tag, err := h.Pool.Exec(r.Context(), "DELETE FROM saved_foods WHERE id = $1 AND user_id = $2", id, user.ID)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to delete saved food")
		return
	}
	if tag.RowsAffected() == 0 {
		ErrorJSON(w, http.StatusNotFound, "Saved food not found")
		return
	}
	h.Broker.BroadcastSavedFoodChange(user.ID)
	OkJSON(w)
}

// Track handles POST /api/saved-foods/{id}/track. It transactionally inserts a
// calorie_entries row from the saved food's template values, bumps use_count,
// and sets last_used_at. Returns the created entry id so the dashboard can
// offer Undo (delete that specific entry).
func (h *SavedFoodsHandler) Track(w http.ResponseWriter, r *http.Request) {
	id, ok := model.ParseID(chi.URLParam(r, "id"))
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid id")
		return
	}

	var body struct {
		EntryDate string `json:"entry_date"`
		Quantity  int    `json:"quantity"`
	}
	if err := ReadOptionalJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "The request body is not valid JSON.")
		return
	}

	user := middleware.GetCurrentUser(r)
	userTz := getUserTimezone(r, user)

	entryDate := strings.TrimSpace(body.EntryDate)
	if entryDate == "" {
		entryDate = service.FormatDateInTz(time.Now(), userTz)
	}
	if !isValidDate(entryDate) {
		ErrorJSON(w, http.StatusBadRequest, "Invalid date")
		return
	}

	tx, err := h.Pool.Begin(r.Context())
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to track entry")
		return
	}
	defer tx.Rollback(r.Context())

	var name string
	var emoji *string
	var amount, protein, carbs, fat, fiber, sugar *int
	// Reads through the shared predicate so a food a friend shares can be
	// tracked; the entry below is still written to the CALLER.
	//
	// 404, never 403, for anything unreachable. saved_foods.id is a global
	// SERIAL, so distinguishing "exists but not shared" from "does not exist"
	// would turn this endpoint into an enumeration oracle over every user's
	// food ids. (resolveTarget on the v1 surface takes the opposite line for
	// the opposite reason: there the id IS a user id the caller already knows.)
	err = tx.QueryRow(r.Context(), `
		SELECT name, emoji, amount, protein_g, carbs_g, fat_g, fiber_g, sugar_g
		FROM saved_foods
		WHERE id = $2 AND `+savedFoodVisibleTo,
		user.ID, id).Scan(&name, &emoji, &amount, &protein, &carbs, &fat, &fiber, &sugar)
	if err != nil {
		ErrorJSON(w, http.StatusNotFound, "Saved food not found")
		return
	}

	if savedFoodIsEmpty(amount, protein, carbs, fat, fiber, sugar) {
		ErrorJSON(w, http.StatusBadRequest, emptySavedFoodMsg)
		return
	}
	te, qty, ok := buildTrackedEntry(name, emoji, amount, protein, carbs, fat, fiber, sugar, body.Quantity, userAutoCalc(user))
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Quantity too high for this entry")
		return
	}

	var entryID int
	var createdAt time.Time
	err = tx.QueryRow(r.Context(), `
		INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name, protein_g, carbs_g, fat_g, fiber_g, sugar_g)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING id, created_at`,
		user.ID, entryDate, te.amount, nilString(te.name),
		te.protein, te.carbs, te.fat, te.fiber, te.sugar,
	).Scan(&entryID, &createdAt)
	if err != nil {
		slog.Error("saved_foods track insert", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to track entry")
		return
	}

	// Still `AND user_id = $2`, deliberately, and NOT the shared predicate.
	//
	// use_count and last_used_at drive savedFoodRank, so counting a friend's
	// usage would silently reorder the OWNER's chips to reflect someone else's
	// habits. Widening the SELECT above without widening this is the whole
	// trick: a borrowed track simply matches no row here and the counters stay
	// the owner's. The consequence, accepted: borrowed chips carry no
	// per-recipient ranking signal, so their order is the owner's ranking.
	if _, err := tx.Exec(r.Context(),
		"UPDATE saved_foods SET use_count = use_count + $3, last_used_at = NOW() WHERE id = $1 AND user_id = $2",
		id, user.ID, qty); err != nil {
		slog.Error("saved_foods bump use_count", "error", err)
	}

	if err := tx.Commit(r.Context()); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to track entry")
		return
	}

	h.Broker.BroadcastEntryChange(user.ID)
	h.Broker.BroadcastSavedFoodChange(user.ID)

	mu := service.ParseMacroUser(user.MacrosEnabled, user.MacroGoals, user.DailyGoal, user.GoalThreshold)
	enabled := service.GetEnabledMacros(mu)
	macros := buildMacroMap(enabled, te.protein, te.carbs, te.fat, te.fiber, te.sugar)

	JSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"entry": map[string]any{
			"id": entryID, "date": entryDate, "amount": te.amount,
			"time": service.FormatTimeInTz(createdAt, userTz),
			"name": te.name, "macros": macros,
		},
	})
}

// trackedEntry holds the calorie_entries column values computed from a saved
// food when it is tracked qty times.
type trackedEntry struct {
	name                              string
	amount                            int
	protein, carbs, fat, fiber, sugar *int
}

// cleanSavedFoodEmoji trims an optional emoji and caps it at
// MaxSavedFoodEmoji bytes, as every other saved-food write does; blank is nil.
// The emoji is prefixed into every entry the food is tracked as, so an
// uncapped one also bloated entry names.
func cleanSavedFoodEmoji(emoji *string) *string {
	if emoji == nil {
		return nil
	}
	e := truncateUTF8(strings.TrimSpace(*emoji), MaxSavedFoodEmoji)
	if e == "" {
		return nil
	}
	return &e
}

// emptySavedFoodMsg answers tracking a saved food with neither calories nor
// a macro. It leads with POST /entries' own sentence: tracking creates an
// entry, and an entry needs one of the two.
const emptySavedFoodMsg = "An entry needs at least a calorie value or one macro. This saved food has neither."

// savedFoodIsEmpty reports whether a saved food has no calorie value and no
// macro at all. Tracking one would insert a 0-kcal, macro-less entry, which
// POST /entries refuses; an explicit 0 is a value and does not count as empty,
// the same nil-ness test POST applies.
func savedFoodIsEmpty(amount, protein, carbs, fat, fiber, sugar *int) bool {
	for _, v := range []*int{amount, protein, carbs, fat, fiber, sugar} {
		if v != nil {
			return false
		}
	}
	return true
}

// buildTrackedEntry computes the calorie_entries row for tracking a saved food
// `qty` times. qty is clamped to 1..99. The entry name is the food's name,
// prefixed with its emoji when set, then truncated to 120 bytes on a rune
// boundary (so a multi-byte emoji is never split). The amount and each macro
// are multiplied by the clamped qty; ok is false when the multiplied amount or
// any macro would violate its column CHECK constraint (which would otherwise
// surface as a 500 constraint violation on INSERT). The clamped qty is
// returned so the caller can bump use_count by the same amount.
//
// autoCalc is the TRACKING account's auto-calc setting (the food may be a
// friend's, or saved before auto-calc was switched on): when it is on and the
// multiplied food has protein, carbs or fat, the calories are computed from
// them exactly as CreateEntry computes them, replacing the stored amount.
func buildTrackedEntry(name string, emoji *string, amount, protein, carbs, fat, fiber, sugar *int, qty int, autoCalc bool) (trackedEntry, int, bool) {
	if qty < 1 {
		qty = 1
	}
	if qty > 99 {
		qty = 99
	}

	// Build entry name. Prefix with emoji if set.
	entryName := name
	if emoji != nil && *emoji != "" {
		entryName = *emoji + " " + name
	}
	entryName = truncateUTF8(entryName, 120)

	// Multiplied macros must respect the macro column CHECK (0..999) just like
	// the multiplied calorie amount below.
	mProtein, okP := multiplyMacro(protein, qty)
	mCarbs, okC := multiplyMacro(carbs, qty)
	mFat, okF := multiplyMacro(fat, qty)
	mFiber, okFi := multiplyMacro(fiber, qty)
	mSugar, okS := multiplyMacro(sugar, qty)
	if !okP || !okC || !okF || !okFi || !okS {
		return trackedEntry{}, qty, false
	}

	entryAmount := 0
	if amount != nil {
		entryAmount = *amount * qty
	}
	if autoCalc {
		if computed := service.ComputeCaloriesFromMacros(intOrZero(mProtein), intOrZero(mCarbs), intOrZero(mFat)); computed != nil && *computed > 0 {
			entryAmount = *computed
		}
	}
	if !entryCaloriesInRange(entryAmount) {
		return trackedEntry{}, qty, false
	}

	return trackedEntry{
		name:    entryName,
		amount:  entryAmount,
		protein: mProtein, carbs: mCarbs, fat: mFat, fiber: mFiber, sugar: mSugar,
	}, qty, true
}

// SaveFromEntry handles POST /api/entries/{id}/save-as-food — Phase 4 helper that
// turns an existing entry into a saved food. Useful from the EntryList row menu.
func (h *SavedFoodsHandler) SaveFromEntry(w http.ResponseWriter, r *http.Request) {
	entryID, ok := model.ParseID(chi.URLParam(r, "id"))
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid entry id")
		return
	}

	user := middleware.GetCurrentUser(r)

	// Optional body { emoji? }
	var body struct {
		Emoji *string `json:"emoji"`
	}
	if err := ReadOptionalJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "The request body is not valid JSON.")
		return
	}

	f, err := saveEntryAsFood(r.Context(), h.Pool, user.ID, entryID, cleanSavedFoodEmoji(body.Emoji))
	switch {
	case errors.Is(err, errSaveEntryNotFound):
		ErrorJSON(w, http.StatusNotFound, "Entry not found")
		return
	case errors.Is(err, errSaveEntryNoName):
		ErrorJSON(w, http.StatusBadRequest, "Entry has no name to save as a food")
		return
	case errors.Is(err, errSavedFoodLimit):
		ErrorJSON(w, http.StatusBadRequest, fmt.Sprintf("Maximum %d saved foods allowed", MaxSavedFoods))
		return
	case errors.Is(err, errSavedFoodExists):
		ErrorJSON(w, http.StatusConflict, "A saved food with that name already exists")
		return
	case err != nil:
		slog.Error("saved_foods save-from-entry", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Failed to save food")
		return
	}

	h.Broker.BroadcastSavedFoodChange(user.ID)
	JSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"savedFood": toSavedFoodView(f.ID, f.Name, f.Emoji, f.Calories,
			f.Macros.ProteinG, f.Macros.CarbsG, f.Macros.FatG, f.Macros.FiberG, f.Macros.SugarG, 0, nil),
	})
}

// The outcomes of saveEntryAsFood other than success. Each surface maps them
// to its own error shape; the decisions are made once, here.
var (
	errSaveEntryNotFound = errors.New("entry not found")
	errSaveEntryNoName   = errors.New("entry has no name")
	errSavedFoodLimit    = errors.New("saved food limit reached")
	errSavedFoodExists   = errors.New("saved food name taken")
)

// saveEntryAsFood turns one of userID's entries into a saved food: the entry's
// name (trimmed and truncated), calories and macros, plus an optional emoji.
// Shared by the session route and POST /api/v1/entries/{id}/save-as-food.
//
// The entry is looked up by id AND owner, so another account's entry is
// errSaveEntryNotFound — indistinguishable from one that does not exist.
func saveEntryAsFood(ctx context.Context, pool *pgxpool.Pool, userID, entryID int, emoji *string) (*v1SavedFood, error) {
	var name *string
	var amount int
	var protein, carbs, fat, fiber, sugar *int
	err := pool.QueryRow(ctx, `
		SELECT entry_name, amount, protein_g, carbs_g, fat_g, fiber_g, sugar_g
		FROM calorie_entries WHERE id = $1 AND user_id = $2`,
		entryID, userID).Scan(&name, &amount, &protein, &carbs, &fat, &fiber, &sugar)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errSaveEntryNotFound
	}
	if err != nil {
		return nil, err
	}
	if name == nil || strings.TrimSpace(*name) == "" {
		return nil, errSaveEntryNoName
	}

	cleanName := truncateUTF8(strings.TrimSpace(*name), MaxSavedFoodName)

	var amountPtr *int
	if amount != 0 {
		a := amount
		amountPtr = &a
	}

	// The cap check and the insert share one locked transaction (withUserCap),
	// and a failed count is an error, never "zero saved foods".
	var f *v1SavedFood
	err = withUserCap(ctx, pool, service.LockSavedFoods, userID, countSavedFoodsSQL, MaxSavedFoods,
		func(tx pgx.Tx, _ int) error {
			var err error
			f, err = scanSavedFood(tx.QueryRow(ctx, `
				INSERT INTO saved_foods (user_id, name, emoji, amount, protein_g, carbs_g, fat_g, fiber_g, sugar_g)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
				RETURNING `+savedFoodSelect,
				userID, cleanName, emoji, amountPtr,
				protein, carbs, fat, fiber, sugar,
			))
			return err
		})
	if errors.Is(err, errAtCap) {
		return nil, errSavedFoodLimit
	}
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, errSavedFoodExists
		}
		return nil, err
	}
	return f, nil
}

func hasKey(m map[string]any, k string) bool {
	_, ok := m[k]
	return ok
}
