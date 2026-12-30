package handler

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
)

// CreateEntry handles POST /entries
func (h *EntriesHandler) CreateEntry(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	user := middleware.GetCurrentUser(r)
	userTz := getUserTimezone(r, user)
	mu := service.ParseMacroUser(user.MacrosEnabled, user.MacroGoals, user.DailyGoal, user.GoalThreshold)

	// An absent or null amount reads as the empty string, which ParseAmount
	// rejects — the same outcome the old fmt.Sprintf("%v", nil) => "<nil>"
	// coercion reached, without the sentinel.
	rawAmount := ""
	if v, _ := optionalString(body, "amount"); v != nil {
		rawAmount = *v
	}
	amount := classifyAmount(rawAmount, MaxEntryCalories)

	entryDate, _ := body["entry_date"].(string)
	entryDate = strings.TrimSpace(entryDate)
	if entryDate == "" {
		entryDate = service.FormatDateInTz(time.Now(), userTz)
	}
	if !isValidDate(entryDate) {
		ErrorJSON(w, http.StatusBadRequest, "Invalid date")
		return
	}
	// Absent and null both mean "no name"; there is nothing to preserve on a
	// create, so the two collapse to a NULL entry_name.
	entryName, _ := optionalEntryName(body, "entry_name")

	// An explicit created_at is how Undo restores a deleted entry at the time
	// it was logged; without one the column default (now) applies as before.
	createdAt, ok := optionalPastTimestamp(body, "created_at", time.Now())
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid created_at")
		return
	}

	// Parse weight (frontend may send as string or number).
	//
	// An unparseable weight is a 400, not a shrug (#319). This used to leave
	// hasWeight false and carry on, so the request answered 200 having stored
	// nothing: the user typed a weight, saw success, and it was not there.
	// Every sibling field on this handler — calories, macros, body fat —
	// already rejects a value it cannot parse, so silently dropping this one
	// was also the odd case out.
	var weightVal float64
	hasWeight := false
	if wv, _ := optionalString(body, "weight"); wv != nil && *wv != "" {
		wr := service.ParseWeight(*wv)
		if !wr.Ok {
			ErrorJSON(w, http.StatusBadRequest,
				fmt.Sprintf("Weight must be a number greater than 0 and at most %g", service.MaxWeight))
			return
		}
		weightVal = wr.Value
		hasWeight = true
	}

	bodyFat, ok := parseBodyFatUpdate(body)
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid body fat")
		return
	}

	// Parse macros
	macroValues := map[string]int{}
	for _, key := range service.MacroKeys {
		fieldName := key + "_g"
		v, _ := optionalString(body, fieldName)
		if v == nil || *v == "" {
			continue
		}
		n, err := strconv.Atoi(*v)
		if err != nil || n < 0 || n > MaxEntryMacro {
			ErrorJSON(w, http.StatusBadRequest, fmt.Sprintf("Macro values must be between 0 and %d", MaxEntryMacro))
			return
		}
		macroValues[key] = n
	}
	hasMacroEntry := len(macroValues) > 0

	// restore marks Undo putting back a deleted entry (DeleteEntry's restore
	// body carries it): its amount is the stored value and is kept as given,
	// not recomputed from the macros, so Undo cannot change the calories.
	restore, _ := body["restore"].(bool)
	// A restore without the amount to restore has nothing to keep: answering
	// it would skip auto-calc and store 0 kcal next to the macros. Refused,
	// as POST /api/v1/entries refuses it (422 there).
	if restore {
		if v, _ := optionalString(body, "amount"); v == nil || *v == "" {
			ErrorJSON(w, http.StatusBadRequest, "A restore needs the calorie value to restore.")
			return
		}
	}

	// Auto-calc calories
	if service.IsAutoCalcCalories(mu) && hasMacroEntry && !restore {
		p := macroValues["protein"]
		c := macroValues["carbs"]
		f := macroValues["fat"]
		if computed := service.ComputeCaloriesFromMacros(p, c, f); computed != nil && *computed > 0 {
			if !entryCaloriesInRange(*computed) {
				ErrorJSON(w, http.StatusBadRequest, fmt.Sprintf("Calories computed from macros exceed the maximum of %d", MaxEntryCalories))
				return
			}
			// A computed amount replaces whatever the request sent, so an
			// unparseable `amount` field is no longer grounds for a 400.
			amount = amountDecision{Value: *computed, HasCalorieEntry: true}
		}
	}

	if amount.Reject {
		ErrorJSON(w, http.StatusBadRequest, amount.RejectMsg)
		return
	}

	// bodyFat.Set counts as content: a body-fat-only request is a real write
	// now that it is no longer discarded (#327).
	if !amount.HasCalorieEntry && !hasMacroEntry && !hasWeight && !bodyFat.Set {
		ErrorJSON(w, http.StatusBadRequest, "Invalid entry data")
		return
	}

	tx, err := h.Pool.Begin(r.Context())
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to save entry")
		return
	}
	defer tx.Rollback(r.Context())

	if amount.HasCalorieEntry || hasMacroEntry {
		entryAmount := 0
		if amount.HasCalorieEntry {
			entryAmount = amount.Value
		}
		// Build dynamic query
		cols := "user_id, entry_date, amount, entry_name"
		vals := "$1, $2, $3, $4"
		args := []any{user.ID, entryDate, entryAmount, entryName}
		idx := 5
		if createdAt != nil {
			cols += ", created_at"
			vals += fmt.Sprintf(", $%d", idx)
			args = append(args, *createdAt)
			idx++
		}
		for _, key := range service.MacroKeys {
			if v, ok := macroValues[key]; ok {
				cols += ", " + key + "_g"
				vals += fmt.Sprintf(", $%d", idx)
				args = append(args, v)
				idx++
			}
		}
		_, err := tx.Exec(r.Context(), fmt.Sprintf("INSERT INTO calorie_entries (%s) VALUES (%s)", cols, vals), args...)
		if err != nil {
			ErrorJSON(w, http.StatusInternalServerError, "Failed to save entry")
			return
		}
	}

	// A body fat with no weight is still a reading worth keeping (#327).
	//
	// This used to write only when hasWeight, so
	// POST /entries {"body_fat": "24.3"} answered 200 having stored nothing —
	// while an out-of-range body fat got a 400 from parseBodyFatUpdate above.
	// A validation error for a bad value and a silent success for a good one
	// is the worst pairing available.
	//
	// UpsertWeightEntryPartial is exactly the shape for this: KeepWeight
	// applies the body fat to an existing row for that date and reports
	// ErrNoWeightEntry when there is none, rather than inventing a weight to
	// hang the reading on. That mirrors what the weight endpoint already
	// answers for the same request.
	switch {
	case hasWeight:
		_, err := service.UpsertWeightEntry(r.Context(), tx, user.ID, entryDate, weightVal, bodyFat)
		if err != nil {
			ErrorJSON(w, http.StatusInternalServerError, "Failed to save weight")
			return
		}
	case bodyFat.Set:
		_, err := service.UpsertWeightEntryPartial(r.Context(), tx, user.ID, entryDate, service.KeepWeight, bodyFat)
		if errors.Is(err, service.ErrNoWeightEntry) {
			ErrorJSON(w, http.StatusBadRequest, "Log a weight for that date first")
			return
		}
		if err != nil {
			ErrorJSON(w, http.StatusInternalServerError, "Failed to save body fat")
			return
		}
	}

	if err := tx.Commit(r.Context()); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to save entry")
		return
	}

	if amount.HasCalorieEntry || hasMacroEntry {
		h.Broker.BroadcastEntryChange(user.ID)
	}
	OkJSON(w)
}

// UpdateEntry handles POST /entries/:id/update
func (h *EntriesHandler) UpdateEntry(w http.ResponseWriter, r *http.Request) {
	entryID, ok := model.ParseID(chi.URLParam(r, "id"))
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid entry id")
		return
	}

	var body map[string]any
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	user := middleware.GetCurrentUser(r)
	mu := service.ParseMacroUser(user.MacrosEnabled, user.MacroGoals, user.DailyGoal, user.GoalThreshold)
	autoCalc := service.IsAutoCalcCalories(mu)
	userTz := getUserTimezone(r, user)

	updates, values, badRequest := buildEntryUpdates(body)
	if badRequest != "" {
		ErrorJSON(w, http.StatusBadRequest, badRequest)
		return
	}

	if len(updates) == 0 {
		ErrorJSON(w, http.StatusBadRequest, "No updates provided")
		return
	}

	// buildEntryUpdates numbered its placeholders $1..$len(updates), so the id
	// and user_id predicates continue from there.
	idx := len(updates) + 1

	query := fmt.Sprintf(
		"UPDATE calorie_entries SET %s WHERE id = $%d AND user_id = $%d RETURNING id, entry_date, amount, entry_name, created_at, protein_g, carbs_g, fat_g, fiber_g, sugar_g",
		strings.Join(updates, ", "), idx, idx+1)
	values = append(values, entryID, user.ID)

	var id int
	var entryDate string
	var amount int
	var entryName *string
	var createdAt time.Time
	var proteinG, carbsG, fatG, fiberG, sugarG *int

	// Run the field update and the auto-calc amount update in one
	// transaction so a rejected computed amount can't leave the entry
	// half-updated (name/macros committed, amount stale).
	tx, err := h.Pool.Begin(r.Context())
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to update entry")
		return
	}
	defer tx.Rollback(r.Context())

	energyBefore, err := lockEntryEnergyMacros(r.Context(), tx, entryID, user.ID)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to update entry")
		return
	}

	err = tx.QueryRow(r.Context(), query, values...).Scan(
		&id, &entryDate, &amount, &entryName, &createdAt,
		&proteinG, &carbsG, &fatG, &fiberG, &sugarG)
	if err != nil {
		ErrorJSON(w, http.StatusNotFound, "Entry not found")
		return
	}

	// Auto-calc calories. A supplied amount is refused when the entry has
	// protein, carbs or fat after this update (they decide the calories), and
	// kept when it has none, the same split CreateEntry makes.
	if autoCalc {
		_, amountSupplied := optionalString(body, "amount")
		computed, write := autoCalcAmount(energyBefore, proteinG, carbsG, fatG)
		switch {
		case amountSupplied && hasEnergyMacros(proteinG, carbsG, fatG):
			// The deferred rollback discards every field this request set.
			ErrorJSON(w, http.StatusBadRequest, "Calories are computed from protein, carbs and fat for this entry")
			return
		case amountSupplied:
			write = false
		}
		if write {
			if !entryCaloriesInRange(computed) {
				ErrorJSON(w, http.StatusBadRequest, fmt.Sprintf("Calories computed from macros exceed the maximum of %d", MaxEntryCalories))
				return
			}
			if _, err := tx.Exec(r.Context(), "UPDATE calorie_entries SET amount = $1 WHERE id = $2 AND user_id = $3", computed, entryID, user.ID); err != nil {
				ErrorJSON(w, http.StatusInternalServerError, "Failed to update entry")
				return
			}
			amount = computed
		}
	}

	if err := tx.Commit(r.Context()); err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to update entry")
		return
	}

	enabledMacros := service.GetEnabledMacros(mu)
	macros := buildMacroMap(enabledMacros, proteinG, carbsG, fatG, fiberG, sugarG)

	payload := map[string]any{
		"id": id, "date": entryDate, "amount": amount,
		"time": service.FormatTimeInTz(createdAt, userTz),
		"name": entryName, "macros": macros,
	}

	h.Broker.BroadcastEntryChange(user.ID)
	JSON(w, http.StatusOK, map[string]any{"ok": true, "entry": payload})
}

// DeleteEntry handles POST /entries/:id/delete
func (h *EntriesHandler) DeleteEntry(w http.ResponseWriter, r *http.Request) {
	entryID, ok := model.ParseID(chi.URLParam(r, "id"))
	if !ok {
		ErrorJSON(w, http.StatusBadRequest, "Invalid entry id")
		return
	}
	user := middleware.GetCurrentUser(r)
	var (
		entryDate                              string
		amount                                 int
		entryName                              *string
		createdAt                              time.Time
		proteinG, carbsG, fatG, fiberG, sugarG *int
	)
	err := h.Pool.QueryRow(r.Context(),
		`DELETE FROM calorie_entries WHERE id = $1 AND user_id = $2
		 RETURNING entry_date, amount, entry_name, created_at, protein_g, carbs_g, fat_g, fiber_g, sugar_g`,
		entryID, user.ID).Scan(&entryDate, &amount, &entryName, &createdAt, &proteinG, &carbsG, &fatG, &fiberG, &sugarG)
	if errors.Is(err, pgx.ErrNoRows) {
		ErrorJSON(w, http.StatusNotFound, "Entry not found")
		return
	}
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Failed to delete entry")
		return
	}
	h.Broker.BroadcastEntryChange(user.ID)

	// restore is the deleted row as a POST /entries body, so Undo can put it
	// back exactly — its logged time and every macro column, including ones
	// the user has since hidden and so never saw on the dashboard.
	// "restore": true tells CreateEntry to keep the amount as given rather
	// than recompute it from the macros under auto-calc.
	restore := map[string]any{
		"restore":    true,
		"entry_date": entryDate,
		"amount":     amount,
		"created_at": createdAt.UTC().Format(time.RFC3339Nano),
	}
	if entryName != nil {
		restore["entry_name"] = *entryName
	}
	for key, v := range map[string]*int{"protein": proteinG, "carbs": carbsG, "fat": fatG, "fiber": fiberG, "sugar": sugarG} {
		if v != nil {
			restore[key+"_g"] = *v
		}
	}
	JSON(w, http.StatusOK, map[string]any{"ok": true, "restore": restore})
}
