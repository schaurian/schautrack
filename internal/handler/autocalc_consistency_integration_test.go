package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/service"
	"schautrack/internal/sse"
)

// Auto-calc accounts (backlog item 5): an entry with no protein, carbs or fat
// could not have its calories corrected (API-11), Undo silently recomputed the
// calories of a restored entry (API-40), and tracking an empty saved food
// created a 0-kcal, macro-less entry (API-28). Each case runs on both the v1
// and the session surface.

// sessionEntries drives the session entry handlers as the seeded user, loaded
// from the database so the account's auto-calc setting applies.
func (e *v1Env) sessionEntries(method, path, body string, id int) *httptest.ResponseRecorder {
	e.t.Helper()
	h := &EntriesHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	r := chi.NewRouter()
	r.Post("/entries", h.CreateEntry)
	r.Post("/entries/{id}/update", h.UpdateEntry)
	r.Post("/entries/{id}/delete", h.DeleteEntry)
	req := e.sessionRequest(method, strings.ReplaceAll(path, "{id}", strconv.Itoa(id)), strings.NewReader(body), e.UserID)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

type entryRow struct {
	Amount  int
	Name    *string
	Protein *int
}

func (e *v1Env) entryRow(id int) entryRow {
	e.t.Helper()
	var row entryRow
	if err := e.Pool.QueryRow(e.Ctx,
		`SELECT amount, entry_name, protein_g FROM calorie_entries WHERE id = $1`, id,
	).Scan(&row.Amount, &row.Name, &row.Protein); err != nil {
		e.t.Fatalf("reading entry %d: %v", id, err)
	}
	return row
}

// --- API-11: correcting calories ---------------------------------------------

// An entry logged as calories only kept its calories on POST, so a typo in
// them must be fixable by PATCH rather than only by delete and re-create.
func TestV1AutoCalcPatchesCaloriesOfAnEntryWithoutEnergyMacros(t *testing.T) {
	e := newV1Env(t)
	e.enableAutoCalc()
	token := e.token(service.ScopeEntriesWrite)

	entry := e.createEntry(token, `{"calories":3000,"fiber_g":4}`)
	rec := e.patch(fmt.Sprintf("/api/v1/entries/%d", entry.ID), token, `{"calories":300}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var got v1Entry
	decodeJSON(t, rec, &got)
	if got.Calories != 300 || e.entryRow(entry.ID).Amount != 300 {
		t.Errorf("calories = %d (stored %d), want the corrected 300", got.Calories, e.entryRow(entry.ID).Amount)
	}
}

// On an entry that keeps protein, carbs or fat the calories stay derived. The
// rejection rolls back every field of the request, not just calories.
func TestV1AutoCalcRejectsCaloriesOnAnEntryWithEnergyMacrosAndRollsBack(t *testing.T) {
	e := newV1Env(t)
	e.enableAutoCalc()
	token := e.token(service.ScopeEntriesWrite)

	entry := e.createEntry(token, `{"name":"Shake","protein_g":10}`) // 40 kcal
	rec := e.patch(fmt.Sprintf("/api/v1/entries/%d", entry.ID), token, `{"name":"Renamed","calories":500}`)
	p := requireProblem(t, rec, http.StatusUnprocessableEntity)
	if len(p.InvalidParams) == 0 || p.InvalidParams[0].Name != "calories" {
		t.Errorf("invalid_params = %+v, want it to name calories", p.InvalidParams)
	}
	row := e.entryRow(entry.ID)
	if row.Amount != 40 || row.Name == nil || *row.Name != "Shake" {
		t.Errorf("stored amount/name = %d/%v, want the untouched 40/Shake", row.Amount, row.Name)
	}
}

// Case B: clearing the last of protein, carbs and fat zeroes the derived
// calories; the entry then has nothing to derive them from, so they can be set
// afterwards, or in the same request that clears the macro.
func TestV1AutoCalcClearingTheLastEnergyMacroLeavesCaloriesEditable(t *testing.T) {
	e := newV1Env(t)
	e.enableAutoCalc()
	token := e.token(service.ScopeEntriesWrite)

	two := e.createEntry(token, `{"protein_g":10}`)
	rec := e.patch(fmt.Sprintf("/api/v1/entries/%d", two.ID), token, `{"protein_g":null}`)
	if rec.Code != http.StatusOK || e.entryRow(two.ID).Amount != 0 {
		t.Fatalf("clearing the last macro: status %d, amount %d, want 200 and 0 (%s)",
			rec.Code, e.entryRow(two.ID).Amount, rec.Body.String())
	}
	rec = e.patch(fmt.Sprintf("/api/v1/entries/%d", two.ID), token, `{"calories":120}`)
	if rec.Code != http.StatusOK || e.entryRow(two.ID).Amount != 120 {
		t.Errorf("then setting calories: status %d, amount %d, want 200 and 120 (%s)",
			rec.Code, e.entryRow(two.ID).Amount, rec.Body.String())
	}

	one := e.createEntry(token, `{"protein_g":10}`)
	rec = e.patch(fmt.Sprintf("/api/v1/entries/%d", one.ID), token, `{"protein_g":null,"calories":120}`)
	if rec.Code != http.StatusOK || e.entryRow(one.ID).Amount != 120 {
		t.Errorf("clear and set in one request: status %d, amount %d, want 200 and 120 (%s)",
			rec.Code, e.entryRow(one.ID).Amount, rec.Body.String())
	}
}

func TestSessionAutoCalcPatchesAmountOfAnEntryWithoutEnergyMacros(t *testing.T) {
	e := newV1Env(t)
	e.enableAutoCalc()
	id := e.insertEntry(
		`INSERT INTO calorie_entries (user_id, entry_date, amount) VALUES ($1, '2026-12-01', 3000) RETURNING id`)

	rec := e.sessionEntries(http.MethodPost, "/entries/{id}/update", `{"amount":"300"}`, id)
	if rec.Code != http.StatusOK || e.entryRow(id).Amount != 300 {
		t.Errorf("status %d, amount %d, want 200 and the corrected 300 (%s)", rec.Code, e.entryRow(id).Amount, rec.Body.String())
	}
}

func TestSessionAutoCalcRejectsAmountOnAnEntryWithEnergyMacrosAndRollsBack(t *testing.T) {
	e := newV1Env(t)
	e.enableAutoCalc()
	id := e.insertEntry(
		`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name, protein_g) VALUES ($1, '2026-12-01', 40, 'Shake', 10) RETURNING id`)

	rec := e.sessionEntries(http.MethodPost, "/entries/{id}/update", `{"name":"Renamed","amount":"500"}`, id)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (%s)", rec.Code, rec.Body.String())
	}
	row := e.entryRow(id)
	if row.Amount != 40 || row.Name == nil || *row.Name != "Shake" {
		t.Errorf("stored amount/name = %d/%v, want the untouched 40/Shake", row.Amount, row.Name)
	}
}

func TestSessionAutoCalcClearingTheLastEnergyMacroWithAnAmountKeepsIt(t *testing.T) {
	e := newV1Env(t)
	e.enableAutoCalc()
	id := e.insertEntry(
		`INSERT INTO calorie_entries (user_id, entry_date, amount, protein_g) VALUES ($1, '2026-12-01', 40, 10) RETURNING id`)

	rec := e.sessionEntries(http.MethodPost, "/entries/{id}/update", `{"protein_g":null,"amount":"120"}`, id)
	if rec.Code != http.StatusOK || e.entryRow(id).Amount != 120 {
		t.Errorf("status %d, amount %d, want 200 and 120 (%s)", rec.Code, e.entryRow(id).Amount, rec.Body.String())
	}
}

// --- API-40: Undo keeps the stored calories ----------------------------------

// 500 kcal with 10 g protein: an entry logged before auto-calc was switched
// on. A plain create would recompute it to 40.
func TestV1RestoreKeepsTheStoredCalories(t *testing.T) {
	e := newV1Env(t)
	e.enableAutoCalc()
	token := e.token(service.ScopeEntriesWrite)

	rec := e.post("/api/v1/entries", token, `{"restore":true,"calories":500,"protein_g":10,"date":"2026-12-01"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d (body: %s)", rec.Code, rec.Body.String())
	}
	var got v1Entry
	decodeJSON(t, rec, &got)
	if got.Calories != 500 {
		t.Errorf("calories = %d, want the restored 500, not the recomputed 40", got.Calories)
	}

	// A restore without the calories it is meant to keep is refused.
	rec = e.post("/api/v1/entries", token, `{"restore":true,"protein_g":10}`)
	p := requireProblem(t, rec, http.StatusUnprocessableEntity)
	if len(p.InvalidParams) == 0 || p.InvalidParams[0].Name != "calories" {
		t.Errorf("invalid_params = %+v, want it to name calories", p.InvalidParams)
	}
}

// The web's Undo posts DeleteEntry's restore body verbatim.
func TestSessionUndoRestoresTheStoredCaloriesUnderAutoCalc(t *testing.T) {
	e := newV1Env(t)
	e.enableAutoCalc()
	id := e.insertEntry(
		`INSERT INTO calorie_entries (user_id, entry_date, amount, protein_g) VALUES ($1, '2026-12-01', 500, 10) RETURNING id`)

	rec := e.sessionEntries(http.MethodPost, "/entries/{id}/delete", "", id)
	var resp struct {
		Restore map[string]any `json:"restore"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != http.StatusOK || resp.Restore == nil {
		t.Fatalf("delete: status %d, no restore body (%s)", rec.Code, rec.Body.String())
	}
	body, _ := json.Marshal(resp.Restore)
	if rec := e.sessionEntries(http.MethodPost, "/entries", string(body), 0); rec.Code != http.StatusOK {
		t.Fatalf("restore: status %d (%s)", rec.Code, rec.Body.String())
	}
	after := entriesOn(t, e, "2026-12-01")
	if len(after) != 1 || after[0].Amount != 500 {
		t.Fatalf("restored rows = %+v, want one with the stored 500 kcal", after)
	}
}

// --- API-28: tracking an empty saved food ------------------------------------

func (e *v1Env) emptySavedFood() int {
	e.t.Helper()
	var id int
	if err := e.Pool.QueryRow(e.Ctx,
		`INSERT INTO saved_foods (user_id, name) VALUES ($1, 'Nothing') RETURNING id`, e.UserID).Scan(&id); err != nil {
		e.t.Fatalf("seeding saved food: %v", err)
	}
	return id
}

func (e *v1Env) useCount(foodID int) int {
	e.t.Helper()
	var n int
	if err := e.Pool.QueryRow(e.Ctx, `SELECT use_count FROM saved_foods WHERE id = $1`, foodID).Scan(&n); err != nil {
		e.t.Fatalf("reading use_count: %v", err)
	}
	return n
}

func TestV1TrackingAnEmptySavedFoodIsRefused(t *testing.T) {
	e := newV1Env(t)
	foodID := e.emptySavedFood()
	token := e.token(service.ScopeEntriesWrite)

	rec := e.post(fmt.Sprintf("/api/v1/saved-foods/%d/track", foodID), token, `{}`)
	p := requireProblem(t, rec, http.StatusUnprocessableEntity)
	if !strings.HasPrefix(p.Detail, "An entry needs at least a calorie value or one macro.") {
		t.Errorf("detail = %q, want POST /entries' message", p.Detail)
	}
	if n := e.entryCount(); n != 0 {
		t.Errorf("%d entries were written despite the 422", n)
	}
	if n := e.useCount(foodID); n != 0 {
		t.Errorf("use_count = %d, want 0", n)
	}
}

func TestSessionTrackingAnEmptySavedFoodIsRefused(t *testing.T) {
	e := newV1Env(t)
	foodID := e.emptySavedFood()

	h := &SavedFoodsHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	req := withChiParam(e.sessionRequest(http.MethodPost, "/api/saved-foods/x/track",
		strings.NewReader(`{"entry_date":"2026-12-01"}`), e.UserID), "id", strconv.Itoa(foodID))
	rec := httptest.NewRecorder()
	h.Track(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "An entry needs at least a calorie value or one macro.") {
		t.Errorf("status %d body %s, want 400 with POST /entries' message", rec.Code, rec.Body.String())
	}
	if n := e.entryCount(); n != 0 {
		t.Errorf("%d entries were written despite the 400", n)
	}
	if n := e.useCount(foodID); n != 0 {
		t.Errorf("use_count = %d, want 0", n)
	}
}

// --- Review v2.11.4 #2: an unrelated edit keeps restored calories ------------

// Undo restores 500 kcal next to 10 g protein; renaming the entry afterwards
// must not recompute them to 40. Only a change to protein, carbs or fat does.
func TestV1PatchKeepsRestoredCaloriesUnlessEnergyMacrosChange(t *testing.T) {
	e := newV1Env(t)
	e.enableAutoCalc()
	token := e.token(service.ScopeEntriesWrite)

	created := e.createEntry(token, `{"restore":true,"name":"Old","calories":500,"protein_g":10,"date":"2026-12-01"}`)
	path := fmt.Sprintf("/api/v1/entries/%d", created.ID)

	for _, body := range []string{`{"name":"Renamed"}`, `{"fiber_g":3}`, `{"protein_g":10}`} {
		if rec := e.patch(path, token, body); rec.Code != http.StatusOK {
			t.Fatalf("PATCH %s: status %d (%s)", body, rec.Code, rec.Body.String())
		}
		if got := e.entryRow(created.ID).Amount; got != 500 {
			t.Fatalf("after PATCH %s amount = %d, want the restored 500", body, got)
		}
	}
	if rec := e.patch(path, token, `{"protein_g":20}`); rec.Code != http.StatusOK {
		t.Fatalf("PATCH protein: status %d (%s)", rec.Code, rec.Body.String())
	}
	if got := e.entryRow(created.ID).Amount; got != 80 {
		t.Fatalf("after changing protein amount = %d, want the recomputed 80", got)
	}
}

func TestSessionUpdateKeepsRestoredCaloriesUnlessEnergyMacrosChange(t *testing.T) {
	e := newV1Env(t)
	e.enableAutoCalc()
	rec := e.sessionEntries(http.MethodPost, "/entries",
		`{"restore":true,"entry_name":"Old","amount":500,"protein_g":10,"entry_date":"2026-12-01"}`, 0)
	if rec.Code != http.StatusOK {
		t.Fatalf("restore: status %d (%s)", rec.Code, rec.Body.String())
	}
	after := entriesOn(t, e, "2026-12-01")
	if len(after) != 1 || after[0].Amount != 500 {
		t.Fatalf("restored rows = %+v, want one with 500 kcal", after)
	}
	id := after[0].ID

	for _, body := range []string{`{"name":"Renamed"}`, `{"fiber_g":"3"}`, `{"protein_g":"10"}`} {
		if rec := e.sessionEntries(http.MethodPost, "/entries/{id}/update", body, id); rec.Code != http.StatusOK {
			t.Fatalf("update %s: status %d (%s)", body, rec.Code, rec.Body.String())
		}
		if got := e.entryRow(id).Amount; got != 500 {
			t.Fatalf("after update %s amount = %d, want the restored 500", body, got)
		}
	}
	if rec := e.sessionEntries(http.MethodPost, "/entries/{id}/update", `{"protein_g":"20"}`, id); rec.Code != http.StatusOK {
		t.Fatalf("update protein: status %d (%s)", rec.Code, rec.Body.String())
	}
	if got := e.entryRow(id).Amount; got != 80 {
		t.Fatalf("after changing protein amount = %d, want the recomputed 80", got)
	}
}

// --- Review v2.11.4 #3: a session restore needs its amount -------------------

func TestSessionRestoreWithoutAmountIsRefused(t *testing.T) {
	e := newV1Env(t)
	e.enableAutoCalc()
	for _, body := range []string{`{"protein_g":"10","restore":true}`, `{"protein_g":"10","restore":true,"amount":""}`} {
		rec := e.sessionEntries(http.MethodPost, "/entries", body, 0)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"ok":false`) {
			t.Errorf("%s: status %d (%s), want 400 in the session error shape", body, rec.Code, rec.Body.String())
		}
	}
	if n := e.entryCount(); n != 0 {
		t.Errorf("%d entries were written despite the 400", n)
	}
	// A restore of a 0-kcal entry carries its 0 and is still accepted.
	if rec := e.sessionEntries(http.MethodPost, "/entries", `{"protein_g":"10","restore":true,"amount":0}`, 0); rec.Code != http.StatusOK {
		t.Errorf("restore with amount 0: status %d (%s), want 200", rec.Code, rec.Body.String())
	}
}
