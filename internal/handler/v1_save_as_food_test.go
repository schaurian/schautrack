package handler

import (
	"fmt"
	"net/http"
	"testing"

	"schautrack/internal/service"
)

// POST /entries/{id}/save-as-food (plan B2, test 9).

func (e *v1Env) namedEntry(userID int, name string, kcal int) int {
	e.t.Helper()
	var id int
	if err := e.Pool.QueryRow(e.Ctx, `
		INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name, protein_g)
		VALUES ($1, '2026-11-02', $2, $3, 12) RETURNING id`, userID, kcal, name).Scan(&id); err != nil {
		e.t.Fatalf("seeding an entry: %v", err)
	}
	return id
}

func (e *v1Env) savedFoodCount(userID int) int {
	e.t.Helper()
	var n int
	if err := e.Pool.QueryRow(e.Ctx, `SELECT COUNT(*)::int FROM saved_foods WHERE user_id = $1`, userID).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func TestSaveEntryAsFood(t *testing.T) {
	e := newV1Env(t)
	tok := e.token(service.ScopeFoodsWrite, service.ScopeEntriesRead)
	own := e.namedEntry(e.UserID, "  Porridge  ", 350)
	path := fmt.Sprintf("/api/v1/entries/%d/save-as-food", own)

	rec := e.do(call{Method: http.MethodPost, Path: path, Token: tok, Headers: map[string]string{"Idempotency-Key": "save-1"}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status %d, want 201 (%s)", rec.Code, rec.Body.String())
	}
	requireSchema(t, rec, "SavedFood")
	var f v1SavedFood
	decodeJSON(t, rec, &f)
	if f.Name != "Porridge" || !intIs(f.Calories, 350) || !intIs(f.Macros.ProteinG, 12) {
		t.Errorf("saved food = %+v, want Porridge, 350 kcal, 12 g protein", f)
	}
	if loc := rec.Header().Get("Location"); loc != fmt.Sprintf("/api/v1/saved-foods/%d", f.ID) {
		t.Errorf("Location = %q", loc)
	}

	// A retry with the same key replays the first 201 and creates nothing.
	again := e.do(call{Method: http.MethodPost, Path: path, Token: tok, Headers: map[string]string{"Idempotency-Key": "save-1"}})
	if again.Code != http.StatusCreated || again.Body.String() != rec.Body.String() {
		t.Errorf("replay: status %d body %s, want the first 201 byte for byte", again.Code, again.Body.String())
	}
	if n := e.savedFoodCount(e.UserID); n != 1 {
		t.Errorf("saved foods = %d after a replay, want 1", n)
	}

	// Without the key, the second save trips over the name: 409.
	requireProblem(t, e.post(path, tok, ""), http.StatusConflict)

	// An unnamed entry cannot become a food.
	unnamed := e.namedEntry(e.UserID, "  ", 100)
	requireProblem(t, e.post(fmt.Sprintf("/api/v1/entries/%d/save-as-food", unnamed), tok, ""), http.StatusConflict)
}

// M-B2-4: another account's entry is 404 — exactly like one that does not
// exist — and creates nothing for anyone.
func TestSaveEntryAsFoodOfAnotherAccountIs404(t *testing.T) {
	e := newV1Env(t)
	otherID, _ := e.seedUser("-other")
	e.link(e.UserID, otherID, allShares(), allShares()) // even a fully shared link does not help
	theirs := e.namedEntry(otherID, "Their lunch", 700)
	tok := e.token(service.ScopeFoodsWrite, service.ScopeEntriesRead, service.ScopeLinksRead)

	requireProblem(t, e.post(fmt.Sprintf("/api/v1/entries/%d/save-as-food", theirs), tok, ""), http.StatusNotFound)
	requireProblem(t, e.post("/api/v1/entries/2147483000/save-as-food", tok, ""), http.StatusNotFound)
	if mine, theirs := e.savedFoodCount(e.UserID), e.savedFoodCount(otherID); mine != 0 || theirs != 0 {
		t.Errorf("saved foods: mine %d, theirs %d; want none created", mine, theirs)
	}
}
