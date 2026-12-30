package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/service"
	"schautrack/internal/sse"
)

// Copying entries and the recent-foods list, on both surfaces, against a real
// Postgres (skipped without TEST_DATABASE_URL).

// seedEntry writes an entry directly, so a test controls values the create
// endpoints would normalise (a calorie value that disagrees with the macros,
// as an entry logged before auto-calc was switched on has) and the logged time.
func (e *v1Env) seedEntry(userID int, date string, name *string, amount int, protein, carbs, fat, fiber, sugar *int, createdAt time.Time) int {
	e.t.Helper()
	var id int
	if err := e.Pool.QueryRow(e.Ctx, `
		INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name, protein_g, carbs_g, fat_g, fiber_g, sugar_g, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id`,
		userID, date, amount, name, protein, carbs, fat, fiber, sugar, createdAt).Scan(&id); err != nil {
		e.t.Fatalf("seeding an entry: %v", err)
	}
	return id
}

func (e *v1Env) entryCountOn(userID int, date string) int {
	e.t.Helper()
	var n int
	if err := e.Pool.QueryRow(e.Ctx,
		`SELECT COUNT(*) FROM calorie_entries WHERE user_id = $1 AND entry_date = $2`, userID, date).Scan(&n); err != nil {
		e.t.Fatalf("counting entries: %v", err)
	}
	return n
}

func sp(s string) *string { return &s }
func ip(n int) *int       { return &n }

func utcDay(offset int) string {
	return time.Now().UTC().AddDate(0, 0, offset).Format("2006-01-02")
}

func copyResult(t *testing.T, rec *httptest.ResponseRecorder) []v1Entry {
	t.Helper()
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body: %s)", rec.Code, rec.Body.String())
	}
	requireSchema(t, rec, "CopiedEntries")
	var out v1List[v1Entry]
	decodeJSON(t, rec, &out)
	return out.Data
}

// A copy keeps every value of the source — including a calorie value that
// disagrees with the macros on an account without auto-calc, and the fiber and
// sugar columns — lands on today by default, is logged now, and keeps the
// source's order.
func TestV1CopyEntriesKeepsValuesAndOrder(t *testing.T) {
	e := newV1Env(t)
	token := e.token(service.ScopeEntriesWrite)
	yesterday, today := utcDay(-1), utcDay(0)
	base := time.Now().Add(-30 * time.Hour)

	// Seeded out of id order: the later id was eaten first.
	lunch := e.seedEntry(e.UserID, yesterday, sp("Lunch"), 500, ip(10), ip(20), ip(5), ip(3), ip(2), base.Add(2*time.Hour))
	breakfast := e.seedEntry(e.UserID, yesterday, sp("Breakfast"), 350, nil, nil, nil, nil, nil, base)

	before := time.Now()
	got := copyResult(t, e.post("/api/v1/entries/copy", token,
		fmt.Sprintf(`{"entry_ids":[%d,%d,%d]}`, lunch, breakfast, lunch)))

	if len(got) != 2 {
		t.Fatalf("copied %d entries, want 2 (duplicates copy once): %+v", len(got), got)
	}
	if *got[0].Name != "Breakfast" || *got[1].Name != "Lunch" {
		t.Errorf("order = %v, %v; want Breakfast then Lunch, the order they were eaten", *got[0].Name, *got[1].Name)
	}
	l := got[1]
	if l.Date != today || l.Calories != 500 ||
		*l.Macros.ProteinG != 10 || *l.Macros.CarbsG != 20 || *l.Macros.FatG != 5 ||
		*l.Macros.FiberG != 3 || *l.Macros.SugarG != 2 {
		t.Errorf("copy = %+v (macros %+v), want today's copy of 500 kcal 10/20/5/3/2", l, l.Macros)
	}
	if got[0].Macros.ProteinG != nil || got[0].Calories != 350 {
		t.Errorf("breakfast copy = %+v, want 350 kcal and no macros", got[0])
	}
	if l.CreatedAt.Before(before.Add(-time.Second)) || !got[0].CreatedAt.Before(l.CreatedAt) {
		t.Errorf("created_at = %v, %v; want fresh, in source order", got[0].CreatedAt, l.CreatedAt)
	}
	if l.ID == lunch || e.entryCountOn(e.UserID, yesterday) != 2 || e.entryCountOn(e.UserID, today) != 2 {
		t.Error("the copy must add new rows to today and leave the source day as it was")
	}
}

// An id that is not the caller's own — here a linked-or-not other account's
// entry — fails the whole copy: nothing is copied, not even the caller's own
// entries in the same request, and the other account's entry is not revealed.
func TestV1CopyEntriesRefusesAForeignIDAndCopiesNothing(t *testing.T) {
	e := newV1Env(t)
	token := e.token(service.ScopeEntriesWrite)
	otherID, _ := e.seedUser("-other")
	day := utcDay(-2)

	mine := e.seedEntry(e.UserID, day, sp("Mine"), 200, nil, nil, nil, nil, nil, time.Now().Add(-48*time.Hour))
	theirs := e.seedEntry(otherID, day, sp("Theirs"), 900, nil, nil, nil, nil, nil, time.Now().Add(-48*time.Hour))

	rec := e.post("/api/v1/entries/copy", token, fmt.Sprintf(`{"entry_ids":[%d,%d]}`, mine, theirs))
	requireProblem(t, rec, http.StatusNotFound)
	if strings.Contains(rec.Body.String(), "Theirs") {
		t.Error("the refusal leaked the other account's entry")
	}
	if n := e.entryCountOn(e.UserID, utcDay(0)); n != 0 {
		t.Errorf("today has %d entries, want 0: a failed copy must copy nothing", n)
	}

	rec = e.post("/api/v1/entries/copy", token, fmt.Sprintf(`{"entry_ids":[%d]}`, theirs))
	requireProblem(t, rec, http.StatusNotFound)
	if n := e.entryCountOn(e.UserID, utcDay(0)); n != 0 {
		t.Errorf("today has %d entries after copying another account's entry, want 0", n)
	}
	rec = e.post("/api/v1/entries/copy", token, fmt.Sprintf(`{"source_date":%q}`, day))
	if got := copyResult(t, rec); len(got) != 1 || *got[0].Name != "Mine" {
		t.Errorf("copying the day copied %+v, want only the caller's own entry", got)
	}
}

// source_date copies the whole day to the requested date; an empty day is a
// 422, not a 201 with nothing in it.
func TestV1CopyWholeDay(t *testing.T) {
	e := newV1Env(t)
	token := e.token(service.ScopeEntriesWrite)
	src, dst := utcDay(-3), utcDay(-1)
	for i, n := range []string{"A", "B", "C"} {
		e.seedEntry(e.UserID, src, sp(n), 100*(i+1), nil, nil, nil, nil, nil, time.Now().Add(time.Duration(i-72)*time.Hour))
	}

	got := copyResult(t, e.post("/api/v1/entries/copy", token, fmt.Sprintf(`{"source_date":%q,"date":%q}`, src, dst)))
	if len(got) != 3 || got[0].Date != dst || *got[0].Name != "A" || *got[2].Name != "C" {
		t.Errorf("copied %+v, want A, B, C on %s", got, dst)
	}

	rec := e.post("/api/v1/entries/copy", token, fmt.Sprintf(`{"source_date":%q}`, utcDay(-10)))
	p := requireProblem(t, rec, http.StatusUnprocessableEntity)
	if len(p.InvalidParams) == 0 || p.InvalidParams[0].Name != "source_date" {
		t.Errorf("invalid_params = %+v, want source_date", p.InvalidParams)
	}
}

// A copy is a new entry, not a restore: on an auto-calc account an entry with
// protein, carbs or fat gets calories computed from them (a legacy mismatch is
// fixed), while a calories-only entry keeps its calories.
func TestV1CopyEntriesFollowsAutoCalc(t *testing.T) {
	e := newV1Env(t)
	e.enableAutoCalc()
	token := e.token(service.ScopeEntriesWrite)
	day := utcDay(-1)

	legacy := e.seedEntry(e.UserID, day, sp("Shake"), 999, ip(10), nil, nil, nil, nil, time.Now().Add(-26*time.Hour))
	plain := e.seedEntry(e.UserID, day, sp("Soup"), 300, nil, nil, nil, ip(4), nil, time.Now().Add(-25*time.Hour))

	got := copyResult(t, e.post("/api/v1/entries/copy", token, fmt.Sprintf(`{"entry_ids":[%d,%d]}`, legacy, plain)))
	if len(got) != 2 {
		t.Fatalf("copied %d, want 2", len(got))
	}
	if got[0].Calories != 40 {
		t.Errorf("Shake copy = %d kcal, want 40 computed from 10 g protein", got[0].Calories)
	}
	if got[1].Calories != 300 || *got[1].Macros.FiberG != 4 {
		t.Errorf("Soup copy = %d kcal, want its own 300 kept", got[1].Calories)
	}
}

func TestV1CopyEntriesValidation(t *testing.T) {
	e := newV1Env(t)
	token := e.token(service.ScopeEntriesWrite)
	id := e.seedEntry(e.UserID, utcDay(-1), sp("X"), 100, nil, nil, nil, nil, nil, time.Now())

	for name, tc := range map[string]struct {
		body, param string
	}{
		"neither":      {`{}`, "entry_ids"},
		"both":         {fmt.Sprintf(`{"entry_ids":[%d],"source_date":%q}`, id, utcDay(-1)), "entry_ids"},
		"bad id":       {`{"entry_ids":[0]}`, "entry_ids"},
		// Above int4: a 422, not the 500 the driver's encoding error used to be.
		"id above int4": {fmt.Sprintf(`{"entry_ids":[%d,2147483648]}`, id), "entry_ids"},
		"bad source":   {`{"source_date":"2026-02-30"}`, "source_date"},
		"bad target":   {fmt.Sprintf(`{"entry_ids":[%d],"date":"yesterday"}`, id), "date"},
		"too many ids": {`{"entry_ids":[` + manyIDs(101) + `]}`, "entry_ids"},
	} {
		t.Run(name, func(t *testing.T) {
			p := requireProblem(t, e.post("/api/v1/entries/copy", token, tc.body), http.StatusUnprocessableEntity)
			if len(p.InvalidParams) == 0 || p.InvalidParams[0].Name != tc.param {
				t.Errorf("invalid_params = %+v, want %s", p.InvalidParams, tc.param)
			}
		})
	}
	if n := e.entryCountOn(e.UserID, utcDay(0)); n != 0 {
		t.Errorf("today has %d entries after refused copies, want 0", n)
	}

	// entries:read may list recent foods but not copy.
	rec := e.post("/api/v1/entries/copy", e.token(service.ScopeEntriesRead), fmt.Sprintf(`{"entry_ids":[%d]}`, id))
	requireProblem(t, rec, http.StatusForbidden)
}

func manyIDs(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprint(i + 1)
	}
	return strings.Join(parts, ",")
}

// Recent foods: distinct by name AND values, most often logged first, the
// latest entry as the one to copy, named entries of the last 30 days only, and
// only the caller's own.
func TestV1RecentFoods(t *testing.T) {
	e := newV1Env(t)
	token := e.token(service.ScopeEntriesRead)
	otherID, _ := e.seedUser("-other")
	now := time.Now()

	for i := range 3 {
		e.seedEntry(e.UserID, utcDay(-i), sp("Oats"), 300, ip(10), nil, nil, nil, nil, now.Add(-time.Duration(24*i)*time.Hour))
	}
	latestOats := e.seedEntry(e.UserID, utcDay(0), sp("Oats"), 300, ip(10), nil, nil, nil, nil, now.Add(time.Minute))
	// Same name, other values: a different food.
	bigOats := e.seedEntry(e.UserID, utcDay(-1), sp("Oats"), 450, ip(15), nil, nil, nil, nil, now.Add(-20*time.Hour))
	e.seedEntry(e.UserID, utcDay(-2), sp("Apple"), 80, nil, nil, nil, nil, nil, now.Add(-40*time.Hour))
	e.seedEntry(e.UserID, utcDay(0), nil, 250, nil, nil, nil, nil, nil, now)
	e.seedEntry(e.UserID, utcDay(0), sp("  "), 250, nil, nil, nil, nil, nil, now)
	for range 5 {
		e.seedEntry(e.UserID, utcDay(-30), sp("Too old"), 100, nil, nil, nil, nil, nil, now.Add(-30*24*time.Hour))
		e.seedEntry(otherID, utcDay(0), sp("Not mine"), 100, nil, nil, nil, nil, nil, now)
	}

	rec := e.get("/api/v1/entries/recent", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	requireSchema(t, rec, "RecentFoodList")
	var out v1List[v1RecentFood]
	decodeJSON(t, rec, &out)

	var names []string
	for _, f := range out.Data {
		names = append(names, fmt.Sprintf("%s/%d/%d", f.Name, f.Calories, f.Count))
	}
	want := "Oats/300/4,Oats/450/1,Apple/80/1"
	if strings.Join(names, ",") != want {
		t.Fatalf("recent = %v, want %s", names, want)
	}
	if out.Data[0].EntryID != latestOats || out.Data[0].LastDate != utcDay(0) || *out.Data[0].Macros.ProteinG != 10 {
		t.Errorf("first = %+v, want the latest Oats entry %d logged today", out.Data[0], latestOats)
	}
	if out.Data[1].EntryID != bigOats {
		t.Errorf("second entry_id = %d, want %d", out.Data[1].EntryID, bigOats)
	}

	rec = e.get("/api/v1/entries/recent?limit=1", token)
	decodeJSON(t, rec, &out)
	if len(out.Data) != 1 {
		t.Errorf("limit=1 returned %d", len(out.Data))
	}
	requireProblem(t, e.get("/api/v1/entries/recent?limit=51", token), http.StatusUnprocessableEntity)

	// One tap logs it again: copy the representative entry.
	got := copyResult(t, e.post("/api/v1/entries/copy", e.token(service.ScopeEntriesWrite),
		fmt.Sprintf(`{"entry_ids":[%d]}`, out.Data[0].EntryID)))
	if len(got) != 1 || *got[0].Name != "Oats" || got[0].Calories != 300 {
		t.Errorf("re-logging copied %+v", got)
	}
}

// The session routes the web app uses: same core, the session's envelope.
func TestSessionCopyEntriesAndRecentFoods(t *testing.T) {
	e := newV1Env(t)
	day := utcDay(-1)
	a := e.seedEntry(e.UserID, day, sp("Toast"), 200, nil, nil, nil, nil, nil, time.Now().Add(-25*time.Hour))
	otherID, _ := e.seedUser("-other")
	foreign := e.seedEntry(otherID, day, sp("Theirs"), 200, nil, nil, nil, nil, nil, time.Now().Add(-25*time.Hour))

	h := &EntriesHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	r := chi.NewRouter()
	r.Post("/entries/copy", h.CopyEntries)
	r.Get("/entries/recent", h.RecentFoods)
	serve := func(method, path, body string) *httptest.ResponseRecorder {
		req := e.sessionRequest(method, path, strings.NewReader(body), e.UserID)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	rec := serve(http.MethodPost, "/entries/copy", fmt.Sprintf(`{"entry_ids":[%d],"target_date":%q}`, a, utcDay(0)))
	var res struct {
		OK   bool   `json:"ok"`
		Date string `json:"date"`
		IDs  []int  `json:"ids"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || rec.Code != http.StatusOK || !res.OK ||
		res.Date != utcDay(0) || len(res.IDs) != 1 {
		t.Fatalf("copy: status %d body %s", rec.Code, rec.Body.String())
	}
	if row := e.entryRow(res.IDs[0]); row.Amount != 200 || *row.Name != "Toast" {
		t.Errorf("copied row = %+v", row)
	}

	rec = serve(http.MethodPost, "/entries/copy", fmt.Sprintf(`{"entry_ids":[%d]}`, foreign))
	if rec.Code != http.StatusNotFound {
		t.Errorf("copying another account's entry: status %d, want 404", rec.Code)
	}
	rec = serve(http.MethodPost, "/entries/copy", `{"entry_ids":[2147483648]}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("copying an id above int4: status %d, want 400", rec.Code)
	}
	rec = serve(http.MethodPost, "/entries/copy", `{"source_date":"2020-01-01"}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("copying an empty day: status %d, want 400", rec.Code)
	}

	rec = serve(http.MethodGet, "/entries/recent", "")
	var recent struct {
		Recent []v1RecentFood `json:"recent"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &recent); err != nil || len(recent.Recent) != 1 ||
		recent.Recent[0].Name != "Toast" || recent.Recent[0].Count != 2 {
		t.Errorf("recent: status %d body %s", rec.Code, rec.Body.String())
	}
}

// A copy that fails part-way — here the second entry's calories, computed
// from its macros under auto-calc, exceed the per-entry maximum after the
// first copy was already inserted — rolls back whole: nothing lands.
func TestV1CopyEntriesRollsBackWhenALaterEntryFails(t *testing.T) {
	e := newV1Env(t)
	e.enableAutoCalc()
	token := e.token(service.ScopeEntriesWrite)
	day := utcDay(-1)

	fine := e.seedEntry(e.UserID, day, sp("Fine"), 100, nil, nil, nil, nil, nil, time.Now().Add(-27*time.Hour))
	huge := e.seedEntry(e.UserID, day, sp("Huge"), 100, ip(999), ip(999), ip(999), nil, nil, time.Now().Add(-26*time.Hour))

	p := requireProblem(t, e.post("/api/v1/entries/copy", token, fmt.Sprintf(`{"entry_ids":[%d,%d]}`, fine, huge)),
		http.StatusUnprocessableEntity)
	if len(p.InvalidParams) == 0 || p.InvalidParams[0].Name != "entry_ids" {
		t.Errorf("invalid_params = %+v, want entry_ids", p.InvalidParams)
	}
	if n := e.entryCountOn(e.UserID, utcDay(0)); n != 0 {
		t.Errorf("today has %d entries, want 0: the copy of Fine must roll back with Huge", n)
	}
}
