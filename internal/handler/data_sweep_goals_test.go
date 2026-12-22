package handler

// Regression tests for the goals / macros / plan / days findings of the
// backend data sweep (DATA-5, 6, 7, 8, 10, 23, 24). DB-backed: they run on the
// v1 harness's Postgres.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

func withChiParam(r *http.Request, key, val string) *http.Request {
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add(key, val)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
}

func (e *v1Env) entryAmount(id int) int {
	e.t.Helper()
	var amount int
	if err := e.Pool.QueryRow(e.Ctx, `SELECT amount FROM calorie_entries WHERE id = $1`, id).Scan(&amount); err != nil {
		e.t.Fatalf("reading entry %d: %v", id, err)
	}
	return amount
}

func (e *v1Env) insertEntry(sql string) int {
	e.t.Helper()
	var id int
	if err := e.Pool.QueryRow(e.Ctx, sql, e.UserID).Scan(&id); err != nil {
		e.t.Fatalf("seeding an entry: %v", err)
	}
	return id
}

func (e *v1Env) spaUpdateEntry(id int, body string) *httptest.ResponseRecorder {
	e.t.Helper()
	h := &EntriesHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	req := withChiParam(e.sessionRequest(http.MethodPost, "/entries/x/update", strings.NewReader(body), e.UserID), "id", strconv.Itoa(id))
	rec := httptest.NewRecorder()
	h.UpdateEntry(rec, req)
	return rec
}

// DATA-5: on an auto-calc account, clearing the last of protein/carbs/fat
// left the computed calories behind on an entry with nothing to derive them
// from, and calories are read-only there. They now go to 0 — but an entry
// logged as calories only (no macros before the edit) keeps its calories.
func TestAutoCalcClearingLastMacroZeroesCalories(t *testing.T) {
	e := newV1Env(t)
	e.enableAutoCalc()
	tok := e.token(service.ScopeEntriesWrite)

	t.Run("v1", func(t *testing.T) {
		rec := e.post("/api/v1/entries", tok, `{"protein_g":10,"date":"2026-12-01"}`)
		var created v1Entry
		decodeJSON(t, rec, &created)
		if created.Calories != 40 {
			t.Fatalf("created with %d kcal, want 40", created.Calories)
		}
		rec = e.patch(fmt.Sprintf("/api/v1/entries/%d", created.ID), tok, `{"protein_g":null}`)
		var after v1Entry
		decodeJSON(t, rec, &after)
		if after.Calories != 0 || e.entryAmount(created.ID) != 0 {
			t.Errorf("after clearing protein: response %d kcal, stored %d; want 0", after.Calories, e.entryAmount(created.ID))
		}
	})
	t.Run("spa", func(t *testing.T) {
		id := e.insertEntry(`INSERT INTO calorie_entries (user_id, entry_date, amount, protein_g) VALUES ($1,'2026-12-01',40,10) RETURNING id`)
		if rec := e.spaUpdateEntry(id, `{"protein_g":null}`); rec.Code != http.StatusOK {
			t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
		}
		if got := e.entryAmount(id); got != 0 {
			t.Errorf("stored amount = %d after clearing every macro, want 0", got)
		}
	})
	t.Run("calories-only entry keeps its calories", func(t *testing.T) {
		id := e.insertEntry(`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name) VALUES ($1,'2026-12-01',300,'Soup') RETURNING id`)
		if rec := e.spaUpdateEntry(id, `{"name":"Tomato soup","fiber_g":null}`); rec.Code != http.StatusOK {
			t.Fatalf("spa rename: %d %s", rec.Code, rec.Body.String())
		}
		if got := e.entryAmount(id); got != 300 {
			t.Errorf("spa: a rename zeroed a calories-only entry: %d, want 300", got)
		}
		if rec := e.patch(fmt.Sprintf("/api/v1/entries/%d", id), tok, `{"name":"Soup","protein_g":null}`); rec.Code != http.StatusOK {
			t.Fatalf("v1 rename: %d %s", rec.Code, rec.Body.String())
		}
		if got := e.entryAmount(id); got != 300 {
			t.Errorf("v1: a rename zeroed a calories-only entry: %d, want 300", got)
		}
	})
}

// DATA-6: tracking a saved food used its stored amount as is. On an auto-calc
// account the calories now come from the (multiplied) macros, as when the same
// macros are logged directly.
func TestTrackSavedFoodAppliesAutoCalc(t *testing.T) {
	e := newV1Env(t)
	e.enableAutoCalc()
	var foodID int
	if err := e.Pool.QueryRow(e.Ctx, `INSERT INTO saved_foods (user_id, name, amount, protein_g) VALUES ($1,'Shake',NULL,25) RETURNING id`, e.UserID).Scan(&foodID); err != nil {
		t.Fatal(err)
	}

	h := &SavedFoodsHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	req := withChiParam(e.sessionRequest(http.MethodPost, "/api/saved-foods/x/track",
		strings.NewReader(`{"entry_date":"2026-12-01","quantity":2}`), e.UserID), "id", strconv.Itoa(foodID))
	rec := httptest.NewRecorder()
	h.Track(rec, req)
	var spa struct {
		Entry struct {
			Amount int `json:"amount"`
		} `json:"entry"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &spa)
	if rec.Code != http.StatusOK || spa.Entry.Amount != 200 {
		t.Errorf("SPA track x2 of 25 g protein: %d amount=%d, want 200 kcal (%s)", rec.Code, spa.Entry.Amount, rec.Body.String())
	}

	tok := e.token(service.ScopeEntriesWrite)
	rec = e.post(fmt.Sprintf("/api/v1/saved-foods/%d/track", foodID), tok, `{"date":"2026-12-01"}`)
	var v1e v1Entry
	decodeJSON(t, rec, &v1e)
	if v1e.Calories != 100 {
		t.Errorf("v1 track of 25 g protein: %d kcal, want 100", v1e.Calories)
	}
}

// DATA-23: GET /api/v1/days judged a day after today as finished.
func TestV1DaysFutureDayIsNotOver(t *testing.T) {
	e := newV1Env(t)
	tok := e.token(service.ScopeEntriesRead)
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET macros_enabled = '{"protein":true}',
		macro_goals = '{"protein":100,"protein_mode":"target"}', goal_threshold = 10 WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	today := time.Now().UTC().Format("2006-01-02") // the harness user is on UTC
	tomorrow := time.Now().UTC().AddDate(0, 0, 1).Format("2006-01-02")
	for _, d := range []string{today, tomorrow} {
		if _, err := e.Pool.Exec(e.Ctx, `INSERT INTO calorie_entries (user_id, entry_date, amount, protein_g) VALUES ($1,$2,200,20)`, e.UserID, d); err != nil {
			t.Fatal(err)
		}
	}
	d := e.days(tok, "from="+today+"&to="+tomorrow)
	if len(d.Data) != 2 || d.Data[0].Status != "pending" || d.Data[1].Status != "pending" {
		t.Errorf("statuses = %v, want today and tomorrow both pending (protein target not yet met)", statuses(d))
	}
}

// DATA-24: /overview?user= built its range on the viewer's today but read
// todayTotal on the friend's: a friend a calendar day ahead got todayTotal 0.
func TestOverviewLinkedFriendAheadCountsTheirToday(t *testing.T) {
	e := newV1Env(t)
	friend, _ := e.seedUser("-friend")
	e.setTimezone(e.UserID, "Pacific/Pago_Pago") // UTC-11
	e.setTimezone(friend, "Pacific/Kiritimati")  // UTC+14: always a date ahead
	e.link(e.UserID, friend, allShares(), allShares())
	friendToday := service.FormatDateInTz(time.Now(), "Pacific/Kiritimati")
	e.addEntry(friend, friendToday, 1800)

	h := &EntriesHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	req := e.sessionRequest(http.MethodGet, "/overview?user="+strconv.Itoa(friend), nil, e.UserID)
	rec := httptest.NewRecorder()
	middleware.RequireLinkAuth(e.Pool, service.ShareNutrition)(http.HandlerFunc(h.Overview)).ServeHTTP(rec, req)
	var out struct {
		TodayTotal int    `json:"todayTotal"`
		TodayStr   string `json:"todayStr"`
		Range      struct {
			End string `json:"end"`
		} `json:"range"`
	}
	decodeJSON(t, rec, &out)
	if out.TodayTotal != 1800 || out.Range.End != friendToday {
		t.Errorf("todayTotal=%d range.end=%s, want 1800 and the friend's today %s", out.TodayTotal, out.Range.End, friendToday)
	}
}

// planUser gives the harness user complete body metrics and returns the
// model.User a session would carry.
func planUser(t *testing.T, e *v1Env) *model.User {
	t.Helper()
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET weight_unit='kg', height_cm=180, birth_year=1990, sex='male', activity_level='moderate', timezone='UTC' WHERE id=$1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	u, err := middleware.GetUserByID(e.Ctx, e.Pool, e.UserID)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func planCall(e *v1Env, u *model.User, method, path, body string, fn func(*PlanHandler, http.ResponseWriter, *http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req = req.WithContext(middleware.WithTestUser(req.Context(), u))
	rec := httptest.NewRecorder()
	fn(&PlanHandler{Pool: e.Pool}, rec, req)
	return rec
}

func (e *v1Env) macroGoals() map[string]any {
	e.t.Helper()
	var raw []byte
	if err := e.Pool.QueryRow(e.Ctx, `SELECT macro_goals FROM users WHERE id=$1`, e.UserID).Scan(&raw); err != nil {
		e.t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return m
}

// DATA-7: apply-budget wrote whatever the plan computed — 118,213 kcal for a
// steep date-mode gain — as the calorie goal, outside the 1..9999 every other
// goal writer enforces. It is now refused and the goal left alone.
func TestApplyBudgetRefusesOutOfRangeBudget(t *testing.T) {
	e := newV1Env(t)
	u := planUser(t, e)
	today := time.Now().UTC().Format("2006-01-02")
	if _, err := service.UpsertWeightEntry(e.Ctx, e.Pool, e.UserID, today, 80, service.KeepBodyFat); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET macro_goals='{"calories":2000}' WHERE id=$1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	tok := e.allScopesToken()
	target := time.Now().UTC().AddDate(0, 0, 8).Format("2006-01-02")
	if rec := e.put("/api/v1/plan/goal", tok, `{"target_weight":200,"pace_mode":"date","target_date":"`+target+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("goal: %d %s", rec.Code, rec.Body.String())
	}

	requireProblemType(t, e.post("/api/v1/plan/goal/apply-budget", tok, ""), http.StatusConflict, "budget-out-of-range")
	if rec := planCall(e, u, http.MethodPost, "/plan/goal/apply-budget", "", (*PlanHandler).ApplyBudget); rec.Code != http.StatusBadRequest {
		t.Errorf("SPA apply-budget: %d %s, want 400", rec.Code, rec.Body.String())
	}
	if got := e.macroGoals()["calories"]; got != float64(2000) {
		t.Errorf("calorie goal = %v after a refused apply-budget, want 2000 untouched", got)
	}
}

// DATA-8: apply-budget wrote back the whole macro_goals the request was
// authenticated with, reverting a goal saved in the meantime. Only calories
// may change, on the row as committed — including a row holding JSON null.
func TestApplyBudgetKeepsOtherMacroGoals(t *testing.T) {
	e := newV1Env(t)
	u := planUser(t, e)
	if _, err := service.UpsertWeightEntry(e.Ctx, e.Pool, e.UserID, time.Now().UTC().Format("2006-01-02"), 90, service.KeepBodyFat); err != nil {
		t.Fatal(err)
	}
	if rec := planCall(e, u, http.MethodPut, "/plan/goal", `{"target_weight":80,"pace_mode":"rate","rate_per_week":0.5}`, (*PlanHandler).UpsertGoal); rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	// The request authenticated with protein=100; a Settings save committed
	// protein=150 before apply-budget wrote.
	u.MacroGoals = []byte(`{"protein":100}`)
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET macro_goals='{"protein":150}' WHERE id=$1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	if rec := planCall(e, u, http.MethodPost, "/plan/goal/apply-budget", "", (*PlanHandler).ApplyBudget); rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	g := e.macroGoals()
	if g["protein"] != float64(150) || g["calories"] == nil {
		t.Errorf("macro_goals after apply-budget = %v, want protein 150 kept and calories set", g)
	}

	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET macro_goals='null'::jsonb WHERE id=$1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	if rec := planCall(e, u, http.MethodPost, "/plan/goal/apply-budget", "", (*PlanHandler).ApplyBudget); rec.Code != http.StatusOK {
		t.Fatalf("apply-budget over a JSON-null macro_goals: %d %s", rec.Code, rec.Body.String())
	}
	if e.macroGoals()["calories"] == nil {
		t.Errorf("no calories written over a JSON-null macro_goals")
	}
}

// DATA-10: a future-dated weight (a mistyped year) became the current weight,
// and GET /plan then marked the goal achieved for good.
func TestPlanIgnoresFutureDatedWeight(t *testing.T) {
	e := newV1Env(t)
	u := planUser(t, e)
	now := time.Now().UTC()
	if _, err := service.UpsertWeightEntry(e.Ctx, e.Pool, e.UserID, now.Format("2006-01-02"), 90, service.KeepBodyFat); err != nil {
		t.Fatal(err)
	}
	future := now.AddDate(1, 0, 0).Format("2006-01-02")
	if _, err := service.UpsertWeightEntry(e.Ctx, e.Pool, e.UserID, future, 79, service.KeepBodyFat); err != nil {
		t.Fatal(err)
	}
	rec := planCall(e, u, http.MethodPut, "/plan/goal", `{"target_weight":80,"pace_mode":"rate","rate_per_week":0.5}`, (*PlanHandler).UpsertGoal)
	var saved struct {
		Goal model.WeightGoal `json:"goal"`
	}
	decodeJSON(t, rec, &saved)
	if saved.Goal.StartWeight != 90 {
		t.Errorf("goal start weight = %v, want today's 90 (not the future 79)", saved.Goal.StartWeight)
	}

	rec = planCall(e, u, http.MethodGet, "/plan", "", (*PlanHandler).Get)
	var resp struct {
		CurrentWeight *float64          `json:"currentWeight"`
		Goal          *model.WeightGoal `json:"goal"`
		Series        []struct {
			Date string `json:"date"`
		} `json:"series"`
	}
	decodeJSON(t, rec, &resp)
	if resp.CurrentWeight == nil || *resp.CurrentWeight != 90 {
		got := "null"
		if resp.CurrentWeight != nil {
			got = strconv.FormatFloat(*resp.CurrentWeight, 'f', -1, 64)
		}
		t.Errorf("currentWeight = %s, want 90", got)
	}
	if resp.Goal == nil || resp.Goal.Status != "active" {
		t.Errorf("goal = %+v, want still active", resp.Goal)
	}
	for _, p := range resp.Series {
		if p.Date > now.Format("2006-01-02") {
			t.Errorf("series holds the future reading %s", p.Date)
		}
	}
}
