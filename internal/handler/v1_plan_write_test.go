package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"schautrack/internal/service"
)

// DB-backed tests for the v1 plan writes (parity contract, B3), numbered as in
// the plan's B3 test list. Skipped unless TEST_DATABASE_URL is set.

// planView is the part of the plan payload the tests read.
type planViewResp struct {
	Unit    string `json:"unit"`
	Metrics struct {
		HeightCm      *float64 `json:"heightCm"`
		BirthYear     *int     `json:"birthYear"`
		Sex           *string  `json:"sex"`
		ActivityLevel *string  `json:"activityLevel"`
	} `json:"metrics"`
	Goal *struct {
		TargetWeight float64  `json:"target_weight"`
		RatePerWeek  *float64 `json:"rate_per_week"`
		PaceMode     string   `json:"pace_mode"`
		Status       string   `json:"status"`
	} `json:"goal"`
	Computed *struct {
		BudgetKcal int `json:"budgetKcal"`
	} `json:"computed"`
}

func (e *v1Env) put(path, token, body string) *httptest.ResponseRecorder {
	return e.do(call{Method: http.MethodPut, Path: path, Token: token, Body: body})
}

// readPlan decodes a 200 plan response and checks it against the spec.
func readPlan(t *testing.T, rec *httptest.ResponseRecorder) planViewResp {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	requireSchema(t, rec, "Plan")
	var p planViewResp
	decodeJSON(t, rec, &p)
	return p
}

// seedPlanUser gives the env's user a unit, a weight logged today, and
// complete body metrics.
func (e *v1Env) seedPlanUser(unit string, weight float64) {
	e.t.Helper()
	if _, err := e.Pool.Exec(e.Ctx, `
		UPDATE users SET weight_unit = $2, height_cm = 180, birth_year = 1990, sex = 'male',
			activity_level = 'moderate' WHERE id = $1`, e.UserID, unit); err != nil {
		e.t.Fatal(err)
	}
	today := service.FormatDateInTz(planClock(), "UTC")
	if _, err := e.Pool.Exec(e.Ctx,
		`INSERT INTO weight_entries (user_id, entry_date, weight) VALUES ($1, $2, $3)`, e.UserID, today, weight); err != nil {
		e.t.Fatal(err)
	}
}

// Test 5: an lb account's goal is stored and echoed in lb, unconverted.
func TestV1PlanGoalRoundTripsInPounds(t *testing.T) {
	e := newV1Env(t)
	e.seedPlanUser("lb", 180)
	tok := e.token(service.ScopePlanWrite)

	p := readPlan(t, e.put("/api/v1/plan/goal", tok, `{"target_weight":165,"pace_mode":"rate","rate_per_week":1}`))
	if p.Goal == nil || p.Goal.TargetWeight != 165 || p.Goal.RatePerWeek == nil || *p.Goal.RatePerWeek != 1 {
		t.Fatalf("PUT response goal = %+v, want 165 lb at 1 lb/week", p.Goal)
	}
	p = readPlan(t, e.get("/api/v1/plan", tok))
	if p.Unit != "lb" || p.Goal == nil || p.Goal.TargetWeight != 165 || *p.Goal.RatePerWeek != 1 {
		t.Errorf("GET /plan goal = %+v (unit %s), want 165 lb at 1 lb/week", p.Goal, p.Unit)
	}
}

// Test 6: the same for kg.
func TestV1PlanGoalRoundTripsInKilograms(t *testing.T) {
	e := newV1Env(t)
	e.seedPlanUser("kg", 80)
	tok := e.token(service.ScopePlanWrite)

	readPlan(t, e.put("/api/v1/plan/goal", tok, `{"target_weight":75,"pace_mode":"rate","rate_per_week":0.5}`))
	p := readPlan(t, e.get("/api/v1/plan", tok))
	if p.Goal == nil || p.Goal.TargetWeight != 75 || p.Goal.RatePerWeek == nil || *p.Goal.RatePerWeek != 0.5 {
		t.Errorf("GET /plan goal = %+v, want 75 kg at 0.5 kg/week", p.Goal)
	}
}

// PUT /plan/goal refusals: no weight yet is 409, a bad goal is 422.
func TestV1PlanGoalRefusals(t *testing.T) {
	e := newV1Env(t)
	tok := e.token(service.ScopePlanWrite)

	requireProblemType(t, e.put("/api/v1/plan/goal", tok, `{"target_weight":75,"pace_mode":"rate","rate_per_week":0.5}`),
		http.StatusConflict, "no-current-weight")

	e.seedPlanUser("kg", 80)
	for _, body := range []string{
		`{"target_weight":0,"pace_mode":"rate","rate_per_week":0.5}`,
		`{"target_weight":75,"pace_mode":"sprint","rate_per_week":0.5}`,
		`{"target_weight":75,"pace_mode":"rate"}`,
		`{"target_weight":75,"pace_mode":"date","target_date":"2000-01-01"}`,
	} {
		requireProblem(t, e.put("/api/v1/plan/goal", tok, body), http.StatusUnprocessableEntity)
	}
	if p := readPlan(t, e.get("/api/v1/plan", tok)); p.Goal != nil {
		t.Errorf("a refused PUT stored a goal: %+v", p.Goal)
	}
}

// Test 7: DELETE abandons the goal; with none left it is 404.
func TestV1PlanGoalDelete(t *testing.T) {
	e := newV1Env(t)
	e.seedPlanUser("kg", 80)
	tok := e.token(service.ScopePlanWrite)

	readPlan(t, e.put("/api/v1/plan/goal", tok, `{"target_weight":75,"pace_mode":"rate","rate_per_week":0.5}`))
	if p := readPlan(t, e.del("/api/v1/plan/goal", tok)); p.Goal != nil {
		t.Errorf("DELETE response still has a goal: %+v", p.Goal)
	}
	if p := readPlan(t, e.get("/api/v1/plan", tok)); p.Goal != nil {
		t.Errorf("GET /plan after DELETE has a goal: %+v", p.Goal)
	}
	requireProblem(t, e.del("/api/v1/plan/goal", tok), http.StatusNotFound)
}

// PUT /plan/metrics replaces all four; DELETE clears them.
func TestV1PlanMetricsReplaceAndClear(t *testing.T) {
	e := newV1Env(t)
	tok := e.token(service.ScopePlanWrite)

	p := readPlan(t, e.put("/api/v1/plan/metrics", tok,
		`{"height_cm":182.5,"birth_year":1985,"sex":"female","activity_level":"active"}`))
	m := p.Metrics
	if m.HeightCm == nil || *m.HeightCm != 182.5 || m.BirthYear == nil || *m.BirthYear != 1985 ||
		m.Sex == nil || *m.Sex != "female" || m.ActivityLevel == nil || *m.ActivityLevel != "active" {
		t.Fatalf("metrics = %+v, want 182.5/1985/female/active", m)
	}

	// Absent fields are cleared: this is a replace, not the web's merge.
	m = readPlan(t, e.put("/api/v1/plan/metrics", tok, `{"height_cm":170}`)).Metrics
	if m.HeightCm == nil || *m.HeightCm != 170 || m.BirthYear != nil || m.Sex != nil || m.ActivityLevel != nil {
		t.Errorf("after a height-only PUT, metrics = %+v, want 170 and the rest null", m)
	}

	requireProblem(t, e.put("/api/v1/plan/metrics", tok, `{"sex":"unknown"}`), http.StatusUnprocessableEntity)
	requireProblem(t, e.put("/api/v1/plan/metrics", tok, `{"height_cm":20}`), http.StatusUnprocessableEntity)
	if m := readPlan(t, e.get("/api/v1/plan", tok)).Metrics; m.HeightCm == nil || *m.HeightCm != 170 {
		t.Errorf("a refused PUT changed the metrics: %+v", m)
	}

	m = readPlan(t, e.del("/api/v1/plan/metrics", tok)).Metrics
	if m.HeightCm != nil || m.BirthYear != nil || m.Sex != nil || m.ActivityLevel != nil {
		t.Errorf("after DELETE, metrics = %+v, want all null", m)
	}
}

// Test 8: apply-budget writes the plan's budget as the calorie goal.
func TestV1PlanApplyBudget(t *testing.T) {
	e := newV1Env(t)
	e.seedPlanUser("kg", 80)
	tok := e.token(service.ScopePlanWrite, service.ScopeSettingsWrite)

	// No goal yet: nothing to apply.
	requireProblemType(t, e.post("/api/v1/plan/goal/apply-budget", tok, ""), http.StatusConflict, "no-budget")

	p := readPlan(t, e.put("/api/v1/plan/goal", tok, `{"target_weight":75,"pace_mode":"rate","rate_per_week":0.5}`))
	if p.Computed == nil || p.Computed.BudgetKcal <= 0 {
		t.Fatalf("the plan has no budget: %+v", p.Computed)
	}

	rec := e.post("/api/v1/plan/goal/apply-budget", tok, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("apply-budget = %d: %s", rec.Code, rec.Body.String())
	}
	requireSchema(t, rec, "AppliedBudget")
	var applied v1AppliedBudget
	decodeJSON(t, rec, &applied)
	if applied.Budget != p.Computed.BudgetKcal {
		t.Errorf("applied budget = %d, want the plan's %d", applied.Budget, p.Computed.BudgetKcal)
	}

	me := e.get("/api/v1/me", e.token(service.ScopeSettingsWrite))
	var got struct {
		User struct {
			Goals struct {
				Calories *int `json:"calories"`
			} `json:"goals"`
		} `json:"user"`
	}
	decodeJSON(t, me, &got)
	if got.User.Goals.Calories == nil || *got.User.Goals.Calories != p.Computed.BudgetKcal {
		t.Errorf("GET /me goals.calories = %v, want %d", got.User.Goals.Calories, p.Computed.BudgetKcal)
	}
}

// Test (c), the database half: with plan:write AND settings:write the request
// reaches the handler (its 409, not a 403); with plan:write alone it does not.
func TestV1ApplyBudgetNeedsBothScopes(t *testing.T) {
	e := newV1Env(t)
	requireProblem(t, e.post("/api/v1/plan/goal/apply-budget", e.token(service.ScopePlanWrite), ""), http.StatusForbidden)
	requireProblemType(t, e.post("/api/v1/plan/goal/apply-budget",
		e.token(service.ScopePlanWrite, service.ScopeSettingsWrite), ""), http.StatusConflict, "no-budget")
}
