package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

// GET/PATCH /me, the parity half (plan B2, tests 1–5): goals, modes, toggles,
// threshold, auto-calc, features and onboarding, against a real database.

// seedGoals gives the env's user the plan's non-default settings: calorie goal
// 2000 in TARGET mode (default limit), protein 150 in LIMIT mode (default
// target), protein on, threshold 15. daily_goal is NULL so GetCalorieGoal's
// fallback to that column cannot stand in for a lost macro_goals.calories.
func (e *v1Env) seedGoals() {
	e.t.Helper()
	if _, err := e.Pool.Exec(e.Ctx, `
		UPDATE users SET
			macros_enabled = '{"protein":true}',
			macro_goals = '{"calories":2000,"protein":150,"calories_mode":"target","protein_mode":"limit"}',
			goal_threshold = 15, daily_goal = NULL
		WHERE id = $1`, e.UserID); err != nil {
		e.t.Fatalf("seeding goals: %v", err)
	}
}

func (e *v1Env) me(token string) v1Me {
	e.t.Helper()
	rec := e.get("/api/v1/me", token)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("GET /me: status %d (%s)", rec.Code, rec.Body.String())
	}
	requireSchema(e.t, rec, "Me")
	var me v1Me
	decodeJSON(e.t, rec, &me)
	return me
}

func (e *v1Env) patchMe(token, body string) v1Me {
	e.t.Helper()
	rec := e.patch("/api/v1/me", token, body)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("PATCH /me %s: status %d (%s)", body, rec.Code, rec.Body.String())
	}
	requireSchema(e.t, rec, "Me")
	var me v1Me
	decodeJSON(e.t, rec, &me)
	return me
}

func intIs(p *int, want int) bool { return p != nil && *p == want }

// Test 1: the stored, non-default values read back.
func TestMeReadsStoredGoals(t *testing.T) {
	e := newV1Env(t)
	e.seedGoals()
	u := e.me(e.token(service.ScopeEntriesRead)).User

	if !intIs(u.Goals.Calories, 2000) || !intIs(u.Goals.Protein, 150) {
		t.Errorf("goals = calories %v protein %v, want 2000, 150", u.Goals.Calories, u.Goals.Protein)
	}
	if u.GoalModes.Calories != "target" || u.GoalModes.Protein != "limit" {
		t.Errorf("goal_modes = %+v, want calories target, protein limit", u.GoalModes)
	}
	if u.GoalThreshold != 15 || !u.Enabled.Protein || !u.Enabled.Calories {
		t.Errorf("threshold %d, enabled %+v; want 15, calories and protein on", u.GoalThreshold, u.Enabled)
	}
}

// Test 2 (M-B2-1): a PATCH merges into the stored settings. Changing fat must
// leave calories, protein, both modes and the threshold exactly as stored.
func TestPatchMeGoalsMerges(t *testing.T) {
	e := newV1Env(t)
	e.seedGoals()
	tok := e.token(service.ScopeSettingsWrite)

	u := e.patchMe(tok, `{"goals":{"fat":70}}`).User
	if !intIs(u.Goals.Fat, 70) {
		t.Errorf("goals.fat = %v, want 70", u.Goals.Fat)
	}
	if !intIs(u.Goals.Calories, 2000) || !intIs(u.Goals.Protein, 150) {
		t.Errorf("goals.calories = %v, goals.protein = %v; want 2000 and 150 untouched", u.Goals.Calories, u.Goals.Protein)
	}
	if u.GoalModes.Calories != "target" || u.GoalModes.Protein != "limit" {
		t.Errorf("goal_modes = %+v; want calories target and protein limit untouched", u.GoalModes)
	}
	if u.GoalThreshold != 15 || !u.Enabled.Protein {
		t.Errorf("threshold %d, protein enabled %v; want 15 and true untouched", u.GoalThreshold, u.Enabled.Protein)
	}
	// The response is re-read from the database; so is this.
	if again := e.me(tok).User; !intIs(again.Goals.Protein, 150) || !intIs(again.Goals.Fat, 70) {
		t.Errorf("GET /me after PATCH: protein %v fat %v", again.Goals.Protein, again.Goals.Fat)
	}
}

// Test 3: an explicit null clears that goal only.
func TestPatchMeGoalNullClearsOnlyThatGoal(t *testing.T) {
	e := newV1Env(t)
	e.seedGoals()
	tok := e.token(service.ScopeSettingsWrite)

	u := e.patchMe(tok, `{"goals":{"protein":null}}`).User
	if u.Goals.Protein != nil {
		t.Errorf("goals.protein = %d, want null", *u.Goals.Protein)
	}
	if !intIs(u.Goals.Calories, 2000) || u.GoalModes.Protein != "limit" {
		t.Errorf("calories %v, protein mode %q; want 2000 and limit untouched", u.Goals.Calories, u.GoalModes.Protein)
	}
}

// Clearing the calorie goal sticks even when the legacy daily_goal column is
// set: GetCalorieGoal falls back to that column, so it is cleared too.
func TestPatchMeCalorieGoalNullClearsTheLegacyColumn(t *testing.T) {
	e := newV1Env(t)
	e.seedGoals()
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET daily_goal = 1800 WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	u := e.patchMe(e.token(service.ScopeSettingsWrite), `{"goals":{"calories":null}}`).User
	if u.Goals.Calories != nil || u.DailyGoal != nil {
		t.Errorf("goals.calories = %v, daily_goal = %v; want both null", u.Goals.Calories, u.DailyGoal)
	}

	u = e.patchMe(e.token(service.ScopeSettingsWrite), `{"goals":{"calories":2100}}`).User
	if !intIs(u.Goals.Calories, 2100) || !intIs(u.DailyGoal, 2100) {
		t.Errorf("goals.calories = %v, daily_goal = %v; want 2100 for both", u.Goals.Calories, u.DailyGoal)
	}
}

// daily_goal sent together with macro fields: the macro merge rewrites
// macro_goals, and the calorie goal under its old name must land in that
// same write (the contract run found a 500 here: macro_goals assigned twice).
func TestPatchMeDailyGoalWithMacroFields(t *testing.T) {
	e := newV1Env(t)
	e.seedGoals()
	tok := e.token(service.ScopeSettingsWrite)
	u := e.patchMe(tok, `{"daily_goal":1750,"goals":{"protein":160},"goal_threshold":5}`).User
	if !intIs(u.Goals.Calories, 1750) || !intIs(u.DailyGoal, 1750) || !intIs(u.Goals.Protein, 160) {
		t.Errorf("goals.calories = %v, daily_goal = %v, protein = %v; want 1750, 1750, 160", u.Goals.Calories, u.DailyGoal, u.Goals.Protein)
	}
	// The contract case: both names, agreeing, with every macro field.
	u = e.patchMe(tok, `{"auto_calc_calories":false,"daily_goal":1,"enabled":{"calories":false,"carbs":false,"fat":false,"fiber":false,"protein":false,"sugar":false},"features":{"body_fat":false,"notes":false,"todos":false},"goal_modes":{"calories":"limit"},"goal_threshold":0,"goals":{"calories":1,"protein":1}}`).User
	if !intIs(u.Goals.Calories, 1) || !intIs(u.DailyGoal, 1) {
		t.Errorf("goals.calories = %v, daily_goal = %v; want 1 for both", u.Goals.Calories, u.DailyGoal)
	}
	u = e.patchMe(tok, `{"daily_goal":null,"enabled":{"protein":true}}`).User
	if u.Goals.Calories != nil || u.DailyGoal != nil {
		t.Errorf("goals.calories = %v, daily_goal = %v; want both null", u.Goals.Calories, u.DailyGoal)
	}
}

// Test 4: switching carbs off turns auto-calc off; asking for auto-calc with
// fat off is a 422 auto-calc-requires-macros.
func TestPatchMeAutoCalc(t *testing.T) {
	e := newV1Env(t)
	e.seedGoals()
	tok := e.token(service.ScopeSettingsWrite)

	me := e.patchMe(tok, `{"enabled":{"carbs":true,"fat":true},"auto_calc_calories":true}`)
	if !me.Features.AutoCalcCalories {
		t.Fatalf("auto_calc_calories = false after enabling P, C, F and asking for it")
	}
	me = e.patchMe(tok, `{"enabled":{"carbs":false}}`)
	if me.Features.AutoCalcCalories || me.User.Enabled.Carbs {
		t.Errorf("after switching carbs off: auto-calc %v, carbs %v; want both false",
			me.Features.AutoCalcCalories, me.User.Enabled.Carbs)
	}

	e.patchMe(tok, `{"enabled":{"carbs":true,"fat":false}}`)
	rec := e.patch("/api/v1/me", tok, `{"auto_calc_calories":true}`)
	p := requireProblem(t, rec, http.StatusUnprocessableEntity)
	if !strings.HasSuffix(p.Type, "/auto-calc-requires-macros") {
		t.Errorf("type = %q, want .../auto-calc-requires-macros", p.Type)
	}
	// The same request enabling fat alongside is fine.
	if me := e.patchMe(tok, `{"enabled":{"fat":true},"auto_calc_calories":true}`); !me.Features.AutoCalcCalories {
		t.Error("auto-calc did not turn on with fat enabled in the same request")
	}
}

// Test 5: invalid values are 422, and a rejected body writes nothing at all.
func TestPatchMeGoalsRejectsInvalid(t *testing.T) {
	e := newV1Env(t)
	e.seedGoals()
	tok := e.token(service.ScopeSettingsWrite)

	for _, body := range []string{
		`{"goal_threshold":100}`,
		`{"goal_threshold":-1}`,
		`{"goal_modes":{"protein":"max"}}`,
		`{"goal_modes":{"protein":null}}`,
		`{"enabled":{"fat":null}}`,
		`{"goals":{"fat":0}}`,
		`{"goals":{"fat":10000}}`,
		`{"onboarding_completed":false}`,
		`{"daily_goal":1800,"goals":{"calories":2000}}`,
		// valid timezone, invalid threshold: nothing may be written
		`{"timezone":"Europe/Berlin","goal_threshold":100}`,
	} {
		t.Run(body, func(t *testing.T) {
			p := requireProblem(t, e.patch("/api/v1/me", tok, body), http.StatusUnprocessableEntity)
			if len(p.InvalidParams) == 0 {
				t.Error("422 names no invalid parameter")
			}
		})
	}
	u := e.me(tok).User
	if u.Timezone != "UTC" || u.GoalThreshold != 15 || u.GoalModes.Protein != "limit" {
		t.Errorf("a rejected PATCH wrote something: tz %q threshold %d protein mode %q",
			u.Timezone, u.GoalThreshold, u.GoalModes.Protein)
	}
}

// features.* write the same columns as the session toggles, and a body made
// only of parity fields is not "no updatable fields".
func TestPatchMeFeatures(t *testing.T) {
	e := newV1Env(t)
	tok := e.token(service.ScopeSettingsWrite)

	me := e.patchMe(tok, `{"features":{"todos":true,"notes":false,"body_fat":true}}`)
	if !me.Features.Todos || me.Features.Notes || !me.Features.BodyFat {
		t.Errorf("features = %+v, want todos on, notes off, body fat on", me.Features)
	}
	me = e.patchMe(tok, `{"goal_threshold":0}`)
	if me.User.GoalThreshold != 0 || !me.Features.Todos {
		t.Errorf("threshold %d, todos %v; want 0 and todos untouched", me.User.GoalThreshold, me.Features.Todos)
	}

	// A features object that switches nothing is no update at all: a 400,
	// not an UPDATE with an empty SET list.
	requireProblem(t, e.patch("/api/v1/me", tok, `{"features":{}}`), http.StatusBadRequest)
	// A null toggle is not "absent": the field is not nullable, so it is a
	// 422 naming it (API-36) rather than a silent no-op.
	requireProblem(t, e.patch("/api/v1/me", tok, `{"features":{"todos":null}}`), http.StatusUnprocessableEntity)
}

// A goals change is broadcast as settings-change in the session Macros
// handler's payload shape, so an open web tab refreshes its goals.
func TestPatchMeGoalsBroadcastsSettingsChange(t *testing.T) {
	e := newV1Env(t)
	e.seedGoals()
	b := sse.NewBroker(nil) // no pool: SendEvent delivers synchronously
	h := &V1Handler{Pool: e.Pool, BuildVersion: "test", Broker: b}
	r := chi.NewRouter()
	r.Mount("/api/v1", h.MountAPIV1(e.Pool))
	e.Router = r
	ch := b.Subscribe(e.UserID)
	defer b.Unsubscribe(e.UserID, ch)

	e.patchMe(e.token(service.ScopeSettingsWrite), `{"goals":{"fat":70}}`)
	var msg string
	select {
	case m := <-ch:
		msg = string(m)
	default:
		t.Fatal("no event was broadcast")
	}
	if !strings.HasPrefix(msg, "event: settings-change\n") {
		t.Fatalf("event = %q, want settings-change", msg)
	}
	for _, want := range []string{`"fat":70`, `"protein":150`, `"calories_mode":"target"`, `"goalThreshold":15`, `"dailyGoal":2000`, `"enabledMacros":["protein"]`} {
		if !strings.Contains(msg, want) {
			t.Errorf("payload lacks %s: %s", want, msg)
		}
	}

	// A features-only change is not a goals change: nothing is broadcast.
	e.patchMe(e.token(service.ScopeSettingsWrite), `{"features":{"notes":true}}`)
	select {
	case m := <-ch:
		t.Errorf("a features-only PATCH broadcast %q", m)
	default:
	}
}

// onboarding_completed keeps the FIRST completion time, as the session's
// POST /api/onboarding/complete does.
func TestPatchMeOnboardingKeepsTheFirstCompletion(t *testing.T) {
	e := newV1Env(t)
	tok := e.token(service.ScopeSettingsWrite)
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET onboarding_completed_at = NULL WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	if e.me(tok).User.OnboardingCompleted {
		t.Fatal("fresh account reads as onboarded")
	}
	if !e.patchMe(tok, `{"onboarding_completed":true}`).User.OnboardingCompleted {
		t.Fatal("onboarding_completed did not turn true")
	}

	first := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET onboarding_completed_at = $2 WHERE id = $1`, e.UserID, first); err != nil {
		t.Fatal(err)
	}
	e.patchMe(tok, `{"onboarding_completed":true}`)
	var got time.Time
	if err := e.Pool.QueryRow(e.Ctx, `SELECT onboarding_completed_at FROM users WHERE id = $1`, e.UserID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if !got.Equal(first) {
		t.Errorf("onboarding_completed_at = %v, want the first completion %v", got, first)
	}
}

// `ai` is the dashboard's allowance: the account's own usable key (provider,
// key and model, as the estimate needs them) with a cap of 5
// and 2 used today reads {2, 5, 3}; no key at all reads a cap of 0.
func TestMeReportsAIUsage(t *testing.T) {
	e := newV1Env(t)
	clearAIEnv(t)
	entries := &EntriesHandler{Pool: e.Pool, Cfg: &config.Config{AIKeyEncryptSecret: testAISecret}, Settings: database.NewSettingsCache(e.Pool)}
	h := &V1Handler{Pool: e.Pool, BuildVersion: "test", AIUsage: entries.AIUsageV1}
	r := chi.NewRouter()
	r.Mount("/api/v1", h.MountAPIV1(e.Pool))
	e.Router = r
	tok := e.token(service.ScopeEntriesRead)

	u := e.me(tok).User
	if u.AI.UsedToday != 0 || !intIs(u.AI.DailyLimit, 0) || !intIs(u.AI.Remaining, 0) {
		t.Errorf("no key: ai = %+v, want used 0, limit 0, remaining 0", u.AI)
	}

	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET ai_key = $2, preferred_ai_provider = 'openai', ai_model = 'gpt-4o-mini', ai_daily_limit = 5 WHERE id = $1`,
		e.UserID, service.EncryptApiKey("sk-test", testAISecret)); err != nil {
		t.Fatal(err)
	}
	today := service.FormatDateInTz(time.Now(), "UTC")
	if _, err := e.Pool.Exec(e.Ctx,
		`INSERT INTO ai_usage (user_id, usage_date, request_count) VALUES ($1, $2, 2)`, e.UserID, today); err != nil {
		t.Fatal(err)
	}
	u = e.me(tok).User
	if u.AI.UsedToday != 2 || !intIs(u.AI.DailyLimit, 5) || !intIs(u.AI.Remaining, 3) {
		t.Errorf("own key, cap 5, 2 used: ai = used %d limit %v remaining %v", u.AI.UsedToday, u.AI.DailyLimit, u.AI.Remaining)
	}

	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET ai_daily_limit = NULL WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	if u = e.me(tok).User; u.AI.DailyLimit != nil || u.AI.Remaining != nil {
		t.Errorf("own key, no cap: limit %v remaining %v, want null (unlimited)", u.AI.DailyLimit, u.AI.Remaining)
	}
}

// legacyDailyGoal reads the users.daily_goal column itself, which
// service.GetCalorieGoal falls back to when macro_goals has no calories.
func (e *v1Env) legacyDailyGoal() *int {
	e.t.Helper()
	var g *int
	if err := e.Pool.QueryRow(e.Ctx, `SELECT daily_goal FROM users WHERE id = $1`, e.UserID).Scan(&g); err != nil {
		e.t.Fatal(err)
	}
	return g
}

// postSettingsMacros sends the web Settings -> Goals form.
func (e *v1Env) postSettingsMacros(body string) {
	e.t.Helper()
	user, err := middleware.GetUserByID(e.Ctx, e.Pool, e.UserID)
	if err != nil {
		e.t.Fatal(err)
	}
	sh := &SettingsHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	req := httptest.NewRequest(http.MethodPost, "/settings/macros", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(middleware.WithTestUser(e.Ctx, user))
	rec := httptest.NewRecorder()
	sh.Macros(rec, req)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("POST /settings/macros: status %d, body %s", rec.Code, rec.Body.String())
	}
}

// A calorie goal set through PATCH /api/v1/me {"goals":{"calories":N}} and
// then cleared in the web Settings must stay cleared. The v1 write also stored
// N in the legacy daily_goal column; Settings rewrites macro_goals only, so
// GetCalorieGoal fell back to the column and the goal was back at once.
func TestCalorieGoalClearedInSettingsStaysCleared(t *testing.T) {
	e := newV1Env(t)
	if rec := e.patch("/api/v1/me", e.allScopesToken(), `{"goals":{"calories":2000}}`); rec.Code != http.StatusOK {
		t.Fatalf("PATCH goals.calories: status %d, body %s", rec.Code, rec.Body.String())
	}
	e.postSettingsMacros(`{"calories_enabled":true}`)

	after, err := middleware.GetUserByID(e.Ctx, e.Pool, e.UserID)
	if err != nil {
		t.Fatal(err)
	}
	mu := service.ParseMacroUser(after.MacrosEnabled, after.MacroGoals, after.DailyGoal, after.GoalThreshold)
	if g := service.GetCalorieGoal(mu); g != nil {
		t.Errorf("calorie goal after clearing it in Settings = %d, want none", *g)
	}
}

// Each half of the fix on its own. The v1 write keeps the goal in macro_goals
// only ...
func TestPatchMeGoalsCaloriesLeavesTheLegacyColumnEmpty(t *testing.T) {
	e := newV1Env(t)
	u := e.patchMe(e.token(service.ScopeSettingsWrite), `{"goals":{"calories":2000}}`).User
	if !intIs(u.Goals.Calories, 2000) {
		t.Fatalf("goals.calories = %v, want 2000", u.Goals.Calories)
	}
	if g := e.legacyDailyGoal(); g != nil {
		t.Errorf("users.daily_goal = %d after a goals.calories write; want NULL (the goal lives in macro_goals)", *g)
	}
}

// ... and Settings clears a legacy value a row already carries.
func TestSettingsMacrosClearsTheLegacyDailyGoal(t *testing.T) {
	e := newV1Env(t)
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET daily_goal = 1800, macro_goals = '{}'::jsonb WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	e.postSettingsMacros(`{"calories_enabled":true,"calorie_goal":"2100"}`)
	if g := e.legacyDailyGoal(); g != nil {
		t.Errorf("users.daily_goal = %d after saving Settings -> Goals; want NULL", *g)
	}
}
