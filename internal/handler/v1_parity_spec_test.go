package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"schautrack/internal/model"
	"schautrack/internal/openapi"
	"schautrack/internal/service"
)

// The parity contract (B1): the routes exist, are scoped and documented, and
// answer 501 until B2/B3 fill them in. All of them are implemented now: B2's
// routes (/days, save-as-food, /events) and the PATCH /me goal fields are tested
// in v1_{days,save_as_food,events,me_goals}_test.go, B3's link and plan writes
// in v1_{links,plan}_write_test.go. These tests drive the REAL route table
// through MountAPIV1 with the stub Auth, so what they assert about scopes is
// what production serves.

// parityRoutes is every route B1 adds that still answers 501, with the method
// and a concrete path.
var parityRoutes = []struct{ method, path string }{}

func serveParity(t *testing.T, method, path, body string, scopes ...string) *httptest.ResponseRecorder {
	t.Helper()
	router := (&V1Handler{Auth: stubAuth(1, 7, scopes...)}).MountAPIV1(nil)
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, path, nil)
	} else {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

type parityProblem struct {
	Type          string `json:"type"`
	Status        int    `json:"status"`
	RequiredScope string `json:"required_scope"`
}

func readParityProblem(t *testing.T, rec *httptest.ResponseRecorder, what string) parityProblem {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("%s: Content-Type = %q, want application/problem+json", what, ct)
	}
	var p parityProblem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatalf("%s: body is not a problem: %v (%s)", what, err, rec.Body.String())
	}
	return p
}

func requireNotImplemented(t *testing.T, rec *httptest.ResponseRecorder, what string) {
	t.Helper()
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("%s: status = %d, want 501 (%s)", what, rec.Code, rec.Body.String())
	}
	if p := readParityProblem(t, rec, what); !strings.HasSuffix(p.Type, "/not-implemented") {
		t.Errorf("%s: type = %q, want .../not-implemented", what, p.Type)
	}
}

// requireReachesHandler asserts the scope middleware let the request through:
// the handler's own 400 for an empty body, not a 403 (or a 501 stub).
func requireReachesHandler(t *testing.T, rec *httptest.ResponseRecorder, what string) {
	t.Helper()
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("%s: status = %d, want the handler's 400 for an empty body (%s)", what, rec.Code, rec.Body.String())
	}
}

func requireForbidden(t *testing.T, rec *httptest.ResponseRecorder, what, scope string) {
	t.Helper()
	if rec.Code != http.StatusForbidden {
		t.Fatalf("%s: status = %d, want 403 (%s)", what, rec.Code, rec.Body.String())
	}
	if p := readParityProblem(t, rec, what); p.RequiredScope != scope {
		t.Errorf("%s: required_scope = %q, want %q", what, p.RequiredScope, scope)
	}
}

// (a) Every new route answers 501 problem+json through the real router.
func TestParityRoutesAnswerNotImplemented(t *testing.T) {
	for _, rt := range parityRoutes {
		what := rt.method + " " + rt.path
		requireNotImplemented(t, serveParity(t, rt.method, rt.path, "", service.AllScopes()...), what)
	}
}

// The parity half of PATCH /me is validated before anything touches the
// database (the stub router has none): every bad value is a 422 naming it.
func TestPatchMeParityFieldsAreValidatedFirst(t *testing.T) {
	for body, param := range map[string]string{
		`{"goals":{"fat":0}}`:                           "goals.fat",
		`{"goals":{"calories":10000}}`:                  "goals.calories",
		`{"goal_modes":{"protein":"max"}}`:              "goal_modes.protein",
		`{"goal_modes":{"protein":null}}`:               "goal_modes.protein",
		`{"enabled":{"carbs":null}}`:                    "enabled.carbs",
		`{"goal_threshold":100}`:                        "goal_threshold",
		`{"onboarding_completed":false}`:                "onboarding_completed",
		`{"daily_goal":1800,"goals":{"calories":2000}}`: "goals.calories",
	} {
		rec := serveParity(t, http.MethodPatch, "/me", body, service.ScopeSettingsWrite)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: status %d, want 422 (%s)", body, rec.Code, rec.Body.String())
			continue
		}
		if !strings.Contains(rec.Body.String(), `"name":"`+param+`"`) {
			t.Errorf("%s: the 422 does not name %s: %s", body, param, rec.Body.String())
		}
	}
}

// (b) links:read does not write links; links:write reaches the handler. The
// same for plan:read / plan:write.
func TestParityWriteScopes(t *testing.T) {
	requireForbidden(t, serveParity(t, http.MethodPost, "/link-requests", "", service.ScopeLinksRead),
		"POST /link-requests with links:read", service.ScopeLinksWrite)
	// B3 implemented it: with links:write the request reaches the handler,
	// whose own validation answers (an empty body is a 400, before the
	// database the stub router lacks).
	requireReachesHandler(t, serveParity(t, http.MethodPost, "/link-requests", "", service.ScopeLinksWrite),
		"POST /link-requests with links:write")

	requireForbidden(t, serveParity(t, http.MethodPut, "/plan/goal", "", service.ScopePlanRead),
		"PUT /plan/goal with plan:read", service.ScopePlanWrite)
	requireReachesHandler(t, serveParity(t, http.MethodPut, "/plan/goal", "", service.ScopePlanWrite),
		"PUT /plan/goal with plan:write")

	// The write scopes imply their reads, like every other :write scope.
	if !service.ScopeSatisfies([]string{service.ScopeLinksWrite}, service.ScopeLinksRead) {
		t.Error("links:write does not satisfy links:read")
	}
	if !service.ScopeSatisfies([]string{service.ScopePlanWrite}, service.ScopePlanRead) {
		t.Error("plan:write does not satisfy plan:read")
	}
	for _, s := range []string{service.ScopeLinksWrite, service.ScopePlanWrite} {
		if !slices.Contains(service.AllScopes(), s) {
			t.Errorf("%s is not grantable", s)
		}
	}
}

// (c) The two-scope routes need BOTH scopes. Applying the budget rewrites the
// calorie goal, so plan:write alone must not reach it; save-as-food reads an
// entry, so foods:write alone must not either.
func TestParityTwoScopeRoutes(t *testing.T) {
	requireForbidden(t, serveParity(t, http.MethodPost, "/plan/goal/apply-budget", "", service.ScopePlanWrite),
		"apply-budget with plan:write only", service.ScopeSettingsWrite)
	requireForbidden(t, serveParity(t, http.MethodPost, "/plan/goal/apply-budget", "", service.ScopeSettingsWrite),
		"apply-budget with settings:write only", service.ScopePlanWrite)
	// With both scopes apply-budget reaches its handler, which needs the
	// database the stub router lacks: TestV1ApplyBudgetNeedsBothScopes covers
	// that half against Postgres.

	requireForbidden(t, serveParity(t, http.MethodPost, "/entries/1/save-as-food", "", service.ScopeFoodsWrite),
		"save-as-food with foods:write only", service.ScopeEntriesRead)
	requireForbidden(t, serveParity(t, http.MethodPost, "/entries/1/save-as-food", "", service.ScopeEntriesWrite),
		"save-as-food with entries:write only", service.ScopeFoodsWrite)
	// With both it reaches the handler, whose own validation answers (the
	// stub router has no database to look an entry up in).
	if rec := serveParity(t, http.MethodPost, "/entries/0/save-as-food", "",
		service.ScopeFoodsWrite, service.ScopeEntriesRead); rec.Code != http.StatusBadRequest {
		t.Errorf("save-as-food with both: status %d, want the handler's 400 for id 0 (%s)", rec.Code, rec.Body.String())
	}

	// The spec says the same thing the router enforces.
	doc := openapi.Build("", "")
	for path, want := range map[string][]string{
		"/plan/goal/apply-budget":    {service.ScopePlanWrite, service.ScopeSettingsWrite},
		"/entries/{id}/save-as-food": {service.ScopeFoodsWrite, service.ScopeEntriesRead},
	} {
		got := doc.Paths[path].Post.Security[0]["bearerAuth"]
		if !slices.Equal(got, want) {
			t.Errorf("spec security for POST %s = %v, want %v", path, got, want)
		}
	}
}

// /events and /days are reachable with the scopes the contract names: any
// token for the stream, entries:read for the days.
func TestParityReadScopes(t *testing.T) {
	// Any token reaches the stream handler; without a broker it says so.
	if rec := serveParity(t, http.MethodGet, "/events", "", service.ScopeTodosRead); rec.Code != http.StatusNotFound {
		t.Errorf("/events with todos:read: status %d, want the handler's 404 feature-disabled", rec.Code)
	}
	requireForbidden(t, serveParity(t, http.MethodGet, "/days?from=2026-11-01&to=2026-11-01", "", service.ScopeWeightRead),
		"/days with weight:read", service.ScopeEntriesRead)
}

// --- The DTOs and the spec --------------------------------------------------

func TestParityResponsesMatchSchema(t *testing.T) {
	checkSchema(t, "Days", v1Days{
		Data: []v1DayStat{
			{
				Date: "2026-11-01", Macros: map[string]int{"protein": 0, "carbs": 0, "fat": 0, "fiber": 0, "sugar": 0}, Status: "zero",
				Goals: []v1DayGoal{{Metric: "calories", Goal: 2000, Mode: "limit", Status: "zero"}},
			},
			{
				Date: "2026-11-02", Calories: 2300, EntryCount: 3, Status: "over_threshold",
				Macros: map[string]int{"protein": 120, "carbs": 250, "fat": 80, "fiber": 30, "sugar": 40},
				Reason: &v1DotReason{Metric: "calories", Total: 2300, Goal: 2000, Mode: "limit"},
				Goals: []v1DayGoal{
					{Metric: "calories", Total: 2300, Goal: 2000, Mode: "limit", Status: "over_threshold"},
					{Metric: "protein", Total: 120, Goal: 150, Mode: "target", Status: "over"},
				},
			},
		},
		Goal: ptr(2000), Threshold: 10,
	})
	checkSchema(t, "Days", v1Days{Data: []v1DayStat{}, Goal: nil})
	checkSchema(t, "AppliedBudget", v1AppliedBudget{Budget: 1850})
	checkSchema(t, "LinkRequest", v1LinkRequest{ID: 4, Email: "a@example.com", CreatedAt: time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)})
	checkSchema(t, "AIUsage", v1AIUsage{UsedToday: 0})
}

// jsonKeys returns the JSON names of a struct's fields.
func jsonKeys(v any) []string {
	var out []string
	rt := reflect.TypeOf(v)
	for i := range rt.NumField() {
		name, _, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ",")
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// Request bodies cannot be checked by marshalling (Optional does not marshal
// back to its wire form), so their keys are compared with the spec's instead:
// a field the server decodes but the spec omits is an undocumented input, and
// the reverse is a documented input the server rejects as unknown.
func TestParityRequestBodiesMatchSchema(t *testing.T) {
	doc := openapi.Build("", "")
	for name, v := range map[string]any{
		"SettingsPatch":     v1SettingsPatch{},
		"MacroGoalsPatch":   v1MacroPatch[int]{},
		"MacroModesPatch":   v1MacroPatch[string]{},
		"MacroTogglesPatch": v1MacroPatch[bool]{},
		"FeaturesPatch":     v1FeaturesPatch{},
		"LinkRequestInput":  v1LinkRequestCreate{},
		"LinkPatch":         v1LinkPatch{},
		"PlanMetricsInput":  v1PlanMetrics{},
		"PlanGoalInput":     v1PlanGoal{},
	} {
		schema := doc.Components.Schemas[name]
		if schema == nil {
			t.Errorf("the spec has no %s schema", name)
			continue
		}
		var want []string
		for k := range schema.Properties {
			want = append(want, k)
		}
		sort.Strings(want)
		if got := jsonKeys(v); !slices.Equal(got, want) {
			t.Errorf("%s: struct keys %v, spec keys %v", name, got, want)
		}
	}
	shares := doc.Components.Schemas["LinkPatch"].Properties["shares_to_them"]
	var want []string
	for k := range shares.Properties {
		want = append(want, k)
	}
	sort.Strings(want)
	if got := jsonKeys(v1SharesPatch{}); !slices.Equal(got, want) {
		t.Errorf("LinkPatch.shares_to_them: struct keys %v, spec keys %v", got, want)
	}
	cats := append([]string(nil), service.ShareCategories...)
	sort.Strings(cats)
	if !slices.Equal(want, cats) {
		t.Errorf("LinkPatch.shares_to_them keys %v, want the share categories %v", want, cats)
	}
}

// Every problem type the B2/B3 handlers will emit is in the error table.
func TestParityProblemTypesAreDocumented(t *testing.T) {
	desc := openapi.Build("", "").Info.Description
	for _, typ := range []string{
		"auto-calc-requires-macros", "no-current-weight", "no-budget", "budget-out-of-range", "link-limit",
		"already-linked", "no-such-account", "self-link",
	} {
		if !strings.Contains(desc, "| `"+typ+"` |") {
			t.Errorf("the error table does not list %q", typ)
		}
	}
}

// fillMeGoals reads non-default values back, so a default fallback cannot pass.
func TestFillMeGoals(t *testing.T) {
	onboarded := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	user := &model.User{
		ID:            7,
		GoalThreshold: 15,
		OnboardedAt:   &onboarded,
		// fat is disabled but has a goal: it is still reported.
		MacrosEnabled: json.RawMessage(`{"calories":false,"protein":true,"fat":false}`),
		MacroGoals:    json.RawMessage(`{"calories":2000,"protein":150,"fat":70,"calories_mode":"target","protein_mode":"limit"}`),
	}
	var me v1Me
	fillMeGoals(&me, user, service.ParseMacroUser(user.MacrosEnabled, user.MacroGoals, user.DailyGoal, user.GoalThreshold))
	u := me.User

	if u.Goals.Calories == nil || *u.Goals.Calories != 2000 {
		t.Errorf("goals.calories = %v, want 2000", u.Goals.Calories)
	}
	if u.Goals.Protein == nil || *u.Goals.Protein != 150 {
		t.Errorf("goals.protein = %v, want 150", u.Goals.Protein)
	}
	if u.Goals.Fat == nil || *u.Goals.Fat != 70 {
		t.Errorf("goals.fat = %v, want 70 (reported while fat is disabled)", u.Goals.Fat)
	}
	if u.Goals.Carbs != nil {
		t.Errorf("goals.carbs = %v, want null", *u.Goals.Carbs)
	}
	if u.GoalModes.Calories != "target" || u.GoalModes.Protein != "limit" || u.GoalModes.Fiber != "target" {
		t.Errorf("goal_modes = %+v, want calories target, protein limit, fiber target (default)", u.GoalModes)
	}
	if u.Enabled.Calories || !u.Enabled.Protein || u.Enabled.Fat || u.Enabled.Carbs {
		t.Errorf("enabled = %+v, want calories off, protein on, fat off, carbs off", u.Enabled)
	}
	if u.GoalThreshold != 15 || !u.OnboardingCompleted {
		t.Errorf("goal_threshold = %d, onboarding_completed = %v; want 15, true", u.GoalThreshold, u.OnboardingCompleted)
	}

	// A fresh account: calories on by default, no goals, not onboarded.
	var fresh v1Me
	blank := &model.User{ID: 8}
	fillMeGoals(&fresh, blank, service.ParseMacroUser(nil, nil, nil, 0))
	if !fresh.User.Enabled.Calories || fresh.User.Enabled.Protein || fresh.User.Goals.Calories != nil || fresh.User.OnboardingCompleted {
		t.Errorf("fresh account = %+v", fresh.User)
	}
	checkSchema(t, "MacroModes", fresh.User.GoalModes)
}

// v1ParityStubs are the parity-contract routes whose handlers answer 501 until
// B2/B3 implement them. The DB-backed authentication and scope tables still run
// on them — the route, its scopes and its limiter are real — but the tables
// that assert handler behaviour (bad input is a 4xx, a fresh account reads
// fine, a retried POST replays) skip them, because a 501 stub has none yet.
// Whoever implements a route deletes its entry here, which puts it back under
// those tables. TestParityStubsAreRealRoutes keeps the list honest.
var v1ParityStubs = map[string]bool{}

// Every stub names a served route, and every stub still answers 501: an entry
// left behind after its route was implemented would silently exempt real
// behaviour from the input tables.
func TestParityStubsAreRealRoutes(t *testing.T) {
	served := map[string]bool{}
	for _, r := range walkV1Routes(t) {
		served[r] = true
	}
	concrete := map[string]string{}
	for _, rt := range parityRoutes {
		path, _, _ := strings.Cut(rt.path, "?")
		concrete[rt.method+" "+path] = rt.path
	}
	for route := range v1ParityStubs {
		if !served[route] {
			t.Errorf("v1ParityStubs names %s, which is not a served route", route)
			continue
		}
		method, pattern, _ := strings.Cut(route, " ")
		path := strings.NewReplacer("{id}", "1", "{user_id}", "2").Replace(pattern)
		target, ok := concrete[method+" "+path]
		if !ok {
			t.Errorf("%s has no entry in parityRoutes", route)
			continue
		}
		rec := serveParity(t, method, target, "", service.AllScopes()...)
		if rec.Code != http.StatusNotImplemented {
			t.Errorf("%s answers %d, not 501 — it is implemented, so delete it from v1ParityStubs", route, rec.Code)
		}
	}
}
