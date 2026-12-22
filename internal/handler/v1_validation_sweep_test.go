package handler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

// Validation fixes from the API v1 sweep. Skipped unless TEST_DATABASE_URL is
// set (the handler TestMain starts one), like the rest of the v1 harness.

// TestV1PatchNullOnNonNullableIsRefused (API-27, API-36): an explicit null on
// a field the spec types as non-nullable read as "absent" — 200 and nothing
// changed, or a misleading "no updatable fields". It is now a 422 naming the
// field, nested ones by their dotted path. Nullable fields still clear.
func TestV1PatchNullOnNonNullableIsRefused(t *testing.T) {
	e := newV1Env(t)
	tok := e.allScopesToken()

	entry := e.post("/api/v1/entries", tok, `{"calories":300,"name":"Soup","date":"2026-08-05"}`)
	var created v1Entry
	decodeJSON(t, entry, &created)
	food := e.post("/api/v1/saved-foods", tok, `{"name":"Apple","calories":80}`)
	var sf v1SavedFood
	decodeJSON(t, food, &sf)
	todo := e.post("/api/v1/todos", tok, `{"name":"Walk","schedule":{"type":"daily"}}`)
	var td v1Todo
	decodeJSON(t, todo, &td)

	cases := []struct{ path, body, field string }{
		{"/api/v1/me", `{"timezone":null}`, "timezone"},
		{"/api/v1/me", `{"weight_unit":null,"language":"de"}`, "weight_unit"},
		{"/api/v1/me", `{"goal_threshold":null}`, "goal_threshold"},
		{"/api/v1/me", `{"auto_calc_calories":null}`, "auto_calc_calories"},
		{"/api/v1/me", `{"ai_photo_consent":null}`, "ai_photo_consent"},
		{"/api/v1/me", `{"onboarding_completed":null}`, "onboarding_completed"},
		{"/api/v1/me", `{"features":{"notes":null}}`, "features.notes"},
		{"/api/v1/me", `{"features":null}`, "features"},
		{"/api/v1/me", `{"goals":null}`, "goals"},
		{fmt.Sprintf("/api/v1/entries/%d", created.ID), `{"date":null,"name":"Renamed"}`, "date"},
		{fmt.Sprintf("/api/v1/entries/%d", created.ID), `{"calories":null}`, "calories"},
		{fmt.Sprintf("/api/v1/saved-foods/%d", sf.ID), `{"name":null,"calories":null}`, "name"},
		{fmt.Sprintf("/api/v1/todos/%d", td.ID), `{"name":null}`, "name"},
	}
	for _, c := range cases {
		p := requireProblem(t, e.patch(c.path, tok, c.body), http.StatusUnprocessableEntity)
		if len(p.InvalidParams) == 0 || p.InvalidParams[0].Name != c.field {
			t.Errorf("PATCH %s %s: invalid_params = %+v, want %s", c.path, c.body, p.InvalidParams, c.field)
		}
	}

	// Nothing was applied by the refused requests.
	var name *string
	if err := e.Pool.QueryRow(e.Ctx, `SELECT entry_name FROM calorie_entries WHERE id = $1`, created.ID).Scan(&name); err != nil {
		t.Fatal(err)
	}
	if name == nil || *name != "Soup" {
		t.Errorf("entry name = %v after a refused PATCH, want Soup", name)
	}

	// Nullable fields still clear with null.
	if rec := e.patch("/api/v1/me", tok, `{"language":null}`); rec.Code != http.StatusOK {
		t.Errorf("PATCH /me language:null = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if rec := e.patch(fmt.Sprintf("/api/v1/saved-foods/%d", sf.ID), tok, `{"calories":null}`); rec.Code != http.StatusOK {
		t.Errorf("PATCH saved food calories:null = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
}

// TestV1PatchLinkSharesNullIsRefused: the same rule one level down a link.
func TestV1PatchLinkSharesNullIsRefused(t *testing.T) {
	e := newV1Env(t)
	bID, _ := e.seedUser("-b")
	e.link(e.UserID, bID, allShares(), allShares())
	tok := e.token(service.ScopeLinksWrite)

	p := requireProblem(t, e.patch(fmt.Sprintf("/api/v1/links/%d", bID), tok,
		`{"shares_to_them":{"nutrition":null}}`), http.StatusUnprocessableEntity)
	if len(p.InvalidParams) == 0 || p.InvalidParams[0].Name != "shares_to_them.nutrition" {
		t.Errorf("invalid_params = %+v, want shares_to_them.nutrition", p.InvalidParams)
	}
}

// TestV1NestedTypeErrorNamesTheLeaf (API-37): a wrong type under goals (whose
// leaves are Optional) named the parent object, while features.todos was
// named in full.
func TestV1NestedTypeErrorNamesTheLeaf(t *testing.T) {
	e := newV1Env(t)
	tok := e.token(service.ScopeSettingsWrite)

	for body, want := range map[string]string{
		`{"goals":{"protein":"abc"}}`:  "goals.protein",
		`{"goal_modes":{"fat":5}}`:     "goal_modes.fat",
		`{"features":{"todos":"yes"}}`: "features.todos",
	} {
		p := requireProblem(t, e.patch("/api/v1/me", tok, body), http.StatusUnprocessableEntity)
		if len(p.InvalidParams) == 0 || p.InvalidParams[0].Name != want {
			t.Errorf("%s: invalid_params = %+v, want %s", body, p.InvalidParams, want)
		}
	}
}

// TestV1PatchMeDailyGoalSurvivesJSONNullGoals (API-17): an imported account
// can hold macro_goals = JSON null; COALESCE does not replace it and jsonb_set
// on a scalar made every daily_goal PATCH a 500.
func TestV1PatchMeDailyGoalSurvivesJSONNullGoals(t *testing.T) {
	e := newV1Env(t)
	tok := e.token(service.ScopeSettingsWrite)
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET macro_goals = 'null'::jsonb WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	if rec := e.patch("/api/v1/me", tok, `{"daily_goal":2000}`); rec.Code != http.StatusOK {
		t.Fatalf("daily_goal 2000 = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	var cal *int
	if err := e.Pool.QueryRow(e.Ctx, `SELECT (macro_goals->>'calories')::int FROM users WHERE id = $1`, e.UserID).Scan(&cal); err != nil {
		t.Fatal(err)
	}
	if cal == nil || *cal != 2000 {
		t.Errorf("macro_goals.calories = %v, want 2000", cal)
	}
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET macro_goals = 'null'::jsonb WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	if rec := e.patch("/api/v1/me", tok, `{"daily_goal":null}`); rec.Code != http.StatusOK {
		t.Errorf("daily_goal null = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
}

// TestV1PlanGoalOffModeFieldsAreValidated (API-14, 15, 33, 34): the field of
// the other pace mode was stored unvalidated — a bad target_date in rate mode
// and an overflowing rate in date mode were 500s, a negative rate was stored —
// and a rate under 0.005 rounded to 0 in the column.
func TestV1PlanGoalOffModeFieldsAreValidated(t *testing.T) {
	e := newV1Env(t)
	e.seedPlanUser("kg", 80)
	tok := e.token(service.ScopePlanWrite)

	cases := []struct{ body, field string }{
		{`{"target_weight":70,"pace_mode":"rate","rate_per_week":0.5,"target_date":"2026-02-30"}`, "target_date"},
		{`{"target_weight":70,"pace_mode":"rate","rate_per_week":0.5,"target_date":"garbage"}`, "target_date"},
		{`{"target_weight":70,"pace_mode":"date","target_date":"2099-06-01","rate_per_week":1000}`, "rate_per_week"},
		{`{"target_weight":70,"pace_mode":"date","target_date":"2099-06-01","rate_per_week":-5}`, "rate_per_week"},
		{`{"target_weight":70,"pace_mode":"rate","rate_per_week":0.004}`, "rate_per_week"},
	}
	for _, c := range cases {
		p := requireProblem(t, e.put("/api/v1/plan/goal", tok, c.body), http.StatusUnprocessableEntity)
		if len(p.InvalidParams) == 0 || p.InvalidParams[0].Name != c.field {
			t.Errorf("%s: invalid_params = %+v, want %s", c.body, p.InvalidParams, c.field)
		}
	}

	p := requireProblem(t, e.put("/api/v1/plan/goal", tok,
		`{"target_weight":2000,"pace_mode":"rate","rate_per_week":0.5}`), http.StatusUnprocessableEntity)
	if len(p.InvalidParams) == 0 || !strings.Contains(p.InvalidParams[0].Reason, "1500") {
		t.Errorf("target_weight reason = %+v, want the real limit 1500", p.InvalidParams)
	}

	// A valid off-mode field is still accepted and round-trips.
	if rec := e.put("/api/v1/plan/goal", tok,
		`{"target_weight":70,"pace_mode":"rate","rate_per_week":0.5,"target_date":"2020-01-01"}`); rec.Code != http.StatusOK {
		t.Errorf("rate mode with a past target_date = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
}

// TestV1WeightAcceptsComputedFloats (API-16): `%v` rendered 74.97891700882329
// past the parser's 12-byte cap and an in-range weight was a 422.
func TestV1WeightAcceptsComputedFloats(t *testing.T) {
	e := newV1Env(t)
	tok := e.token(service.ScopeWeightWrite)

	rec := e.put("/api/v1/weight/2026-08-05", tok, `{"weight":74.97891700882329}`)
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("computed float = %d, want 201 (body %s)", rec.Code, rec.Body.String())
	}
	var got v1Weight
	decodeJSON(t, rec, &got)
	if got.Weight != 74.98 {
		t.Errorf("weight = %v, want 74.98", got.Weight)
	}
	requireProblem(t, e.put("/api/v1/weight/2026-08-06", tok, `{"weight":1500.001}`), http.StatusUnprocessableEntity)
}

// TestV1TrackWithoutBody (API-9): the spec marks the body optional; no body
// was "not valid JSON". Checked with and without Idempotency-Key, because the
// wrapper re-buffers the body and the app always sends one.
func TestV1TrackWithoutBody(t *testing.T) {
	e := newV1Env(t)
	tok := e.allScopesToken()
	var sf v1SavedFood
	decodeJSON(t, e.post("/api/v1/saved-foods", tok, `{"name":"Apple","calories":80}`), &sf)
	path := fmt.Sprintf("/api/v1/saved-foods/%d/track", sf.ID)

	for _, headers := range []map[string]string{nil, {"Idempotency-Key": "track-no-body"}} {
		rec := e.do(call{Method: http.MethodPost, Path: path, Token: tok, Headers: headers})
		if rec.Code != http.StatusCreated {
			t.Errorf("track with no body (headers %v) = %d, want 201 (body %s)", headers, rec.Code, rec.Body.String())
		}
	}
	// A body that is present is still held to the rules.
	requireProblem(t, e.post(path, tok, `{"bogus":1}`), http.StatusBadRequest)
}

// TestV1SavedFoodTextLimitsAreCharactersAndRefused (API-26): an over-long name
// was cut to 80 bytes — two distinct names then collided with a 409 — and an
// emoji cut at 16 bytes left a dangling zero-width joiner.
func TestV1SavedFoodTextLimitsAreCharactersAndRefused(t *testing.T) {
	e := newV1Env(t)
	tok := e.token(service.ScopeFoodsWrite)

	p := requireProblem(t, e.post("/api/v1/saved-foods", tok,
		fmt.Sprintf(`{"name":%q}`, strings.Repeat("a", 81))), http.StatusUnprocessableEntity)
	if len(p.InvalidParams) == 0 || p.InvalidParams[0].Name != "name" {
		t.Errorf("invalid_params = %+v, want name", p.InvalidParams)
	}
	p = requireProblem(t, e.post("/api/v1/saved-foods", tok,
		fmt.Sprintf(`{"name":"Long emoji","emoji":%q}`, strings.Repeat("🍎", 17))), http.StatusUnprocessableEntity)
	if len(p.InvalidParams) == 0 || p.InvalidParams[0].Name != "emoji" {
		t.Errorf("invalid_params = %+v, want emoji", p.InvalidParams)
	}

	long := strings.Repeat("ä", 80)
	family := "👨‍👩‍👧‍👦"
	rec := e.post("/api/v1/saved-foods", tok, fmt.Sprintf(`{"name":%q,"emoji":%q}`, long, family))
	if rec.Code != http.StatusCreated {
		t.Fatalf("80 characters: %d %s", rec.Code, rec.Body.String())
	}
	var sf v1SavedFood
	decodeJSON(t, rec, &sf)
	if sf.Name != long || sf.Emoji == nil || *sf.Emoji != family {
		t.Errorf("stored name %d chars, emoji %v; want them whole", utf8.RuneCountInString(sf.Name), sf.Emoji)
	}
	requireProblem(t, e.patch(fmt.Sprintf("/api/v1/saved-foods/%d", sf.ID), tok,
		fmt.Sprintf(`{"name":%q}`, long+"ä")), http.StatusUnprocessableEntity)
}

// TestV1LinkLabelCountsCharacters (API-38): the spec's maxLength 120 counts
// characters; 61 "ü" (122 bytes) was refused.
func TestV1LinkLabelCountsCharacters(t *testing.T) {
	e := newV1Env(t)
	bID, _ := e.seedUser("-b")
	e.link(e.UserID, bID, allShares(), allShares())
	tok := e.token(service.ScopeLinksWrite)
	path := fmt.Sprintf("/api/v1/links/%d", bID)

	if rec := e.patch(path, tok, fmt.Sprintf(`{"label":%q}`, strings.Repeat("ü", 120))); rec.Code != http.StatusOK {
		t.Errorf("120 characters = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	requireProblem(t, e.patch(path, tok, fmt.Sprintf(`{"label":%q}`, strings.Repeat("ü", 121))), http.StatusUnprocessableEntity)
}

// TestSessionSavedFoodAndLabelLimitsCountCharacters: the web surface cut the
// same fields at a byte count, so a name the app stored whole lost its tail
// on the next web save.
func TestSessionSavedFoodAndLabelLimitsCountCharacters(t *testing.T) {
	e := newV1Env(t)
	bID, _ := e.seedUser("-b")
	e.link(e.UserID, bID, allShares(), allShares())
	user := &model.User{ID: e.UserID, Email: e.Email}
	send := func(fn http.HandlerFunc, path, body string, params map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rctx := chi.NewRouteContext()
		for k, v := range params {
			rctx.URLParams.Add(k, v)
		}
		ctx := middleware.WithTestUser(e.Ctx, user)
		req = req.WithContext(context.WithValue(ctx, chi.RouteCtxKey, rctx))
		rec := httptest.NewRecorder()
		fn(rec, req)
		return rec
	}

	name := strings.Repeat("ä", MaxSavedFoodName)
	foods := &SavedFoodsHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	if rec := send(foods.Create, "/api/saved-foods", fmt.Sprintf(`{"name":%q}`, name+"ää"), nil); rec.Code >= 300 {
		t.Fatalf("session create saved food: %d %s", rec.Code, rec.Body.String())
	}
	var stored string
	if err := e.Pool.QueryRow(e.Ctx, `SELECT name FROM saved_foods WHERE user_id = $1`, e.UserID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != name {
		t.Errorf("session saved-food name kept %d characters, want %d", utf8.RuneCountInString(stored), MaxSavedFoodName)
	}

	var linkID int
	if err := e.Pool.QueryRow(e.Ctx, `SELECT id FROM account_links WHERE requester_id = $1`, e.UserID).Scan(&linkID); err != nil {
		t.Fatal(err)
	}
	label := strings.Repeat("ü", linkLabelMax)
	links := &LinksHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	if rec := send(links.LinkLabel, "/links/x/label", fmt.Sprintf(`{"label":%q}`, label+"ü"),
		map[string]string{"id": fmt.Sprint(linkID)}); rec.Code >= 300 {
		t.Fatalf("session link label: %d %s", rec.Code, rec.Body.String())
	}
	var got *string
	if err := e.Pool.QueryRow(e.Ctx, `SELECT requester_label FROM account_links WHERE id = $1`, linkID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got == nil || *got != label {
		t.Errorf("session label kept %v, want %d characters", got, linkLabelMax)
	}
}

// TestV1MethodNotAllowedCarriesAllow (API-24): RFC 9110 requires Allow on a
// 405; the custom problem+json handler dropped chi's list. Checked on the
// top-level route table and inside the /link-requests sub-router.
func TestV1MethodNotAllowedCarriesAllow(t *testing.T) {
	e := newV1Env(t)
	tok := e.allScopesToken()

	for path, want := range map[string]string{
		"/api/v1/me":              "GET, PATCH",
		"/api/v1/link-requests/5": "DELETE",
	} {
		rec := e.do(call{Method: http.MethodPut, Path: path, Token: tok})
		requireProblem(t, rec, http.StatusMethodNotAllowed)
		if got := rec.Header().Get("Allow"); got != want {
			t.Errorf("PUT %s: Allow = %q, want %q", path, got, want)
		}
	}
}

// TestV1BarcodeIsGS1OnlyAndHasNoLegacyOk (API-29): a 9-11 digit code skipped
// check-digit verification and reached the food database; a success body
// carried the legacy `ok`.
func TestV1BarcodeIsGS1OnlyAndHasNoLegacyOk(t *testing.T) {
	e := newV1Env(t)
	calls := 0
	h := &V1Handler{Pool: e.Pool, Barcode: func(w http.ResponseWriter, r *http.Request) {
		calls++
		JSON(w, http.StatusOK, map[string]any{"ok": true, "name": "Nutella", "caloriesPer100g": 539})
	}}
	r := chi.NewRouter()
	r.Mount("/api/v1", h.MountAPIV1(e.Pool))
	e.Router = r
	tok := e.token(service.ScopeFoodsRead)

	requireProblem(t, e.get("/api/v1/barcode/123456789", tok), http.StatusBadRequest)
	if calls != 0 {
		t.Errorf("a 9-digit code reached the lookup %d time(s)", calls)
	}
	rec := e.get("/api/v1/barcode/3017620422003", tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("EAN-13 = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"ok"`) {
		t.Errorf("v1 barcode body carries the legacy ok: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"name":"Nutella"`) {
		t.Errorf("body lost the product: %s", rec.Body.String())
	}
}
