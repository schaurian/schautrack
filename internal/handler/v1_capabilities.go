package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/apierr"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
)

// --- Settings -------------------------------------------------------------

// v1SettingsPatch is the PATCH /me body: the goals a client compares totals
// against, the timezone that decides what "today" means, the unit weights are
// stored in, the UI language and, since the parity contract, the macro goals,
// their modes and toggles, the threshold and the feature opt-ins.
//
// Auth settings (password, 2FA, passkeys, email) are deliberately absent. Those
// are step-up gated in the app, and step-up has no meaning for a token — a
// bearer credential cannot "re-authenticate". Letting a token change them would
// turn one leaked token into account takeover.
type v1SettingsPatch struct {
	DailyGoal  Optional[int]    `json:"daily_goal"`
	Timezone   *string          `json:"timezone" v1:"nonnull"`
	WeightUnit *string          `json:"weight_unit" v1:"nonnull"`
	Language   Optional[string] `json:"language"`
	WeekStart  Optional[string] `json:"week_start"` // "monday" | "sunday" | "saturday"; null = Automatic

	// The parity contract (B1). Applied by patchMeGoals (v1_me_goals.go).
	Goals               *v1MacroPatch[int]    `json:"goals" v1:"nonnull"`                // null leaf clears that goal; 1..MaxEntryCalories
	GoalModes           *v1MacroPatch[string] `json:"goal_modes" v1:"nonnull"`           // null leaf → 422 (modes cannot be unset)
	Enabled             *v1MacroPatch[bool]   `json:"enabled" v1:"nonnull"`              // null leaf → 422
	GoalThreshold       *int                  `json:"goal_threshold" v1:"nonnull"`       // 0..99 else 422 (v1 rejects, does not clamp)
	AutoCalcCalories    *bool                 `json:"auto_calc_calories" v1:"nonnull"`   // true needs protein, carbs, fat enabled AFTER the patch
	Features            *v1FeaturesPatch      `json:"features" v1:"nonnull"`             // todos, notes, body_fat
	OnboardingCompleted *bool                 `json:"onboarding_completed" v1:"nonnull"` // only true accepted; false → 422
	// AIPhotoConsent true records consent to send food photos to the provider
	// configured NOW (422 when there is none); false withdraws it.
	AIPhotoConsent *bool `json:"ai_photo_consent" v1:"nonnull"`
	// TodaySections is the Today page's order and visibility; null restores
	// the default. Elements are decoded by parseV1TodaySections, strictly.
	TodaySections Optional[[]json.RawMessage] `json:"today_sections"`
}

// storedGoalsObject is users.macro_goals as a JSON object: SQL NULL and any
// non-object JSON value (an imported `null`) read as {}.
const storedGoalsObject = "(CASE WHEN jsonb_typeof(macro_goals) = 'object' THEN macro_goals ELSE '{}'::jsonb END)"

// UpdateMeV1 handles PATCH /api/v1/me.
func (h *V1Handler) UpdateMeV1(w http.ResponseWriter, r *http.Request) {
	var in v1SettingsPatch
	if prob := decodeV1(w, r, &in); prob != nil {
		apierr.Write(w, r, prob)
		return
	}
	if prob := validateMeGoals(&in); prob != nil {
		apierr.Write(w, r, prob)
		return
	}

	var sets []string
	var args []any
	set := func(col string, v any) {
		args = append(args, v)
		sets = append(sets, fmt.Sprintf("%s = $%d", col, len(args)))
	}

	// The calorie goal lives in macro_goals.calories — the app moved it there
	// from the legacy daily_goal column (migration in database/migrations.go),
	// and service.GetCalorieGoal reads macro_goals first. Writing only the
	// legacy column would be invisible whenever macro_goals.calories is set,
	// so both writes go to macro_goals and the legacy column is cleared.
	setGoal := func(v *int) {
		if macrosTouched(&in) {
			// The macro merge below rewrites macro_goals whole; a second
			// assignment to it here would make the UPDATE fail. The merge
			// applies daily_goal itself (applyDailyGoal).
			sets = append(sets, "daily_goal = NULL")
			return
		}
		// storedGoalsObject, not COALESCE: an import could leave the column
		// holding the JSON scalar null, which COALESCE does not replace, and
		// jsonb_set / `-` on a scalar is SQLSTATE 22023 — a 500 on every
		// daily_goal PATCH for that account.
		if v == nil {
			sets = append(sets, "macro_goals = "+storedGoalsObject+" - 'calories'")
		} else {
			args = append(args, *v)
			sets = append(sets, fmt.Sprintf(
				"macro_goals = jsonb_set("+storedGoalsObject+", '{calories}', to_jsonb($%d::int))", len(args)))
		}
		sets = append(sets, "daily_goal = NULL")
	}

	if in.DailyGoal.Set {
		if in.DailyGoal.Value == nil {
			setGoal(nil)
		} else if v := *in.DailyGoal.Value; v < 1 || v > MaxEntryCalories {
			apierr.Write(w, r, apierr.Unprocessable("The daily goal is out of range.",
				apierr.InvalidParam{
					Name:   "daily_goal",
					Reason: fmt.Sprintf("must be between 1 and %d", MaxEntryCalories),
				}))
			return
		} else {
			setGoal(&v)
		}
	}

	if in.Timezone != nil {
		// Validated by loading it: an unknown zone would silently shift every
		// date boundary for this account.
		// ValidTimezone rather than LoadLocation: "Local" loads, but names the
		// server's zone, and "" loads as UTC — neither is a zone to store.
		if !service.ValidTimezone(*in.Timezone) {
			apierr.Write(w, r, apierr.Unprocessable("That is not a known IANA time zone.",
				apierr.InvalidParam{Name: "timezone", Reason: "must be an IANA name such as Europe/Berlin"}))
			return
		}
		set("timezone", *in.Timezone)
		// Mirrors the app: an explicit choice must not be overwritten by the
		// browser's auto-detection on the next page load.
		set("timezone_manual", true)
	}

	if in.WeightUnit != nil {
		unit := strings.ToLower(strings.TrimSpace(*in.WeightUnit))
		if unit != "kg" && unit != "lb" {
			apierr.Write(w, r, apierr.Unprocessable("The weight unit is not recognised.",
				apierr.InvalidParam{Name: "weight_unit", Reason: `must be "kg" or "lb"`}))
			return
		}
		// Changing the unit does NOT convert stored readings — the app stores
		// them as entered. Switching units re-interprets existing numbers, so
		// this is a display setting, not a conversion.
		set("weight_unit", unit)
	}

	if in.Language.Set {
		if in.Language.Value == nil {
			set("language", nil)
		} else {
			lang := strings.ToLower(strings.TrimSpace(*in.Language.Value))
			if !supportedLanguages[lang] {
				apierr.Write(w, r, apierr.Unprocessable("That language is not supported.",
					apierr.InvalidParam{Name: "language", Reason: "must be one of " + languageList()}))
				return
			}
			set("language", lang)
		}
	}

	if in.WeekStart.Set {
		if in.WeekStart.Value == nil {
			set("week_start", nil)
		} else {
			ws := strings.ToLower(strings.TrimSpace(*in.WeekStart.Value))
			if !weekStarts[ws] {
				apierr.Write(w, r, apierr.Unprocessable("That is not a first day of the week.",
					apierr.InvalidParam{Name: "week_start", Reason: `must be "monday", "sunday", "saturday" or null (automatic)`}))
				return
			}
			set("week_start", ws)
		}
	}

	// goals.calories is written into macro_goals by the macro merge below; the
	// legacy daily_goal column is cleared, whether the goal is set or cleared.
	// Writing the value there too resurrected it: service.GetCalorieGoal falls
	// back to the column, so a goal later cleared in Settings (which rewrites
	// macro_goals only) came straight back.
	if in.Goals != nil && in.Goals.Calories.Set && !in.DailyGoal.Set {
		set("daily_goal", nil)
	}

	if f := in.Features; f != nil {
		// The same columns the session toggles write (TodosHandler,
		// NotesHandler, WeightHandler.ToggleBodyFatEnabled).
		if f.Todos != nil {
			set("todos_enabled", *f.Todos)
		}
		if f.Notes != nil {
			set("notes_enabled", *f.Notes)
		}
		if f.BodyFat != nil {
			set("body_fat_enabled", *f.BodyFat)
		}
	}
	todaySectionsTouched := false
	if in.TodaySections.Set {
		list, prob := parseV1TodaySections(in.TodaySections.Value)
		if prob != nil {
			apierr.Write(w, r, prob)
			return
		}
		cols, vals, err := todaySectionsSets(list, in.TodaySections.Value == nil)
		if err != nil {
			apierr.Write(w, r, dbFail("encode today_sections", err))
			return
		}
		for i, col := range cols {
			// todos and notes in the list ARE features.todos / features.notes:
			// one body naming a switch twice must say the same thing both
			// times, and then it is written once.
			var other *bool
			if f := in.Features; f != nil && col == "todos_enabled" {
				other = f.Todos
			} else if f != nil && col == "notes_enabled" {
				other = f.Notes
			}
			if other != nil {
				if *other != vals[i].(bool) {
					apierr.Write(w, r, apierr.Unprocessable("today_sections and features disagree.",
						apierr.InvalidParam{Name: "today_sections", Reason: "the visibility of todos and notes is features.todos and features.notes; send one or make them agree"}))
					return
				}
				continue
			}
			set(col, vals[i])
		}
		todaySectionsTouched = true
	}
	if in.OnboardingCompleted != nil {
		// What POST /api/onboarding/complete writes: the FIRST completion is
		// kept, so replaying the tour does not move the date.
		sets = append(sets, "onboarding_completed_at = COALESCE(onboarding_completed_at, NOW())")
	}
	if in.AIPhotoConsent != nil {
		if *in.AIPhotoConsent {
			provider := ""
			if h.AIProvider != nil {
				provider = h.AIProvider(r, v1User(r))
			}
			if provider == "" {
				apierr.Write(w, r, apierr.Unprocessable("No AI provider is configured to consent to.",
					apierr.InvalidParam{Name: "ai_photo_consent", Reason: "this server has no AI provider"}))
				return
			}
			set("ai_photo_consent_provider", provider)
			sets = append(sets, "ai_photo_consent_at = NOW()")
		} else {
			set("ai_photo_consent_provider", nil)
			set("ai_photo_consent_at", nil)
		}
	}
	// Checked only now: a present but empty `features` object switches
	// nothing, and an UPDATE with no SET list is a syntax error, not a no-op.
	// A macro field always writes the two JSON columns below.
	if len(sets) == 0 && !macrosTouched(&in) {
		apierr.Write(w, r, apierr.BadRequest("The request body contained no updatable fields."))
		return
	}

	user := v1User(r)
	tx, err := h.Pool.Begin(r.Context())
	if err != nil {
		apierr.Write(w, r, dbFail("begin settings update", err))
		return
	}
	defer tx.Rollback(r.Context())

	var broadcast map[string]any
	if macrosTouched(&in) {
		// Read the stored settings under a row lock: the merge must start from
		// what is committed, not from the user row the token lookup loaded, or
		// two concurrent PATCHes would each drop the other's change.
		var enabledRaw, goalsRaw []byte
		var threshold int
		if err := tx.QueryRow(r.Context(),
			"SELECT macros_enabled, macro_goals, goal_threshold FROM users WHERE id = $1 FOR UPDATE",
			user.ID).Scan(&enabledRaw, &goalsRaw, &threshold); err != nil {
			apierr.Write(w, r, dbFail("load macro settings", err))
			return
		}
		enabled, goals := decodeSettingsJSON(enabledRaw), decodeSettingsJSON(goalsRaw)
		if prob := mergeMeGoals(&in, enabled, goals); prob != nil {
			apierr.Write(w, r, prob)
			return
		}
		applyDailyGoal(&in, goals)
		if in.GoalThreshold != nil {
			threshold = *in.GoalThreshold
			set("goal_threshold", threshold)
		}
		enabledJSON, err := json.Marshal(enabled)
		if err != nil {
			apierr.Write(w, r, dbFail("encode macros_enabled", err))
			return
		}
		goalsJSON, err := json.Marshal(goals)
		if err != nil {
			apierr.Write(w, r, dbFail("encode macro_goals", err))
			return
		}
		set("macros_enabled", enabledJSON)
		set("macro_goals", goalsJSON)
		broadcast = macroSettingsPayload(enabled, goals, threshold)
	}

	args = append(args, user.ID)
	if _, err := tx.Exec(r.Context(), fmt.Sprintf(
		"UPDATE users SET %s WHERE id = $%d", strings.Join(sets, ", "), len(args)), args...); err != nil {
		apierr.Write(w, r, dbFail("update settings", err))
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		apierr.Write(w, r, dbFail("commit settings update", err))
		return
	}
	if broadcast != nil && h.Broker != nil {
		h.Broker.BroadcastSettingsChange(user.ID, broadcast)
	}

	// Re-read so the response reflects committed state rather than what the
	// handler believes it wrote.
	fresh, err := middleware.GetUserByID(r.Context(), h.Pool, user.ID)
	if err != nil {
		apierr.Write(w, r, dbFail("reload user", err))
		return
	}
	me, err := h.buildMe(r, fresh)
	if err != nil {
		apierr.Write(w, r, dbFail("build me", err))
		return
	}
	if todaySectionsTouched && h.Broker != nil {
		// Another open tab or device re-renders Today (the web refetches on
		// settings-change, the app reloads /me).
		h.Broker.BroadcastSettingsChange(user.ID, map[string]any{"todaySections": me.User.TodaySections})
	}
	writeV1(w, http.StatusOK, me)
}

// parseV1TodaySections decodes PATCH /me today_sections strictly: each element
// an object with exactly a string `id` and a boolean `visible`, then the
// service's rules (known ids, no repeats, at most six, entries visible). nil
// (an explicit null) is the reset and passes. Every fault is a 422 naming the
// element, before anything is written.
func parseV1TodaySections(raw *[]json.RawMessage) ([]service.TodaySection, *apierr.Problem) {
	if raw == nil {
		return nil, nil
	}
	bad := func(name, reason string) *apierr.Problem {
		return apierr.Unprocessable("The Today sections are not valid.", apierr.InvalidParam{Name: name, Reason: reason})
	}
	if len(*raw) > service.MaxTodaySections {
		return nil, bad("today_sections", fmt.Sprintf("at most %d sections", service.MaxTodaySections))
	}
	list := make([]service.TodaySection, 0, len(*raw))
	for i, el := range *raw {
		name := fmt.Sprintf("today_sections[%d]", i)
		var row struct {
			ID      *string `json:"id"`
			Visible *bool   `json:"visible"`
		}
		dec := json.NewDecoder(bytes.NewReader(el))
		dec.DisallowUnknownFields()
		if t := bytes.TrimSpace(el); len(t) == 0 || t[0] != '{' || dec.Decode(&row) != nil {
			return nil, bad(name, "must be an object with a string id and a boolean visible")
		}
		if row.ID == nil || row.Visible == nil {
			return nil, bad(name, "id and visible are both required")
		}
		list = append(list, service.TodaySection{ID: *row.ID, Visible: *row.Visible})
	}
	if err := service.ValidateTodaySections(list); err != nil {
		var se *service.TodaySectionError
		if errors.As(err, &se) && se.Index >= 0 {
			return nil, bad(fmt.Sprintf("today_sections[%d]", se.Index), se.Reason)
		}
		return nil, bad("today_sections", err.Error())
	}
	return list, nil
}

// languageList renders the supported set for an error message. Derived from
// the same supportedLanguages map the session settings handler validates
// against, so the two can never disagree about what is accepted.
func languageList() string {
	out := make([]string, 0, len(supportedLanguages))
	for l := range supportedLanguages {
		out = append(out, l)
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

// --- Barcode --------------------------------------------------------------

// BarcodeV1 handles GET /api/v1/barcode/{code}.
//
// It delegates to the same OpenFoodFacts lookup the app uses, so the API and
// the UI can never disagree about what a barcode resolves to — but it does NOT
// forward the response verbatim. The legacy handler speaks the legacy error
// shape, including a 200 carrying {"ok": false} for a misread check digit
// (deliberate there: a bad scan should prompt a rescan, not look like a
// failure). Passing that through would put a non-problem+json error on /api/v1
// and hand clients a 200 they must inspect the body to interpret.
//
// So the response is captured and translated: successes pass through, failures
// become problem details with a status that matches what actually happened.
func (h *V1Handler) BarcodeV1(w http.ResponseWriter, r *http.Request) {
	// requireBarcode has already answered feature-disabled when the lookup
	// is off; this guards a direct call.
	if !h.barcodeOn(r.Context()) {
		writeBarcodeDisabled(w, r)
		return
	}

	// The spec promises EAN-8, UPC-A or EAN-13 with a verified GS1 check
	// digit. The shared handler accepts any 8-13 digits and verifies only
	// those three lengths, so a 9-11 digit code went to OpenFoodFacts
	// unverified and came back as a 200 "Unknown product".
	if code := chi.URLParam(r, "code"); barcodeRe.MatchString(code) && !gs1Length(len(code)) {
		apierr.Write(w, r, apierr.BadRequest(
			"The barcode must be 8, 12 or 13 digits (EAN-8, UPC-A or EAN-13)."))
		return
	}

	cap := &captureWriter{header: http.Header{}}
	h.Barcode(cap, r)

	var body map[string]any
	_ = json.Unmarshal(cap.body.Bytes(), &body)

	// The legacy handler signals failure with ok:false, whatever the status.
	failed := cap.status >= 400
	if ok, present := body["ok"].(bool); present && !ok {
		failed = true
	}

	if !failed {
		// The legacy envelope's `ok` is not part of the v1 contract: the
		// status code carries success (writeV1).
		delete(body, "ok")
		writeV1(w, cap.statusOr(http.StatusOK), body)
		return
	}

	detail, _ := body["error"].(string)
	if detail == "" {
		detail = "The barcode could not be looked up."
	}

	switch {
	case body["code"] == "CHECK_DIGIT":
		// Well-formed digits that fail the GS1 checksum: the request is
		// syntactically fine but the value is not a real barcode.
		apierr.Write(w, r, apierr.Unprocessable(detail,
			apierr.InvalidParam{Name: "code", Reason: "check digit does not match"}))
	case cap.status == http.StatusNotFound || body["code"] == "NOT_FOUND":
		apierr.Write(w, r, apierr.NotFound(detail))
	case cap.status == http.StatusBadRequest:
		apierr.Write(w, r, apierr.BadRequest(detail))
	case cap.status >= 500:
		// Upstream trouble, not the caller's fault — say so with the status
		// the legacy handler chose (504 on timeout, 502 on a bad response).
		apierr.Write(w, r, apierr.New(cap.status, "upstream-unavailable",
			"Food database unavailable", detail))
	default:
		apierr.Write(w, r, apierr.NotFound(detail))
	}
}

// captureWriter buffers a handler's response instead of sending it, so the
// result can be inspected and rewritten. Unlike recorder (used for idempotency
// replay) it deliberately does NOT write through.
type captureWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (c *captureWriter) Header() http.Header { return c.header }
func (c *captureWriter) WriteHeader(s int) {
	if c.status == 0 {
		c.status = s
	}
}
func (c *captureWriter) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c.body.Write(b)
}
func (c *captureWriter) statusOr(fallback int) int {
	if c.status == 0 {
		return fallback
	}
	return c.status
}

// --- AI estimation --------------------------------------------------------

// EstimateV1 handles POST /api/v1/ai/estimate.
//
// Gated on its own ai:estimate scope, implied by nothing — every call spends
// the operator's money, so a token minted to log breakfast must not be able to
// run up an AI bill. The per-user daily cap the app already enforces applies
// unchanged, and the route carries its own per-account rate limit sized to the
// same ceiling the app's own /api/ai/estimate enforces (V1Handler.AILimiter):
// the API is not a cheaper path to the provider than the browser.
//
// That rate limit used not to exist, which made a token worth ~60x a logged-in
// session in estimates per minute, with the daily cap — unlimited by default
// outside the Helm chart — as the only backstop. See issue #292.
func (h *V1Handler) EstimateV1(w http.ResponseWriter, r *http.Request) {
	// requireAIEstimate has already answered feature-disabled, before the
	// body was read; this guards a direct call.
	if !h.aiEstimateOn(r, middleware.GetCurrentUser(r)) {
		writeAIEstimateDisabled(w, r)
		return
	}

	// Same reasoning as BarcodeV1: reuse the app's handler so billing, the
	// daily cap, and provider resolution have exactly one implementation, but
	// translate its legacy error shape rather than leaking it onto /api/v1.
	cap := &captureWriter{header: http.Header{}}
	h.AIEstimate(cap, r)

	var body map[string]any
	_ = json.Unmarshal(cap.body.Bytes(), &body)

	failed := cap.status >= 400
	if ok, present := body["ok"].(bool); present && !ok {
		failed = true
	}

	if !failed {
		// The legacy envelope's `ok` is not part of the v1 contract: the
		// status code carries success (writeV1).
		delete(body, "ok")
		writeV1(w, cap.statusOr(http.StatusOK), body)
		return
	}

	detail, _ := body["error"].(string)
	if detail == "" {
		detail = "The estimate could not be produced."
	}

	// The daily cap is a quota, not a malformed request, so it maps to 429
	// with the same shape as a rate limit — a client backing off on 429
	// already handles it.
	if reached, _ := body["limitReached"].(bool); reached {
		p := apierr.TooManyRequests(detail)
		p.Type = "https://schautrack.com/problems/ai-daily-limit"
		p.Title = "Daily AI limit reached"
		apierr.Write(w, r, p)
		return
	}

	if required, _ := body["consentRequired"].(bool); required {
		apierr.Write(w, r, apierr.New(http.StatusForbidden, "ai-photo-consent-required",
			"AI photo consent required", detail))
		return
	}

	switch {
	case cap.status == http.StatusRequestEntityTooLarge:
		apierr.Write(w, r, apierr.New(cap.status, "body-too-large",
			"Image too large", detail))
	case cap.status == http.StatusRequestTimeout:
		apierr.Write(w, r, apierr.RequestTimeout(detail))
	case cap.status == http.StatusBadRequest:
		apierr.Write(w, r, apierr.BadRequest(detail))
	case cap.status >= 500:
		apierr.Write(w, r, apierr.New(cap.status, "upstream-unavailable",
			"AI provider unavailable", detail))
	default:
		apierr.Write(w, r, apierr.BadRequest(detail))
	}
}

// buildMe assembles the /me payload in one place so GET and PATCH cannot drift
// apart. It fails only when the AI-usage lookup does: reporting a made-up
// allowance would let the app offer estimates the cap then refuses.
func (h *V1Handler) buildMe(r *http.Request, user *model.User) (v1Me, error) {
	tz := user.GetTimezone()
	if tz == "" {
		tz = "UTC"
	}
	unit := user.WeightUnit
	if unit == "" {
		unit = "kg"
	}

	var out v1Me
	out.User.ID = user.ID
	out.User.Email = user.Email
	out.User.Timezone = tz
	out.User.WeightUnit = unit
	out.User.Language = user.Language
	out.User.WeekStart = user.WeekStart

	// The three stored booleans map straight across. Macros do not: the column
	// is a JSONB map of per-macro toggles, so both macro fields are derived
	// from it through the same service helpers the entry handlers use — a
	// second interpretation here would eventually disagree with the 422 that
	// UpdateEntryV1 returns, which is exactly the confusion #344 is about.
	mu := service.ParseMacroUser(user.MacrosEnabled, user.MacroGoals, user.DailyGoal, user.GoalThreshold)
	// The effective goal, as the app shows it: macro_goals.calories, falling
	// back to the legacy daily_goal column. Reading the legacy column alone
	// reported null for every account the goal migration had moved.
	out.User.DailyGoal = service.GetCalorieGoal(mu)
	fillMeGoals(&out, user, mu)
	if h.AIUsage != nil {
		ai, err := h.AIUsage(r, user)
		if err != nil {
			return v1Me{}, err
		}
		out.User.AI = ai
	}
	// The same predicates the routes' feature gates answer from
	// (requireBarcode, requireAIEstimate), evaluated now and for this
	// account, so /me and the endpoints cannot disagree.
	out.Server.Features = v1ServerFeatures{
		Barcode:    h.barcodeOn(r.Context()),
		AIEstimate: h.aiEstimateOn(r, user),
	}

	out.User.TodaySections = todaySectionsOf(user)

	out.Features = v1Features{
		BodyFat:          user.BodyFatEnabled,
		Todos:            user.TodosEnabled,
		Notes:            user.NotesEnabled,
		Macros:           len(service.GetEnabledMacros(mu)) > 0,
		AutoCalcCalories: service.IsAutoCalcCalories(mu),
	}

	if token := middleware.GetAPIToken(r); token != nil {
		out.Token.ID = token.ID
		out.Token.Name = token.Name
		out.Token.Prefix = token.Prefix
		out.Token.Scopes = token.Scopes
		out.Token.ExpiresAt = token.ExpiresAt
	}
	out.Server.Version = h.BuildVersion
	out.Server.Today = service.FormatDateInTz(time.Now(), tz)
	return out, nil
}

// applyDailyGoal writes a daily_goal sent alongside macro fields into the
// merged macro_goals (the calorie goal's home): the merge owns that column
// for the whole request.
func applyDailyGoal(in *v1SettingsPatch, goals map[string]any) {
	if !in.DailyGoal.Set {
		return
	}
	if in.DailyGoal.Value == nil {
		delete(goals, "calories")
		return
	}
	goals["calories"] = *in.DailyGoal.Value
}

// gs1Length reports whether n is the length of a GS1 code whose check digit
// hasValidCheckDigit verifies: EAN-8, UPC-A or EAN-13.
func gs1Length(n int) bool { return n == 8 || n == 12 || n == 13 }

// barcodeOn reports whether GET /barcode/{code} serves a lookup right now.
func (h *V1Handler) barcodeOn(ctx context.Context) bool {
	return h.Barcode != nil && (h.BarcodeEnabled == nil || h.BarcodeEnabled(ctx))
}

// aiEstimateOn reports whether POST /ai/estimate can run for user right now.
func (h *V1Handler) aiEstimateOn(r *http.Request, user *model.User) bool {
	if h.AIEstimate == nil {
		return false
	}
	return h.AIAvailable == nil || (user != nil && h.AIAvailable(r, user))
}

func writeBarcodeDisabled(w http.ResponseWriter, r *http.Request) {
	apierr.Write(w, r, apierr.New(http.StatusNotFound, "feature-disabled",
		"Not found", "Barcode lookup is disabled on this server."))
}

func writeAIEstimateDisabled(w http.ResponseWriter, r *http.Request) {
	apierr.Write(w, r, apierr.New(http.StatusNotFound, "feature-disabled",
		"Not found", "AI estimation is not available for this account: no AI provider is configured."))
}

// requireBarcode answers 404 feature-disabled while barcode lookup is off.
func (h *V1Handler) requireBarcode(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.barcodeOn(r.Context()) {
			writeBarcodeDisabled(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireAIEstimate answers 404 feature-disabled when no AI provider is
// usable for the caller's account, without touching the request body.
func (h *V1Handler) requireAIEstimate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.aiEstimateOn(r, middleware.GetCurrentUser(r)) {
			writeAIEstimateDisabled(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
