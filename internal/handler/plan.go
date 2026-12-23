package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

type PlanHandler struct {
	Pool   *pgxpool.Pool
	Broker *sse.Broker
}

var validSexes = map[string]bool{"male": true, "female": true, "other": true}

var validActivityLevels = map[string]bool{
	"sedentary": true, "light": true, "moderate": true, "active": true, "very_active": true,
}

func validateHeightCm(h *float64) bool {
	return h == nil || (*h >= 50 && *h <= 300)
}

func validateBirthYear(y *int, currentYear int) bool {
	return y == nil || (*y >= 1900 && *y <= currentYear-10)
}

func validateSex(s *string) bool {
	return s == nil || validSexes[*s]
}

func validateActivityLevel(a *string) bool {
	return a == nil || validActivityLevels[*a]
}

// validateTargetWeight bounds the goal's target weight. Unlike start_weight —
// which is copied from the user's latest weight entry and so has already been
// through service.ParseWeight — TargetWeight is decoded straight off the JSON
// body as a float64, making this the only place the cap is applied. The upper
// bound keeps the value within the target_weight NUMERIC(6,2) column (max
// 9999.99) and matches ParseWeight's cap; without it a target weight >= 10000
// passes validation and then 500s on INSERT with a numeric overflow instead of
// a clean 400. NaN and ±Inf are rejected as a side effect: NaN fails every
// comparison, and +Inf exceeds the cap.
//
// The lower bound is re-checked AFTER coercion to the column's scale, for the
// same reason ParseWeight does it (#302): NUMERIC(6,2) stores 0.001 as 0.00,
// which then fails weight_goals_positive — a 500 where the caller should have
// got a 400. TargetWeight never passes through ParseWeight, so that fix does
// not reach it.
func validateTargetWeight(w float64) bool {
	return w > 0 && w <= service.MaxWeight && math.Round(w*100)/100 > 0
}

func validatePaceMode(m string) bool {
	return m == "rate" || m == "date"
}

func validateRateKgPerWeek(paceMode string, rate *float64) bool {
	if rate == nil {
		return paceMode != "rate"
	}
	// Checked whenever a rate is sent, not only in rate mode: the field is
	// stored in either mode, so a date-mode goal carrying rate 1000 overflowed
	// the column (a 500) and a negative one was stored and echoed back.
	//
	// Upper bound keeps the value within the rate_kg_per_week NUMERIC(4,2)
	// column (max 99.99); without it a rate >= 100 passes validation and then
	// 500s on INSERT with a numeric overflow instead of a clean 400.
	//
	// The lower bound is on the STORED value: the column keeps two decimals,
	// so 0.004 passed "> 0", was stored as 0.00, and the plan then dropped its
	// whole pace section for a rate of zero. Reject what would round to 0.
	return *rate > 0 && math.Round(*rate*100) >= 1 && *rate <= 99
}

// validateTargetDate requires a well-formed, strictly-future YYYY-MM-DD date
// when paceMode is "date"; it's a no-op for other pace modes. todayStr is
// injected (rather than computed here from a raw UTC clock) so the caller can
// pass the same timezone-aware "today" used to derive the goal's start_date —
// otherwise a target_date equal to the user's local "today" but after UTC
// midnight would pass this check yet equal start_date, sending a zero-length
// window into RateForDate.
//
// In rate mode a sent target_date is not the goal's deadline, but it is still
// stored in a DATE column, so it must at least be a real date: "2026-02-30"
// was a 500 from Postgres.
func validateTargetDate(paceMode string, dateStr *string, todayStr string) bool {
	if paceMode != "date" {
		return dateStr == nil || isValidDate(*dateStr)
	}
	if dateStr == nil || !isValidDate(*dateStr) {
		return false
	}
	return *dateStr > todayStr
}

// currentCalorieGoal reads the user's effective calorie target: macro_goals.calories,
// falling back to the legacy daily_goal column.
func currentCalorieGoal(user *model.User) *int {
	var macroGoals map[string]any
	// Decoding a json/jsonb column this process wrote. A NULL or empty column
	// yields an error and leaves the destination at its zero value, which is
	// exactly the intended fallback (an unset setting reads as empty), so the
	// error is discarded deliberately rather than by omission.
	_ = json.Unmarshal(user.MacroGoals, &macroGoals)
	if v, ok := macroGoals["calories"]; ok {
		if n, ok := v.(float64); ok {
			i := int(n)
			return &i
		}
	}
	return user.DailyGoal
}

// planClock is the plan's wall clock, a variable so tests can pin "now" to a
// moment that falls on different calendar days in UTC and in the user's zone.
var planClock = time.Now

// buildPlanInputs pulls everything AssemblePlan needs straight from the DB
// for the current user, normalizing weight-valued fields to kg. weight_entries
// and weight_goals are stored in the user's display unit (kg or lb), but
// AssemblePlan's BMR/BMI/TDEE math assumes kg — so lb users would otherwise
// get ~2.2x wrong results. It returns the kg-normalized inputs, the original
// (display-unit) active goal — needed by Get to echo it back to the client
// and to mark it achieved — and the user's display unit. Used by both Get and
// ApplyBudget so they compute identically.
func (h *PlanHandler) buildPlanInputs(r *http.Request, user *model.User) (service.PlanInputs, *model.WeightGoal, string, error) {
	ctx := r.Context()
	unit := user.WeightUnit

	// One clock read, expressed in the user's zone: the series window, the
	// trend cutoff, the ETA/projected dates and the body-fat reading's age are
	// all calendar arithmetic on *the user's* today. Passing the server's
	// time.Now() (UTC in the container) made every one of those a day early
	// for a user east of UTC in their morning, and a day late west of UTC in
	// their evening.
	//
	// Every weight read below stops at that today. A reading dated later (a
	// mistyped year: dates up to 2200 are valid) is not the current weight:
	// read as one, it replaced today's weight and could mark the goal
	// achieved for good.
	tz := getUserTimezone(r, user)
	now := service.NowInTz(planClock(), tz)
	today := now.Format("2006-01-02")

	lastWeight, err := service.GetLastWeightEntry(ctx, h.Pool, user.ID, today)
	if err != nil {
		return service.PlanInputs{}, nil, unit, err
	}
	var currentWeight *float64
	if lastWeight != nil {
		w := service.ToKg(lastWeight.Weight, unit)
		currentWeight = &w
	}

	// The latest body-fat reading may be older than the latest weight (body
	// composition is typically measured less often), so it is looked up
	// separately and carries the weight it was taken with.
	//
	// The lookup is deliberately unbounded into the past (it stops at today
	// like the others): the most recent reading is always worth *showing*,
	// however old. Whether it is recent enough to pick the BMR
	// formula is a separate question, decided in AssemblePlan against
	// service.BodyFatRecencyDays — bounding the query instead would hide the
	// reading and its date, leaving the user no way to see why the plan
	// silently went back to Mifflin-St Jeor.
	var bodyFat *service.BodyFatReading
	lastBodyFat, err := service.GetLastBodyFatEntry(ctx, h.Pool, user.ID, today)
	if err != nil {
		return service.PlanInputs{}, nil, unit, err
	}
	if lastBodyFat != nil && lastBodyFat.BodyFat != nil {
		bodyFat = &service.BodyFatReading{
			Date:     lastBodyFat.Date,
			WeightKg: service.ToKg(lastBodyFat.Weight, unit),
			Pct:      *lastBodyFat.BodyFat,
		}
	}

	since := service.SubtractDaysUTC(today, 179)
	series, err := service.GetWeightSeries(ctx, h.Pool, user.ID, since, today)
	if err != nil {
		return service.PlanInputs{}, nil, unit, err
	}
	for i := range series {
		series[i].Weight = service.ToKg(series[i].Weight, unit)
	}

	goal, err := service.GetActiveGoal(ctx, h.Pool, user.ID)
	if err != nil {
		return service.PlanInputs{}, nil, unit, err
	}
	// goalKg is a kg copy for the math; goal (the original, display-unit
	// object) is returned separately so the caller can echo/mutate it.
	var goalKg *model.WeightGoal
	if goal != nil {
		g := *goal
		g.StartWeight = service.ToKg(goal.StartWeight, unit)
		g.TargetWeight = service.ToKg(goal.TargetWeight, unit)
		if goal.RateKgPerWeek != nil {
			v := service.ToKg(*goal.RateKgPerWeek, unit)
			g.RateKgPerWeek = &v
		}
		goalKg = &g
	}

	inputs := service.PlanInputs{
		CurrentWeight:  currentWeight,
		CurrentBodyFat: bodyFat,
		HeightCm:       user.HeightCm,
		BirthYear:      user.BirthYear,
		Sex:            user.Sex,
		ActivityLevel:  user.ActivityLevel,
		Goal:           goalKg,
		Series:         series,
		CurrentCalGoal: currentCalorieGoal(user),
		Now:            now,
	}
	return inputs, goal, unit, nil
}

// Get handles GET /plan
func (h *PlanHandler) Get(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)

	inputs, goal, unit, err := h.buildPlanInputs(r, user)
	if err != nil {
		ErrorJSON(w, http.StatusInternalServerError, "Could not load plan.")
		return
	}

	resp := service.AssemblePlan(inputs)

	// Intentional write on a GET: when the latest weight crosses the target we
	// flip the goal to "achieved" here rather than in a separate endpoint. It's
	// idempotent and self-scoped (only the caller's own already-reached goal),
	// so it needs no CSRF; don't "clean this up" by dropping the call.
	if resp.GoalReachedNow && goal != nil {
		if err := service.MarkGoalAchieved(r.Context(), h.Pool, goal.ID); err != nil {
			slog.Error("failed to mark goal achieved", "error", err)
		} else {
			goal.Status = "achieved"
		}
	}
	// Echo the goal back in the user's display unit (AssemblePlan's Goal
	// field is the kg copy used for the math) before converting the rest of
	// the weight-valued fields.
	resp.Goal = goal
	service.ConvertPlanResponseToDisplayUnit(&resp, unit)

	JSON(w, http.StatusOK, resp)
}

// validBodyMetrics applies the four body-metric validators.
func validBodyMetrics(heightCm *float64, birthYear *int, sex, activity *string) bool {
	return validateHeightCm(heightCm) && validateBirthYear(birthYear, time.Now().Year()) &&
		validateSex(sex) && validateActivityLevel(activity)
}

// UpdateMetrics handles PUT /plan/metrics
func (h *PlanHandler) UpdateMetrics(w http.ResponseWriter, r *http.Request) {
	var body struct {
		HeightCm      *float64 `json:"height_cm"`
		BirthYear     *int     `json:"birth_year"`
		Sex           *string  `json:"sex"`
		ActivityLevel *string  `json:"activity_level"`
	}
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	if !validBodyMetrics(body.HeightCm, body.BirthYear, body.Sex, body.ActivityLevel) {
		ErrorJSON(w, http.StatusBadRequest, "Invalid body metrics.")
		return
	}

	user := middleware.GetCurrentUser(r)
	if err := service.UpdateBodyMetrics(r.Context(), h.Pool, user.ID, body.HeightCm, body.BirthYear, body.Sex, body.ActivityLevel); err != nil {
		slog.Error("failed to update body metrics", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Could not save metrics.")
		return
	}
	OkJSON(w)
}

// replaceBodyMetrics writes all four body metrics, a nil one as NULL. It is
// the PUT-replace the v1 surface offers; the session UpdateMetrics keeps
// service.UpdateBodyMetrics' partial update, which cannot clear a field.
func (h *PlanHandler) replaceBodyMetrics(ctx context.Context, userID int, heightCm *float64, birthYear *int, sex, activity *string) error {
	_, err := h.Pool.Exec(ctx,
		`UPDATE users SET height_cm = $2, birth_year = $3, sex = $4, activity_level = $5 WHERE id = $1`,
		userID, heightCm, birthYear, sex, activity)
	return err
}

// ClearMetrics handles POST /api/plan/metrics/clear. It erases all body
// metrics — the consent-withdrawal path for that data (UpdateMetrics
// intentionally preserves omitted fields, so it cannot delete anything).
func (h *PlanHandler) ClearMetrics(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	if err := service.ClearBodyMetrics(r.Context(), h.Pool, user.ID); err != nil {
		slog.Error("failed to clear body metrics", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Could not clear metrics.")
		return
	}
	OkJSON(w)
}

// The plan-write errors the two surfaces map to their own envelopes.
var (
	errInvalidGoal     = errors.New("invalid goal")
	errNoCurrentWeight = errors.New("no weight logged")
	errNoBudget        = errors.New("no active goal or incomplete body metrics")
	// errBudgetOutOfRange: the plan computed a budget outside the 1..9999
	// kcal every calorie goal is held to (a date-mode goal can demand an
	// absurd pace — 120 kg in a week is a six-figure budget).
	errBudgetOutOfRange = errors.New("budget outside the calorie goal range")
)

// planGoalInput is a weight goal as both surfaces receive it. Weights are in
// the account's own unit and are stored that way, unconverted: the plan
// converts a kg copy for its maths (buildPlanInputs) and echoes the stored
// goal back as is.
type planGoalInput struct {
	TargetWeight float64
	PaceMode     string
	RatePerWeek  *float64
	TargetDate   *string
}

// goalInvalidFields names the fields of in that fail validation; today is the
// account's calendar day, the goal's start date.
func goalInvalidFields(in planGoalInput, today string) []string {
	var bad []string
	if !validateTargetWeight(in.TargetWeight) {
		bad = append(bad, "target_weight")
	}
	if !validatePaceMode(in.PaceMode) {
		bad = append(bad, "pace_mode")
	}
	if !validateRateKgPerWeek(in.PaceMode, in.RatePerWeek) {
		bad = append(bad, "rate_per_week")
	}
	if !validateTargetDate(in.PaceMode, in.TargetDate, today) {
		bad = append(bad, "target_date")
	}
	return bad
}

// saveGoal replaces the account's active goal, starting it from the latest
// weight reading on the account's today (in tz). errInvalidGoal and
// errNoCurrentWeight are the caller's errors.
func (h *PlanHandler) saveGoal(ctx context.Context, user *model.User, tz string, in planGoalInput) (*model.WeightGoal, error) {
	startDate := service.FormatDateInTz(time.Now(), tz)
	if len(goalInvalidFields(in, startDate)) > 0 {
		return nil, errInvalidGoal
	}

	// The goal starts from the latest reading on or before its start date; a
	// future-dated one is not where the user stands today.
	lastWeight, err := service.GetLastWeightEntry(ctx, h.Pool, user.ID, startDate)
	if err != nil {
		return nil, fmt.Errorf("load current weight: %w", err)
	}
	if lastWeight == nil {
		return nil, errNoCurrentWeight
	}

	goal := &model.WeightGoal{
		UserID:        user.ID,
		StartWeight:   lastWeight.Weight,
		StartDate:     startDate,
		TargetWeight:  in.TargetWeight,
		PaceMode:      in.PaceMode,
		RateKgPerWeek: in.RatePerWeek,
		TargetDate:    in.TargetDate,
		ActivityLevel: user.ActivityLevel,
	}
	saved, err := service.UpsertActiveGoal(ctx, h.Pool, goal)
	if err != nil {
		return nil, err
	}
	if h.Broker != nil {
		h.Broker.BroadcastEntryChange(user.ID)
	}
	return saved, nil
}

// UpsertGoal handles PUT /plan/goal
func (h *PlanHandler) UpsertGoal(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TargetWeight float64  `json:"target_weight"`
		PaceMode     string   `json:"pace_mode"`
		RatePerWeek  *float64 `json:"rate_per_week"`
		TargetDate   *string  `json:"target_date"`

		// LegacyRateKgPerWeek accepts the pre-#396 spelling. The response
		// renamed to rate_per_week because the value is in the account's unit,
		// but this is a REQUEST field too — refusing the old name would break
		// any client written against the previous shape for no benefit, and
		// the two cannot disagree because only one is ever read.
		LegacyRateKgPerWeek *float64 `json:"rate_kg_per_week"`
	}
	if err := ReadJSON(r, &body); err != nil {
		ErrorJSON(w, http.StatusBadRequest, "Invalid request.")
		return
	}
	if body.RatePerWeek == nil {
		body.RatePerWeek = body.LegacyRateKgPerWeek
	}

	user := middleware.GetCurrentUser(r)
	saved, err := h.saveGoal(r.Context(), user, getUserTimezone(r, user), planGoalInput{
		TargetWeight: body.TargetWeight, PaceMode: body.PaceMode,
		RatePerWeek: body.RatePerWeek, TargetDate: body.TargetDate,
	})
	switch {
	case err == nil:
		JSON(w, http.StatusOK, map[string]any{"ok": true, "goal": saved})
	case errors.Is(err, errInvalidGoal):
		ErrorJSON(w, http.StatusBadRequest, "Invalid goal.")
	case errors.Is(err, errNoCurrentWeight):
		ErrorJSON(w, http.StatusBadRequest, "Log a weight entry before setting a goal.")
	default:
		slog.Error("failed to upsert weight goal", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Could not save goal.")
	}
}

// applyBudget writes the plan's computed daily budget to the account's
// calorie goal and returns it; errNoBudget when the plan has none.
func (h *PlanHandler) applyBudget(r *http.Request, user *model.User) (int, error) {
	inputs, _, _, err := h.buildPlanInputs(r, user)
	if err != nil {
		return 0, fmt.Errorf("build plan inputs: %w", err)
	}
	resp := service.AssemblePlan(inputs)
	if resp.Computed == nil {
		return 0, errNoBudget
	}
	budget := resp.Computed.BudgetKcal
	if budget < 1 || budget > MaxEntryCalories {
		return budget, errBudgetOutOfRange
	}

	// Only the calories key changes, and it is changed in SQL on the row as
	// committed, not by writing back the macro_goals loaded with the session's
	// user: that copy is as old as the request, and writing it whole reverted
	// any goal saved meanwhile (Settings, PATCH /me). NULLIF turns a JSON null
	// (not SQL NULL, so COALESCE alone misses it) into {} so jsonb_set has an
	// object to write into.
	if _, err := h.Pool.Exec(r.Context(), `
		UPDATE users
		SET macro_goals = jsonb_set(COALESCE(NULLIF(macro_goals, 'null'::jsonb), '{}'::jsonb), '{calories}', to_jsonb($1::int))
		WHERE id = $2`, budget, user.ID); err != nil {
		return 0, err
	}
	if h.Broker != nil {
		h.Broker.BroadcastEntryChange(user.ID)
		// The calorie goal is a setting: the app reloads the account (and its
		// goals) only on settings-change, the web its Settings form, so
		// without this other devices kept showing the old goal.
		h.Broker.BroadcastSettingsChange(user.ID, map[string]any{"dailyGoal": budget})
	}
	return budget, nil
}

// ApplyBudget handles POST /plan/goal/apply-budget
func (h *PlanHandler) ApplyBudget(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)

	budget, err := h.applyBudget(r, user)
	switch {
	case err == nil:
		JSON(w, http.StatusOK, map[string]any{"ok": true, "budget": budget})
	case errors.Is(err, errNoBudget):
		ErrorJSON(w, http.StatusBadRequest, "No active goal or incomplete body metrics.")
	case errors.Is(err, errBudgetOutOfRange):
		ErrorJSON(w, http.StatusBadRequest, fmt.Sprintf(
			"The plan's budget of %d kcal is outside the 1–%d kcal a calorie goal allows. Choose a later target date or a slower pace.",
			budget, MaxEntryCalories))
	default:
		slog.Error("failed to apply plan budget", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Could not apply budget.")
	}
}

// planView is the plan as GET /api/v1/plan shows it: assembled from the
// account's data, the goal echoed in the account's unit, every weight in that
// unit. Unlike the session Get it never marks a goal achieved.
func (h *PlanHandler) planView(r *http.Request, user *model.User) (service.PlanResponse, error) {
	inputs, goal, unit, err := h.buildPlanInputs(r, user)
	if err != nil {
		return service.PlanResponse{}, err
	}
	resp := service.AssemblePlan(inputs)
	resp.Goal = goal
	service.ConvertPlanResponseToDisplayUnit(&resp, unit)
	return resp, nil
}

// AbandonGoal handles POST /plan/goal/abandon
func (h *PlanHandler) AbandonGoal(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetCurrentUser(r)
	if err := service.AbandonActiveGoal(r.Context(), h.Pool, user.ID); err != nil {
		slog.Error("failed to abandon weight goal", "error", err)
		ErrorJSON(w, http.StatusInternalServerError, "Could not abandon goal.")
		return
	}
	if h.Broker != nil {
		h.Broker.BroadcastEntryChange(user.ID)
	}
	OkJSON(w)
}
