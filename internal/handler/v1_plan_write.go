package handler

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"schautrack/internal/apierr"
	"schautrack/internal/middleware"
	"schautrack/internal/service"
)

// Plan writes (parity contract, B3). They run the same PlanHandler logic the
// web's session endpoints run — validation, the goal's start weight and date,
// the budget — and answer with the plan as GET /api/v1/plan shows it after the
// change, so the app redraws from one response.

func (h *V1Handler) planHandler() *PlanHandler {
	return &PlanHandler{Pool: h.Pool, Broker: h.Broker}
}

// writePlanV1 answers 200 with the caller's plan, read fresh: a metrics write
// changed the user row the request authenticated with.
func (h *V1Handler) writePlanV1(w http.ResponseWriter, r *http.Request) {
	user, err := middleware.GetUserByID(r.Context(), h.Pool, v1User(r).ID)
	if err != nil {
		apierr.Write(w, r, dbFail("reload user", err))
		return
	}
	plan, err := h.planHandler().planView(r, user)
	if err != nil {
		apierr.Write(w, r, dbFail("build plan", err))
		return
	}
	writeV1(w, http.StatusOK, plan)
}

// PutPlanMetricsV1 handles PUT /api/v1/plan/metrics. It replaces all four
// metrics: an absent field is cleared, like null.
func (h *V1Handler) PutPlanMetricsV1(w http.ResponseWriter, r *http.Request) {
	var in v1PlanMetrics
	if prob := decodeV1(w, r, &in); prob != nil {
		apierr.Write(w, r, prob)
		return
	}

	var bad []apierr.InvalidParam
	if !validateHeightCm(in.HeightCm) {
		bad = append(bad, apierr.InvalidParam{Name: "height_cm", Reason: "must be between 50 and 300"})
	}
	if !validateBirthYear(in.BirthYear, time.Now().Year()) {
		bad = append(bad, apierr.InvalidParam{Name: "birth_year", Reason: "must be from 1900 to ten years ago"})
	}
	if !validateSex(in.Sex) {
		bad = append(bad, apierr.InvalidParam{Name: "sex", Reason: "must be male, female or other"})
	}
	if !validateActivityLevel(in.ActivityLevel) {
		bad = append(bad, apierr.InvalidParam{Name: "activity_level",
			Reason: "must be sedentary, light, moderate, active or very_active"})
	}
	if len(bad) > 0 {
		apierr.Write(w, r, apierr.Unprocessable("The body metrics are invalid.", bad...))
		return
	}

	if err := h.planHandler().replaceBodyMetrics(r.Context(), v1User(r).ID,
		in.HeightCm, in.BirthYear, in.Sex, in.ActivityLevel); err != nil {
		apierr.Write(w, r, dbFail("replace body metrics", err))
		return
	}
	h.writePlanV1(w, r)
}

// DeletePlanMetricsV1 handles DELETE /api/v1/plan/metrics: the withdrawal of
// the body metrics, as POST /api/plan/metrics/clear on the web.
func (h *V1Handler) DeletePlanMetricsV1(w http.ResponseWriter, r *http.Request) {
	if err := service.ClearBodyMetrics(r.Context(), h.Pool, v1User(r).ID); err != nil {
		apierr.Write(w, r, dbFail("clear body metrics", err))
		return
	}
	h.writePlanV1(w, r)
}

// PutPlanGoalV1 handles PUT /api/v1/plan/goal. The weights are in the
// account's unit and are stored as sent, exactly as the web's PUT does.
func (h *V1Handler) PutPlanGoalV1(w http.ResponseWriter, r *http.Request) {
	var in v1PlanGoal
	if prob := decodeV1(w, r, &in); prob != nil {
		apierr.Write(w, r, prob)
		return
	}
	goal := planGoalInput(in)

	user := v1User(r)
	tz := getUserTimezone(r, user)
	if bad := goalInvalidFields(goal, service.FormatDateInTz(time.Now(), tz)); len(bad) > 0 {
		params := make([]apierr.InvalidParam, 0, len(bad))
		for _, name := range bad {
			params = append(params, apierr.InvalidParam{Name: name, Reason: goalFieldRule[name]})
		}
		apierr.Write(w, r, apierr.Unprocessable("The goal is invalid.", params...))
		return
	}

	_, err := h.planHandler().saveGoal(r.Context(), user, tz, goal)
	switch {
	case err == nil:
		h.writePlanV1(w, r)
	case errors.Is(err, errNoCurrentWeight):
		apierr.Write(w, r, apierr.New(http.StatusConflict, "no-current-weight", "No current weight",
			"A goal starts from the latest weight reading. Log a weight first."))
	case errors.Is(err, errInvalidGoal):
		// The checks above passed; only a day boundary between the two reads
		// gets here (target_date became today).
		apierr.Write(w, r, apierr.Unprocessable("The goal is invalid.",
			apierr.InvalidParam{Name: "target_date", Reason: goalFieldRule["target_date"]}))
	default:
		apierr.Write(w, r, dbFail("save goal", err))
	}
}

// goalFieldRule is the invalid_params reason for each goal field.
var goalFieldRule = map[string]string{
	"target_weight": fmt.Sprintf("must be greater than 0 and at most %g", service.MaxWeight),
	"pace_mode":     "must be rate or date",
	"rate_per_week": "required for pace_mode rate; when sent, at least 0.01 and at most 99",
	"target_date":   "required for pace_mode date, a YYYY-MM-DD date after today; when sent in rate mode, a valid YYYY-MM-DD date",
}

// DeletePlanGoalV1 handles DELETE /api/v1/plan/goal: abandon the active goal.
// 404 when there is none, so a client can tell "abandoned" from "nothing to
// abandon".
func (h *V1Handler) DeletePlanGoalV1(w http.ResponseWriter, r *http.Request) {
	user := v1User(r)
	goal, err := service.GetActiveGoal(r.Context(), h.Pool, user.ID)
	if err != nil {
		apierr.Write(w, r, dbFail("load goal", err))
		return
	}
	if goal == nil {
		apierr.Write(w, r, apierr.NotFound("There is no active weight goal."))
		return
	}
	if err := service.AbandonActiveGoal(r.Context(), h.Pool, user.ID); err != nil {
		apierr.Write(w, r, dbFail("abandon goal", err))
		return
	}
	h.broadcastEntries(user.ID)
	h.writePlanV1(w, r)
}

// ApplyPlanBudgetV1 handles POST /api/v1/plan/goal/apply-budget: make the
// plan's computed daily budget the account's calorie goal. It takes no body.
func (h *V1Handler) ApplyPlanBudgetV1(w http.ResponseWriter, r *http.Request) {
	budget, err := h.planHandler().applyBudget(r, v1User(r))
	switch {
	case err == nil:
		writeV1(w, http.StatusOK, v1AppliedBudget{Budget: budget})
	case errors.Is(err, errNoBudget):
		apierr.Write(w, r, apierr.New(http.StatusConflict, "no-budget", "No budget",
			"The plan has no budget to apply: set a weight goal and all four body metrics first."))
	case errors.Is(err, errBudgetOutOfRange):
		apierr.Write(w, r, apierr.New(http.StatusConflict, "budget-out-of-range", "Budget out of range",
			fmt.Sprintf("The plan's budget of %d kcal is outside the 1-%d kcal a calorie goal allows. Choose a later target date or a slower pace.",
				budget, MaxEntryCalories)))
	default:
		apierr.Write(w, r, dbFail("apply budget", err))
	}
}
