package handler

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"schautrack/internal/apierr"
	"schautrack/internal/service"
)

// maxDaysSpan bounds GET /days: at most this many days, inclusive. It covers
// the web's largest preset (120) and a custom year with room to spare, while
// keeping one request to a single bounded scan.
const maxDaysSpan = 400

// DaysV1 handles GET /api/v1/days: one row per day in [from, to], with the
// day's totals and the status dot the web's timeline draws.
//
// The status comes from the same grouped totals query and the same
// buildDailyStats the dashboard uses, judged against the TARGET account's
// calorie goal, macro goals, modes, enabled macros and threshold. A friend's
// day is "over" by their goal, not by the caller's.
//
// ?user= is authorized first, before the dates are read: the spec documents
// it, and TestV1SpecDocumentsUserParamExactlyWhereItWorks holds every endpoint
// that documents it to resolving it before anything else.
func (h *V1Handler) DaysV1(w http.ResponseWriter, r *http.Request) {
	tgt, prob := h.resolveTarget(r, service.ShareNutrition)
	if prob != nil {
		apierr.Write(w, r, prob)
		return
	}

	days, prob := daysParam(r)
	if prob != nil {
		apierr.Write(w, r, prob)
		return
	}

	totals, macroTotals, counts, err := getDayRollup(r.Context(), h.Pool, tgt.User.ID, days[0], days[len(days)-1])
	if err != nil {
		apierr.Write(w, r, dbFail("load day totals", err))
		return
	}

	mu := service.ParseMacroUser(tgt.User.MacrosEnabled, tgt.User.MacroGoals, tgt.User.DailyGoal, tgt.User.GoalThreshold)
	goal := service.GetCalorieGoal(mu)
	enabledMacros := service.GetEnabledMacros(mu)
	// As on the dashboard: macro totals take part in the dots only when the
	// account shows macros at all.
	var dotMacros map[string]map[string]int
	if len(enabledMacros) > 0 {
		dotMacros = macroTotals
	}
	stats := buildDailyStats(days, totals, goal, enabledMacros,
		service.GetMacroGoals(mu), service.GetMacroModes(mu), dotMacros, mu.GoalThreshold,
		service.FormatDateInTz(time.Now(), tgt.tz()))

	// A linked account's untracked macros are not shared (the web's dashboard
	// shows them as "Not shared"); your own day lists all five.
	shown := service.MacroKeys
	if !tgt.IsSelf {
		shown = enabledMacros
	}

	out := v1Days{Data: make([]v1DayStat, 0, len(stats)), Goal: goal, Threshold: mu.GoalThreshold}
	for _, st := range stats {
		day := v1DayStat{
			Date:       st.Date,
			Calories:   st.Total,
			Macros:     map[string]int{},
			EntryCount: counts[st.Date],
			Status:     st.Status,
			Goals:      make([]v1DayGoal, 0, len(st.Goals)),
		}
		for _, g := range st.Goals {
			day.Goals = append(day.Goals, v1DayGoal{Metric: g.Metric, Total: g.Total, Goal: g.Goal, Mode: g.Mode, Status: g.Status})
		}
		for _, k := range shown {
			day.Macros[k] = macroTotals[st.Date][k]
		}
		if c := st.decider; c != nil {
			day.Reason = &v1DotReason{Metric: c.Metric, Total: c.Total, Goal: c.Goal, Mode: c.Mode}
		}
		out.Data = append(out.Data, day)
	}
	writeV1(w, http.StatusOK, out)
}

// daysParam reads `from` and `to` and returns every date between them,
// ascending. Both are required; a missing, malformed, reversed or over-long
// range is a 422 naming the parameter.
func daysParam(r *http.Request) ([]string, *apierr.Problem) {
	parse := func(name string) (time.Time, *apierr.InvalidParam) {
		v := strings.TrimSpace(r.URL.Query().Get(name))
		if v == "" {
			return time.Time{}, &apierr.InvalidParam{Name: name, Reason: "required, as YYYY-MM-DD"}
		}
		if !isValidDate(v) {
			return time.Time{}, &apierr.InvalidParam{Name: name, Reason: "must be a date in YYYY-MM-DD format"}
		}
		t, _ := time.Parse("2006-01-02", v)
		return t, nil
	}
	from, badFrom := parse("from")
	to, badTo := parse("to")
	var bad []apierr.InvalidParam
	for _, b := range []*apierr.InvalidParam{badFrom, badTo} {
		if b != nil {
			bad = append(bad, *b)
		}
	}
	if len(bad) > 0 {
		return nil, apierr.Unprocessable("The date range is invalid.", bad...)
	}
	if from.After(to) {
		return nil, apierr.Unprocessable("The date range is invalid.",
			apierr.InvalidParam{Name: "from", Reason: "must not be after to"})
	}
	// Both are UTC midnights from time.Parse, so the difference is whole days.
	if span := int(to.Sub(from).Hours()/24) + 1; span > maxDaysSpan {
		return nil, apierr.Unprocessable("The date range is too long.",
			apierr.InvalidParam{Name: "to", Reason: fmt.Sprintf("the range spans %d days; at most %d are allowed", span, maxDaysSpan)})
	}

	var days []string
	for d := from; !d.After(to); d = d.AddDate(0, 0, 1) {
		days = append(days, d.Format("2006-01-02"))
	}
	return days, nil
}
