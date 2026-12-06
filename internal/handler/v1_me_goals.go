package handler

import (
	"net/http"

	"schautrack/internal/apierr"
	"schautrack/internal/model"
	"schautrack/internal/service"
)

// The goals half of GET/PATCH /me (parity contract B1; B2 owns this file).

// fillMeGoals sets the parity fields of v1Me.User from the account's stored
// settings. Pure: it reads only what is already on the user row, so the GET
// /me response matches its own schema from the moment the contract lands.
//
// B2 completes it: `ai` is left at "nothing used, unlimited" until B2 wires
// the per-account usage the dashboard reports.
func fillMeGoals(out *v1Me, user *model.User, mu service.MacroUser) {
	modes := service.GetMacroModes(mu)
	out.User.GoalModes = v1MacroSet[string]{
		Calories: modes["calories"], Protein: modes["protein"], Carbs: modes["carbs"],
		Fat: modes["fat"], Fiber: modes["fiber"], Sugar: modes["sugar"],
	}

	// A macro goal is reported even when that macro is disabled, so a
	// settings form round-trips; hence the raw map, not GetMacroGoals.
	out.User.Goals = v1MacroSet[*int]{
		Calories: service.GetCalorieGoal(mu),
		Protein:  rawMacroGoal(mu, "protein"),
		Carbs:    rawMacroGoal(mu, "carbs"),
		Fat:      rawMacroGoal(mu, "fat"),
		Fiber:    rawMacroGoal(mu, "fiber"),
		Sugar:    rawMacroGoal(mu, "sugar"),
	}

	// Calories are on unless explicitly switched off; each macro is off unless
	// explicitly switched on — the same reading the session settings use.
	on := func(key string) bool { v, ok := mu.MacrosEnabled[key].(bool); return ok && v }
	caloriesOff := false
	if v, ok := mu.MacrosEnabled["calories"].(bool); ok && !v {
		caloriesOff = true
	}
	out.User.Enabled = v1MacroSet[bool]{
		Calories: !caloriesOff,
		Protein:  on("protein"), Carbs: on("carbs"), Fat: on("fat"),
		Fiber: on("fiber"), Sugar: on("sugar"),
	}

	out.User.GoalThreshold = user.GoalThreshold
	out.User.OnboardingCompleted = user.OnboardedAt != nil
}

// rawMacroGoal reads a stored goal regardless of whether the macro is enabled.
// A missing or non-positive value is "no goal".
func rawMacroGoal(mu service.MacroUser, key string) *int {
	f, ok := mu.MacroGoals[key].(float64)
	if !ok || f <= 0 {
		return nil
	}
	v := int(f)
	return &v
}

// meGoalsPatchSet reports whether a PATCH /me body touches any field of the
// parity contract.
func meGoalsPatchSet(in *v1SettingsPatch) bool {
	return in.Goals != nil || in.GoalModes != nil || in.Enabled != nil ||
		in.GoalThreshold != nil || in.AutoCalcCalories != nil || in.Features != nil ||
		in.OnboardingCompleted != nil
}

// patchMeGoals applies the parity fields of a PATCH /me body. Until B2 lands
// it answers 501 rather than accepting the body and silently dropping the
// goals: a 200 that changed nothing would read as success to the app.
func (h *V1Handler) patchMeGoals(_ *http.Request, in *v1SettingsPatch) *apierr.Problem {
	if !meGoalsPatchSet(in) {
		return nil
	}
	return apierr.New(http.StatusNotImplemented, "not-implemented", "Not implemented",
		"This server does not support changing goals, macro toggles or features over the API yet.")
}
