package handler

import (
	"encoding/json"
	"fmt"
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
// `ai` is filled by buildMe, which has the request the usage lookup needs.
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

// macrosTouched reports whether the body changes anything stored in the
// macros_enabled / macro_goals JSON columns or the threshold beside them —
// the settings the web's Goals form saves and broadcasts as one.
func macrosTouched(in *v1SettingsPatch) bool {
	return in.Goals != nil || in.GoalModes != nil || in.Enabled != nil ||
		in.GoalThreshold != nil || in.AutoCalcCalories != nil
}

// macroLeaf is one present leaf of a v1MacroPatch: the metric key and whether
// it carried an explicit null.
type macroLeaf[T any] struct {
	key   string
	value *T // nil = explicit null
}

// leaves lists the present leaves of a per-metric patch in goalMetrics order.
// Absent keys are skipped: they mean "leave it alone".
func (p *v1MacroPatch[T]) leaves() []macroLeaf[T] {
	if p == nil {
		return nil
	}
	var out []macroLeaf[T]
	for _, f := range []struct {
		key string
		opt Optional[T]
	}{
		{"calories", p.Calories}, {"protein", p.Protein}, {"carbs", p.Carbs},
		{"fat", p.Fat}, {"fiber", p.Fiber}, {"sugar", p.Sugar},
	} {
		if f.opt.Set {
			out = append(out, macroLeaf[T]{key: f.key, value: f.opt.Value})
		}
	}
	return out
}

// validateMeGoals checks the parity half of a PATCH /me body before anything
// is written, collecting every violation. What it cannot check without the
// stored settings — whether auto-calc can hold after the merge — is decided in
// mergeMeGoals.
func validateMeGoals(in *v1SettingsPatch) *apierr.Problem {
	var bad []apierr.InvalidParam
	for _, l := range in.Goals.leaves() {
		if l.value != nil && (*l.value < 1 || *l.value > MaxEntryCalories) {
			bad = append(bad, apierr.InvalidParam{Name: "goals." + l.key,
				Reason: fmt.Sprintf("must be between 1 and %d, or null to clear", MaxEntryCalories)})
		}
	}
	for _, l := range in.GoalModes.leaves() {
		if l.value == nil || (*l.value != "limit" && *l.value != "target") {
			bad = append(bad, apierr.InvalidParam{Name: "goal_modes." + l.key,
				Reason: `must be "limit" or "target"; a mode cannot be cleared`})
		}
	}
	for _, l := range in.Enabled.leaves() {
		if l.value == nil {
			bad = append(bad, apierr.InvalidParam{Name: "enabled." + l.key,
				Reason: "must be true or false"})
		}
	}
	if in.GoalThreshold != nil && (*in.GoalThreshold < 0 || *in.GoalThreshold > 99) {
		bad = append(bad, apierr.InvalidParam{Name: "goal_threshold", Reason: "must be between 0 and 99"})
	}
	if in.OnboardingCompleted != nil && !*in.OnboardingCompleted {
		bad = append(bad, apierr.InvalidParam{Name: "onboarding_completed",
			Reason: "only true is accepted; the tour cannot be un-completed"})
	}
	// daily_goal is the calorie goal under its old name. Both in one body
	// must agree, or the response could not say which one won.
	if in.DailyGoal.Set && in.Goals != nil && in.Goals.Calories.Set &&
		!sameIntPtr(in.DailyGoal.Value, in.Goals.Calories.Value) {
		bad = append(bad, apierr.InvalidParam{Name: "goals.calories",
			Reason: "conflicts with daily_goal in the same request; send one of them"})
	}
	if len(bad) > 0 {
		return apierr.Unprocessable("One or more goal settings are invalid.", bad...)
	}
	return nil
}

func sameIntPtr(a, b *int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// mergeMeGoals applies the present leaves onto the account's STORED settings
// — read inside the PATCH's transaction — and leaves every other key as it
// was. That merge is the point: the web's Goals form rewrites both columns
// whole, but an API client changing one goal must not reset the others or
// their modes to defaults.
//
// It mutates enabled and goals in place and returns a 422 when an explicit
// auto_calc_calories: true cannot hold after the patch.
func mergeMeGoals(in *v1SettingsPatch, enabled, goals map[string]any) *apierr.Problem {
	for _, l := range in.Goals.leaves() {
		if l.value == nil {
			delete(goals, l.key)
		} else {
			goals[l.key] = *l.value
		}
	}
	for _, l := range in.GoalModes.leaves() {
		goals[l.key+"_mode"] = *l.value
	}
	for _, l := range in.Enabled.leaves() {
		enabled[l.key] = *l.value
	}

	if in.Enabled == nil && in.AutoCalcCalories == nil {
		return nil // auto-calc is untouched and nothing it depends on changed
	}
	// The same rule as the session settings: calories not switched off, and
	// protein, carbs and fat all on.
	canAutoCalc := enabled["calories"] != false &&
		enabled["protein"] == true && enabled["carbs"] == true && enabled["fat"] == true
	wants, _ := enabled["auto_calc_calories"].(bool)
	if in.AutoCalcCalories != nil {
		wants = *in.AutoCalcCalories
		if wants && !canAutoCalc {
			return apierr.New(http.StatusUnprocessableEntity, "auto-calc-requires-macros",
				"Auto-calc needs protein, carbs and fat",
				"auto_calc_calories needs calories, protein, carbs and fat enabled after this change.")
		}
	}
	// Switching P, C or F off while auto-calc is on turns it off silently,
	// as the web's form does.
	enabled["auto_calc_calories"] = wants && canAutoCalc
	return nil
}

// decodeSettingsJSON reads a macros_enabled / macro_goals column into a map. A
// NULL or empty column is an empty map, as service.ParseMacroUser treats it.
func decodeSettingsJSON(raw []byte) map[string]any {
	m := map[string]any{}
	_ = json.Unmarshal(raw, &m)
	if m == nil {
		m = map[string]any{}
	}
	return m
}

// macroSettingsPayload is the settings-change event body, in exactly the shape
// SettingsHandler.Macros broadcasts, so an open web tab refreshes its goals
// the same way whichever client changed them.
func macroSettingsPayload(enabled, goals map[string]any, threshold int) map[string]any {
	enabledKeys := []string{}
	for _, k := range service.MacroKeys {
		if enabled[k] == true {
			enabledKeys = append(enabledKeys, k)
		}
	}
	macroModes := map[string]any{}
	for _, key := range append([]string{"calories"}, service.MacroKeys...) {
		if v, ok := goals[key+"_mode"]; ok {
			macroModes[key] = v
		}
	}
	return map[string]any{
		"enabledMacros":    enabledKeys,
		"caloriesEnabled":  enabled["calories"] != false,
		"autoCalcCalories": enabled["auto_calc_calories"],
		"macroGoals":       goals,
		"macroModes":       macroModes,
		"goalThreshold":    threshold,
		"dailyGoal":        goals["calories"],
	}
}
