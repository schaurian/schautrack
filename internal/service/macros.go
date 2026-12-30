package service

import (
	"encoding/json"
	"strconv"
)

var MacroKeys = []string{"protein", "carbs", "fat", "fiber", "sugar"}

type MacroLabel struct {
	Short string `json:"short"`
	Label string `json:"label"`
}

var MacroLabels = map[string]MacroLabel{
	"protein": {Short: "P", Label: "Protein"},
	"carbs":   {Short: "C", Label: "Carbs"},
	"fat":     {Short: "F", Label: "Fat"},
	"fiber":   {Short: "Fi", Label: "Fiber"},
	"sugar":   {Short: "S", Label: "Sugar"},
}

var MacroGoalModes = map[string]string{
	"calories": "limit",
	"protein":  "target",
	"carbs":    "limit",
	"fat":      "limit",
	"fiber":    "target",
	"sugar":    "limit",
}

// DotStatusRank orders the dot statuses from best to worst. "pending" is a day
// that is still running with nothing decided yet: it outranks "under" (one
// metric still open keeps the day open) but never a real overshoot.
var DotStatusRank = map[string]int{
	"none": 0, "zero": 1, "under": 2, "pending": 3, "over": 4, "over_threshold": 5,
}

// MacroUser is a minimal interface for macro functions.
// Works with both model.User and linked user data.
type MacroUser struct {
	MacrosEnabled map[string]any
	MacroGoals    map[string]any
	DailyGoal     *int
	GoalThreshold int
}

func ParseMacroUser(macrosEnabledJSON, macroGoalsJSON json.RawMessage, dailyGoal *int, goalThreshold int) MacroUser {
	me := make(map[string]any)
	mg := make(map[string]any)
	// Decoding a json/jsonb column this process wrote. A NULL or empty column
	// yields an error and leaves the destination at its zero value, which is
	// exactly the intended fallback (an unset setting reads as empty), so the
	// error is discarded deliberately rather than by omission.
	_ = json.Unmarshal(macrosEnabledJSON, &me)
	_ = json.Unmarshal(macroGoalsJSON, &mg)
	return MacroUser{MacrosEnabled: me, MacroGoals: mg, DailyGoal: dailyGoal, GoalThreshold: goalThreshold}
}

func GetEnabledMacros(u MacroUser) []string {
	result := make([]string, 0)
	for _, key := range MacroKeys {
		if v, ok := u.MacrosEnabled[key]; ok && v == true {
			result = append(result, key)
		}
	}
	return result
}

func GetMacroGoals(u MacroUser) map[string]int {
	enabled := GetEnabledMacros(u)
	result := make(map[string]int)
	for _, key := range enabled {
		if v := getGoalValue(u.MacroGoals, key); v > 0 {
			result[key] = v
		}
	}
	return result
}

func GetMacroModes(u MacroUser) map[string]string {
	result := make(map[string]string)
	keys := append([]string{"calories"}, MacroKeys...)
	for _, key := range keys {
		v, _ := u.MacroGoals[key+"_mode"].(string)
		result[key] = ResolveMacroMode(key, v)
	}
	return result
}

// ResolveMacroMode is the one place a metric's mode falls back to its default:
// a stored "limit" or "target" wins, anything else (never set, empty, junk)
// reads as MacroGoalModes[metric] — protein and fiber are targets, the rest
// limits. The web (client/src/lib/macros.ts DEFAULT_GOAL_MODES) and the app
// (Me.DEFAULT_MODES) mirror the table for a stale or partial payload, and
// TestClientGoalModeDefaultsMatchServer keeps all three equal.
func ResolveMacroMode(metric, mode string) string {
	if mode == "limit" || mode == "target" {
		return mode
	}
	if def, ok := MacroGoalModes[metric]; ok {
		return def
	}
	return "limit"
}

func GetCalorieGoal(u MacroUser) *int {
	if v := getGoalValue(u.MacroGoals, "calories"); v > 0 {
		return &v
	}
	return u.DailyGoal
}

type MacroStatus struct {
	StatusClass string `json:"statusClass"`
	StatusText  string `json:"statusText"`
}

// StatusPending is the class of a goal on a day that is not over yet and whose
// outcome is still open: a limit not yet reached, a target not yet met. It is
// drawn neutral, never as a judgement (design review r1 #7).
const StatusPending = "macro-stat--pending"

// ComputeMacroStatus judges a finished day. Red (danger) means over a limit by
// more than the threshold, and only that: a limit exceeded within the
// threshold is amber, and a missed target is amber however far it was missed —
// not eating enough protein is not the same failure as overeating.
func ComputeMacroStatus(total int, goal *int, mode string, threshold int) MacroStatus {
	if goal == nil || *goal == 0 {
		return MacroStatus{StatusClass: "", StatusText: "No goal set"}
	}
	g := *goal

	if mode == "target" {
		if total >= g {
			over := total - g
			if over > 0 {
				return MacroStatus{StatusClass: "macro-stat--success", StatusText: strconv.Itoa(over) + " over target"}
			}
			return MacroStatus{StatusClass: "macro-stat--success", StatusText: "Goal met"}
		}
		return MacroStatus{StatusClass: "macro-stat--warning", StatusText: strconv.Itoa(g-total) + " remaining"}
	}

	// Limit mode
	if total <= g {
		return MacroStatus{StatusClass: "macro-stat--success", StatusText: strconv.Itoa(g-total) + " remaining"}
	}
	over := total - g
	if over*100 > g*threshold {
		return MacroStatus{StatusClass: "macro-stat--danger", StatusText: strconv.Itoa(over) + " over"}
	}
	return MacroStatus{StatusClass: "macro-stat--warning", StatusText: strconv.Itoa(over) + " over"}
}

// ComputeDayStatus is ComputeMacroStatus for a day that may still be running.
// A day that is not over is coloured only once its outcome is settled — a
// limit already exceeded, a target already met; until then it is pending.
func ComputeDayStatus(total int, goal *int, mode string, threshold int, dayOver bool) MacroStatus {
	s := ComputeMacroStatus(total, goal, mode, threshold)
	if dayOver || goal == nil || *goal == 0 {
		return s
	}
	settled := (mode == "target" && total >= *goal) || (mode != "target" && total > *goal)
	if settled {
		return s
	}
	return MacroStatus{StatusClass: StatusPending, StatusText: s.StatusText}
}

func ComputeDotStatus(statusClass string) string {
	switch statusClass {
	case "macro-stat--success":
		return "under"
	case "macro-stat--danger":
		return "over_threshold"
	case "macro-stat--warning":
		return "over"
	case StatusPending:
		return "pending"
	default:
		return "over"
	}
}

func WorstDotStatus(statuses []string) string {
	worst := "none"
	for _, s := range statuses {
		if DotStatusRank[s] > DotStatusRank[worst] {
			worst = s
		}
	}
	return worst
}

func IsAutoCalcCalories(u MacroUser) bool {
	v, _ := u.MacrosEnabled["auto_calc_calories"].(bool)
	return v
}

func ComputeCaloriesFromMacros(protein, carbs, fat int) *int {
	if protein == 0 && carbs == 0 && fat == 0 {
		return nil
	}
	result := protein*4 + carbs*4 + fat*9
	return &result
}

func getGoalValue(goals map[string]any, key string) int {
	if goals == nil {
		return 0
	}
	v, ok := goals[key]
	if !ok {
		return 0
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	}
	return 0
}
