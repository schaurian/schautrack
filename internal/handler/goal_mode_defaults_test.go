package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/service"
)

// A goal whose mode was never saved is judged by its default
// (service.MacroGoalModes): protein and fiber are targets, the rest limits.
// buildDailyStats used to fall back to "limit" for any metric its modes map
// lacked, so a protein goal without a mode was rated as a ceiling.
func TestBuildDailyStatsDefaultsUnsetModes(t *testing.T) {
	goal := 2000
	const day, today = "2025-03-14", "2025-03-16"
	stats := buildDailyStats([]string{day}, map[string]int{day: 1500}, &goal,
		[]string{"protein", "fiber", "sugar"},
		map[string]int{"protein": 150, "fiber": 30, "sugar": 50},
		map[string]string{}, // nothing saved, and the caller resolved nothing
		map[string]map[string]int{day: {"protein": 60, "fiber": 10, "sugar": 20}}, 10, today)

	want := map[string]string{"calories": "limit", "protein": "target", "fiber": "target", "sugar": "limit"}
	got := map[string]string{}
	for _, g := range stats[0].Goals {
		got[g.Metric] = g.Mode
	}
	for metric, mode := range want {
		if got[metric] != mode {
			t.Errorf("%s mode = %q, want its default %q (goals %+v)", metric, got[metric], mode, stats[0].Goals)
		}
	}
	// 60 of a 150 g protein target is a missed target (amber, dot "over"),
	// not comfortably under a ceiling ("under").
	for _, g := range stats[0].Goals {
		if g.Metric == "protein" && g.Status != "over" {
			t.Errorf("protein 60/150 with no saved mode: status %q, want over (a target missed)", g.Status)
		}
	}
}

// The SPA's goal settings read the mode of every metric from /api/me and
// /api/settings: each must carry all six, resolved, so an unset protein shows
// as a target there instead of blank. A saved mode is reported as saved.
func TestSessionPayloadsCarryResolvedGoalModes(t *testing.T) {
	e := newV1Env(t)
	cfg := &config.Config{}
	cache := database.NewSettingsCache(e.Pool)
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET macro_goals = '{"protein":150,"fiber":30,"fat_mode":"target"}' WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"calories": "limit", "protein": "target", "carbs": "limit", "fat": "target", "fiber": "target", "sugar": "limit"}
	for path, h := range map[string]http.HandlerFunc{
		"/api/me":       Me(e.Pool, "", cache, cfg),
		"/api/settings": Settings(e.Pool, "", cache, cfg),
	} {
		rec := httptest.NewRecorder()
		h(rec, e.sessionRequest(http.MethodGet, path, nil, e.UserID))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body.String())
		}
		var body struct {
			User struct {
				MacroModes map[string]string `json:"macroModes"`
			} `json:"user"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		for metric, mode := range want {
			if body.User.MacroModes[metric] != mode {
				t.Errorf("GET %s user.macroModes.%s = %q, want %q (all: %v)", path, metric, body.User.MacroModes[metric], mode, body.User.MacroModes)
			}
		}
	}
}

// The dashboard's statuses, deltas and rings come from macroModes,
// macroStatuses and dailyStats[].goals: a protein goal with no saved mode is a
// target in all three.
func TestDashboardJudgesUnsetProteinAsTarget(t *testing.T) {
	e := newV1Env(t)
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET macros_enabled = '{"calories":true,"protein":true}',
		macro_goals = '{"calories":2000,"protein":150}' WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	user, err := middleware.GetUserByID(e.Ctx, e.Pool, e.UserID)
	if err != nil {
		t.Fatal(err)
	}
	h := &EntriesHandler{Pool: e.Pool, Cfg: &config.Config{}, Settings: database.NewSettingsCache(e.Pool)}
	rec := httptest.NewRecorder()
	h.Dashboard(rec, httptest.NewRequest(http.MethodGet, "/api/dashboard", nil).WithContext(middleware.WithTestUser(e.Ctx, user)))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/dashboard: %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		MacroModes    map[string]string `json:"macroModes"`
		MacroStatuses map[string]struct {
			StatusClass string `json:"statusClass"`
		} `json:"macroStatuses"`
		DailyStats []struct {
			Goals []dayGoal `json:"goals"`
		} `json:"dailyStats"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.MacroModes["protein"] != "target" || body.MacroModes["calories"] != "limit" {
		t.Errorf("macroModes = %v, want protein target and calories limit", body.MacroModes)
	}
	// Nothing logged today against a 150 g target: still open, not "under a limit".
	if got := body.MacroStatuses["protein"].StatusClass; got != service.ComputeDayStatus(0, intPtr(150), "target", 0, false).StatusClass {
		t.Errorf("macroStatuses.protein = %q, want the target verdict", got)
	}
	for _, d := range body.DailyStats {
		for _, g := range d.Goals {
			if g.Metric == "protein" && g.Mode != "target" {
				t.Errorf("dailyStats goal protein mode = %q, want target", g.Mode)
			}
		}
	}
}

func intPtr(n int) *int { return &n }

// The web and the app keep a copy of the default modes for a payload that
// lacks one (stale cache, older server). Each copy must be the server's table;
// the app's own unit test pins it too, because app-only changes do not run
// this package.
func TestClientGoalModeDefaultsMatchServer(t *testing.T) {
	// client/src/lib/macros.ts: export const DEFAULT_GOAL_MODES = { calories: 'limit', ... }
	ts := readRepoFile(t, "client", "src", "lib", "macros.ts")
	m := regexp.MustCompile(`(?s)export const DEFAULT_GOAL_MODES[^=]*=\s*\{(.*?)\}`).FindSubmatch(ts)
	if m == nil {
		t.Fatal("client/src/lib/macros.ts: no `export const DEFAULT_GOAL_MODES = { ... }` found")
	}
	got := map[string]string{}
	for _, kv := range regexp.MustCompile(`(\w+):\s*'(\w+)'`).FindAllSubmatch(m[1], -1) {
		got[string(kv[1])] = string(kv[2])
	}
	assertModesEqual(t, "client DEFAULT_GOAL_MODES", got)

	// app/shared/.../V1Models.kt: val DEFAULT_MODES = MacroSet("limit", "target", ...), in Metric order.
	kt := readRepoFile(t, "app", "shared", "src", "commonMain", "kotlin", "to", "schauer", "schautrack", "data", "model", "V1Models.kt")
	k := regexp.MustCompile(`val DEFAULT_MODES = MacroSet\(([^)]*)\)`).FindSubmatch(kt)
	if k == nil {
		t.Fatal("V1Models.kt: no `val DEFAULT_MODES = MacroSet(...)` found")
	}
	vals := regexp.MustCompile(`"(\w+)"`).FindAllSubmatch(k[1], -1)
	order := append([]string{"calories"}, service.MacroKeys...) // MacroSet(calories, protein, carbs, fat, fiber, sugar)
	if len(vals) != len(order) {
		t.Fatalf("app DEFAULT_MODES has %d values, want %d", len(vals), len(order))
	}
	gotKt := map[string]string{}
	for i, key := range order {
		gotKt[key] = string(vals[i][1])
	}
	assertModesEqual(t, "app DEFAULT_MODES", gotKt)
}

func readRepoFile(t *testing.T, parts ...string) []byte {
	t.Helper()
	path := filepath.Join(append([]string{"..", ".."}, parts...)...)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}

func assertModesEqual(t *testing.T, what string, got map[string]string) {
	t.Helper()
	if len(got) != len(service.MacroGoalModes) {
		t.Errorf("%s = %v, want exactly the server's %v", what, got, service.MacroGoalModes)
	}
	for k, v := range service.MacroGoalModes {
		if got[k] != v {
			t.Errorf("%s[%s] = %q, server default is %q", what, k, got[k], v)
		}
	}
}
