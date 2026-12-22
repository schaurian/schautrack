package service

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLinkUserAsMacroUser(t *testing.T) {
	tests := []struct {
		name          string
		lu            LinkUser
		wantGoal      *int
		wantThreshold int
	}{
		{
			"with goals and threshold",
			LinkUser{
				DailyGoal:     intPtr(2000),
				GoalThreshold: 15,
				MacrosEnabled: json.RawMessage(`{"protein":true,"carbs":false}`),
				MacroGoals:    json.RawMessage(`{"protein":150,"calories":2000}`),
			},
			intPtr(2000),
			15,
		},
		{
			"empty JSON objects",
			LinkUser{
				MacrosEnabled: json.RawMessage(`{}`),
				MacroGoals:    json.RawMessage(`{}`),
				GoalThreshold: 10,
			},
			nil,
			10,
		},
		{
			"nil JSON fields default gracefully",
			LinkUser{
				MacrosEnabled: nil,
				MacroGoals:    nil,
				GoalThreshold: 10,
			},
			nil,
			10,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mu := tt.lu.AsMacroUser()

			if mu.GoalThreshold != tt.wantThreshold {
				t.Errorf("GoalThreshold = %d, want %d", mu.GoalThreshold, tt.wantThreshold)
			}
			if (mu.DailyGoal == nil) != (tt.wantGoal == nil) {
				t.Errorf("DailyGoal = %v, want %v", mu.DailyGoal, tt.wantGoal)
			} else if mu.DailyGoal != nil && *mu.DailyGoal != *tt.wantGoal {
				t.Errorf("DailyGoal = %d, want %d", *mu.DailyGoal, *tt.wantGoal)
			}

			// MacrosEnabled and MacroGoals should be populated maps (not nil)
			if mu.MacrosEnabled == nil {
				t.Error("MacrosEnabled should not be nil")
			}
			if mu.MacroGoals == nil {
				t.Error("MacroGoals should not be nil")
			}
		})
	}
}

func TestLinkUserAsMacroUserEnabledMacros(t *testing.T) {
	lu := LinkUser{
		MacrosEnabled: json.RawMessage(`{"protein":true,"carbs":true,"fat":false}`),
		MacroGoals:    json.RawMessage(`{"protein":150,"carbs":200}`),
		GoalThreshold: 10,
	}
	mu := lu.AsMacroUser()
	enabled := GetEnabledMacros(mu)

	// Should include protein and carbs, not fat
	if len(enabled) != 2 {
		t.Fatalf("GetEnabledMacros() returned %d macros, want 2: %v", len(enabled), enabled)
	}
	if enabled[0] != "protein" || enabled[1] != "carbs" {
		t.Errorf("GetEnabledMacros() = %v, want [protein carbs]", enabled)
	}
}

func TestLinkStateDefaults(t *testing.T) {
	state := LinkState{Incoming: []LinkRequest{}, Outgoing: []LinkRequest{}}
	if len(state.Incoming) != 0 {
		t.Errorf("Incoming should be empty, got %d", len(state.Incoming))
	}
	if len(state.Outgoing) != 0 {
		t.Errorf("Outgoing should be empty, got %d", len(state.Outgoing))
	}
}

func TestSanitizeShareMap(t *testing.T) {
	got := SanitizeShareMap(map[string]bool{
		"nutrition": true,
		"todos":     true,
		"bogus":     true, // unknown key must be dropped
		// weight, notes omitted -> must default false
	})
	// Built from ShareCategories rather than written out, so adding a category
	// does not silently make this assert the wrong arity — the previous
	// hardcoded four-key map had to be edited by hand every time.
	want := map[string]bool{}
	for _, c := range ShareCategories {
		want[c] = false
	}
	want["nutrition"] = true
	want["todos"] = true
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d (map=%v)", len(got), len(want), got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("key %q = %v, want %v", k, got[k], v)
		}
	}
	if _, ok := got["bogus"]; ok {
		t.Errorf("unknown key was not dropped: %v", got)
	}
}

// DATA-4: the settings payload serialises every accepted link. A friend's
// goals must never be in it, and which macros they track only while they
// share nutrition with the caller.
func TestLinkUserJSONHidesUnsharedNutrition(t *testing.T) {
	base := LinkUser{
		LinkID: 3, UserID: 7, Email: "friend@example.org", Timezone: "UTC",
		DailyGoal:      intPtr(1337),
		MacroGoals:     json.RawMessage(`{"calories":1337,"protein":4242}`),
		GoalThreshold:  17,
		MacrosEnabled:  json.RawMessage(`{"protein":true}`),
		SharesWithThem: map[string]bool{ShareNutrition: true},
	}
	decode := func(lu LinkUser) map[string]json.RawMessage {
		t.Helper()
		// Marshal through a map, as the settings handler does.
		b, err := json.Marshal(map[string]any{"acceptedLinks": []LinkUser{lu}})
		if err != nil {
			t.Fatal(err)
		}
		for _, leak := range []string{"1337", "4242", "daily_goal", "macro_goals", "goal_threshold"} {
			if strings.Contains(string(b), leak) {
				t.Errorf("payload leaks %q: %s", leak, b)
			}
		}
		var out struct {
			AcceptedLinks []map[string]json.RawMessage `json:"acceptedLinks"`
		}
		if err := json.Unmarshal(b, &out); err != nil || len(out.AcceptedLinks) != 1 {
			t.Fatalf("decode %s: %v", b, err)
		}
		return out.AcceptedLinks[0]
	}

	shareNothing := base
	shareNothing.SharesToMe = map[string]bool{}
	got := decode(shareNothing)
	if string(got["macros_enabled"]) != `{}` {
		t.Errorf("nutrition not shared: macros_enabled = %s, want {}", got["macros_enabled"])
	}
	if string(got["shares"]) != `{"nutrition":true}` || string(got["userId"]) != "7" {
		t.Errorf("link identity/shares lost: %v", got)
	}

	shareNutrition := base
	shareNutrition.SharesToMe = map[string]bool{ShareNutrition: true}
	got = decode(shareNutrition)
	if string(got["macros_enabled"]) != `{"protein":true}` {
		t.Errorf("nutrition shared: macros_enabled = %s, want the friend's", got["macros_enabled"])
	}
}
