package handler

import (
	"fmt"
	"net/http"
	"strconv"
	"testing"

	"schautrack/internal/service"
)

// GET /days (plan B2, tests 6–8).

// addEntry logs kcal for userID on date.
func (e *v1Env) addEntry(userID int, date string, kcal int) {
	e.t.Helper()
	if _, err := e.Pool.Exec(e.Ctx,
		`INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name) VALUES ($1, $2, $3, 'Meal')`,
		userID, date, kcal); err != nil {
		e.t.Fatalf("seeding an entry: %v", err)
	}
}

// setCalorieLimit gives userID a calorie goal in limit mode and a threshold.
func (e *v1Env) setCalorieLimit(userID, goal, threshold int) {
	e.t.Helper()
	if _, err := e.Pool.Exec(e.Ctx, `
		UPDATE users SET macros_enabled = '{}', daily_goal = NULL, goal_threshold = $3,
			macro_goals = jsonb_build_object('calories', $2::int, 'calories_mode', 'limit')
		WHERE id = $1`, userID, goal, threshold); err != nil {
		e.t.Fatalf("setting the calorie goal: %v", err)
	}
}

func (e *v1Env) days(token, query string) v1Days {
	e.t.Helper()
	rec := e.get("/api/v1/days?"+query, token)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("GET /days?%s: status %d (%s)", query, rec.Code, rec.Body.String())
	}
	requireSchema(e.t, rec, "Days")
	var out v1Days
	decodeJSON(e.t, rec, &out)
	return out
}

func statuses(d v1Days) []string {
	var out []string
	for _, s := range d.Data {
		out = append(out, s.Status)
	}
	return out
}

// Test 6: the dots, ascending and one per day, against the account's limit.
func TestDaysStatuses(t *testing.T) {
	e := newV1Env(t)
	tok := e.token(service.ScopeEntriesRead)
	e.setCalorieLimit(e.UserID, 2000, 10)
	e.addEntry(e.UserID, "2026-11-02", 1500)
	e.addEntry(e.UserID, "2026-11-02", 600)

	d := e.days(tok, "from=2026-11-01&to=2026-11-03")
	if fmt.Sprint(statuses(d)) != "[zero over zero]" {
		t.Fatalf("statuses = %v, want [zero over zero]", statuses(d))
	}
	day := d.Data[1]
	if day.Date != "2026-11-02" || day.Calories != 2100 || day.EntryCount != 2 {
		t.Errorf("11-02 = %+v, want 2100 kcal over 2 entries", day)
	}
	if day.Reason == nil || day.Reason.Metric != "calories" || day.Reason.Total != 2100 || day.Reason.Goal != 2000 || day.Reason.Mode != "limit" {
		t.Errorf("reason = %+v, want calories 2100 of 2000, limit", day.Reason)
	}
	if !intIs(d.Goal, 2000) || d.Threshold != 10 {
		t.Errorf("goal %v threshold %d, want 2000 and 10", d.Goal, d.Threshold)
	}
	if d.Data[0].Reason != nil || len(d.Data[0].Macros) != len(service.MacroKeys) {
		t.Errorf("an empty day = %+v, want no reason and all %d macro keys", d.Data[0], len(service.MacroKeys))
	}

	e.addEntry(e.UserID, "2026-11-02", 200) // 2300: past the 10% threshold
	d = e.days(tok, "from=2026-11-02&to=2026-11-02")
	if s := d.Data[0]; s.Status != "over_threshold" || s.Reason == nil || s.Reason.Metric != "calories" {
		t.Errorf("2300 of 2000 at 10%% = %+v, want over_threshold by calories", s)
	}

	e.addEntry(e.UserID, "2026-11-04", 1000)
	if s := e.days(tok, "from=2026-11-04&to=2026-11-04").Data[0]; s.Status != "under" || s.Reason != nil {
		t.Errorf("1000 of 2000 = %+v, want under with no reason", s)
	}

	// No goal at all: every day is none, entries or not.
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET macro_goals = '{}', daily_goal = NULL WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	d = e.days(tok, "from=2026-11-01&to=2026-11-02")
	if fmt.Sprint(statuses(d)) != "[none none]" || d.Goal != nil {
		t.Errorf("no goal: statuses %v goal %v, want [none none] and null", statuses(d), d.Goal)
	}
}

// Test 7 (M-B2-2): a friend's days are judged by the FRIEND's goal. The
// friend's 1500 limit with 1600 eaten is over; the caller's 2000 would say
// under. Not shared → 403.
func TestDaysForAFriendUseTheFriendsGoal(t *testing.T) {
	e := newV1Env(t)
	friendID, _ := e.seedUser("-friend")
	e.setCalorieLimit(e.UserID, 2000, 10)
	e.setCalorieLimit(friendID, 1500, 50)
	e.addEntry(friendID, "2026-11-02", 1600)
	tok := e.token(service.ScopeEntriesRead, service.ScopeLinksRead)
	q := "from=2026-11-02&to=2026-11-02&user=" + strconv.Itoa(friendID)

	e.link(e.UserID, friendID, allShares(), map[string]bool{service.ShareWeight: true})
	requireProblem(t, e.get("/api/v1/days?"+q, tok), http.StatusForbidden)

	if _, err := e.Pool.Exec(e.Ctx, `
		UPDATE account_links SET target_shares = target_shares || '{"nutrition":true}'
		WHERE requester_id = $1 AND target_id = $2`, e.UserID, friendID); err != nil {
		t.Fatal(err)
	}
	d := e.days(tok, q)
	if s := d.Data[0]; s.Status != "over" || s.Calories != 1600 {
		t.Errorf("friend's day = %+v, want over (1600 of the friend's 1500)", s)
	}
	if !intIs(d.Goal, 1500) || d.Threshold != 50 {
		t.Errorf("goal %v threshold %d, want the friend's 1500 and 50", d.Goal, d.Threshold)
	}
}

// App parity review round 2, finding 3: a friend's day carries only the macros
// that friend tracks; the web shows the rest as "Not shared".
func TestDaysForAFriendShowOnlyTheirTrackedMacros(t *testing.T) {
	e := newV1Env(t)
	friendID, _ := e.seedUser("-friend")
	e.link(e.UserID, friendID, noShares(), allShares())
	if _, err := e.Pool.Exec(e.Ctx,
		`UPDATE users SET macros_enabled = '{"calories":true,"protein":true}' WHERE id = ANY($1)`, []int{friendID, e.UserID}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int{friendID, e.UserID} {
		if _, err := e.Pool.Exec(e.Ctx, `
			INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name, protein_g, carbs_g, fat_g)
			VALUES ($1, '2026-11-02', 640, 'Lunch', 30, 70, 20)`, id); err != nil {
			t.Fatal(err)
		}
	}
	tok := e.token(service.ScopeEntriesRead, service.ScopeLinksRead)

	friend := e.days(tok, "from=2026-11-02&to=2026-11-02&user="+strconv.Itoa(friendID)).Data[0].Macros
	if friend["protein"] != 30 {
		t.Errorf("the friend's tracked protein = %d, want 30 (%v)", friend["protein"], friend)
	}
	for _, k := range []string{"carbs", "fat", "fiber", "sugar"} {
		if _, ok := friend[k]; ok {
			t.Errorf("the friend does not track %s, yet /days?user= sends it: %v", k, friend)
		}
	}

	own := e.days(tok, "from=2026-11-02&to=2026-11-02").Data[0].Macros
	if own["carbs"] != 70 || len(own) != 5 {
		t.Errorf("your own day lists every macro: %v", own)
	}
}

// Test 8 (M-B2-5) and the rest of the input rules: 400 days is the most.
func TestDaysRange(t *testing.T) {
	e := newV1Env(t)
	tok := e.token(service.ScopeEntriesRead)

	if d := e.days(tok, "from=2025-11-01&to=2026-12-05"); len(d.Data) != 400 ||
		d.Data[0].Date != "2025-11-01" || d.Data[399].Date != "2026-12-05" {
		t.Errorf("a 400-day range: %d rows from %s, want 400 from 2025-11-01 to 2026-12-05",
			len(d.Data), d.Data[0].Date)
	}
	for _, q := range []string{
		"from=2025-10-31&to=2026-12-05", // 401 days
		"from=2026-11-03&to=2026-11-01",
		"from=2026-11-01",
		"to=2026-11-01",
		"",
		"from=2026-02-30&to=2026-03-01",
		"from=yesterday&to=2026-03-01",
	} {
		t.Run(q, func(t *testing.T) {
			p := requireProblem(t, e.get("/api/v1/days?"+q, tok), http.StatusUnprocessableEntity)
			if len(p.InvalidParams) == 0 {
				t.Error("422 names no invalid parameter")
			}
		})
	}
}
