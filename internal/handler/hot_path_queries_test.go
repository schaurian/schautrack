package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/config"
	"schautrack/internal/database"
	"schautrack/internal/dbtest"
	"schautrack/internal/middleware"
	"schautrack/internal/service"
)

// Query-count and plan-shape pins for the read hot paths. Each test fails if
// its path slides back into a query per row (or per day), or if a query stops
// matching the index it was written for. Skipped unless TEST_DATABASE_URL is
// set, like the rest of the v1 harness.

// tracedPool is a second pool on the test database whose statements counter
// records. The schema is the one v1TestPool migrated.
func tracedPool(t *testing.T) (*pgxpool.Pool, *dbtest.QueryCounter) {
	t.Helper()
	v1TestPool(t)
	counter := &dbtest.QueryCounter{}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := database.NewPoolWithTracer(ctx, os.Getenv("TEST_DATABASE_URL"), counter)
	if err != nil {
		t.Fatalf("traced pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool, counter
}

// rollupScans counts the grouped per-day scans of calorie_entries.
func rollupScans(c *dbtest.QueryCounter) int {
	n := 0
	for _, q := range c.Queries() {
		if strings.Contains(q, "FROM calorie_entries") && strings.Contains(q, "GROUP BY") {
			n++
		}
	}
	return n
}

func seedEntry(t *testing.T, e *v1Env, userID int, date string, amount int) {
	t.Helper()
	if _, err := e.Pool.Exec(e.Ctx,
		`INSERT INTO calorie_entries (user_id, entry_date, amount, protein_g) VALUES ($1, $2, $3, 10)`,
		userID, date, amount); err != nil {
		t.Fatal(err)
	}
}

// TestDashboardLinkedStripsAreOneQuery: the dashboard draws a day strip per
// linked friend. Each friend used to cost its own grouped scan (1 + friends
// scans per load, up to MaxLinks + 1, all at once on the pool). Now the
// friends share one. The strips themselves must not change: each friend's
// own totals, a weight-only friend with an empty strip and no goal, and a
// friend who shares nothing left out.
func TestDashboardLinkedStripsAreOneQuery(t *testing.T) {
	e := newV1Env(t)
	pool, counter := tracedPool(t)
	today := time.Now().UTC().Format("2006-01-02")

	const friends = 6
	want := map[int]int{}
	for i := 1; i <= friends; i++ {
		id, _ := e.seedUser(fmt.Sprintf("-friend%d", i))
		e.link(e.UserID, id, allShares(), allShares())
		seedEntry(t, e, id, today, 100*i)
		seedEntry(t, e, id, today, 1)
		want[id] = 100*i + 1
	}
	weightOnly, _ := e.seedUser("-weightonly")
	e.link(e.UserID, weightOnly, allShares(), map[string]bool{service.ShareWeight: true})
	seedEntry(t, e, weightOnly, today, 999)
	silent, _ := e.seedUser("-silent")
	e.link(e.UserID, silent, allShares(), map[string]bool{})
	seedEntry(t, e, e.UserID, today, 42)

	h := &EntriesHandler{Pool: pool, Cfg: &config.Config{}, Settings: database.NewSettingsCache(pool)}
	user, err := middleware.GetUserByID(e.Ctx, e.Pool, e.UserID)
	if err != nil {
		t.Fatal(err)
	}
	counter.Reset()
	rec := httptest.NewRecorder()
	h.Dashboard(rec, httptest.NewRequest(http.MethodGet, "/api/dashboard", nil).WithContext(middleware.WithTestUser(e.Ctx, user)))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/dashboard: %d %s", rec.Code, rec.Body.String())
	}

	if n := rollupScans(counter); n != 2 {
		t.Errorf("dashboard with %d nutrition-sharing friends ran %d per-day scans, want 2 (own + one for all friends): %q",
			friends, n, counter.Queries())
	}

	var body struct {
		DailyStats  []dailyStat `json:"dailyStats"`
		SharedViews []struct {
			UserID     int         `json:"userId"`
			IsSelf     bool        `json:"isSelf"`
			DailyGoal  *int        `json:"dailyGoal"`
			DailyStats []dailyStat `json:"dailyStats"`
		} `json:"sharedViews"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	totalOn := func(stats []dailyStat, date string) int {
		for _, s := range stats {
			if s.Date == date {
				return s.Total
			}
		}
		return -1
	}
	if got := totalOn(body.DailyStats, today); got != 42 {
		t.Errorf("own total today = %d, want 42", got)
	}
	seen := map[int]bool{}
	for _, v := range body.SharedViews {
		if v.IsSelf {
			continue
		}
		seen[v.UserID] = true
		switch {
		case v.UserID == weightOnly:
			if len(v.DailyStats) != 0 || v.DailyGoal != nil {
				t.Errorf("weight-only friend: %d day stats, goal %v; want none (nutrition is not shared)", len(v.DailyStats), v.DailyGoal)
			}
		case want[v.UserID] != 0:
			if got := totalOn(v.DailyStats, today); got != want[v.UserID] {
				t.Errorf("friend %d total today = %d, want %d", v.UserID, got, want[v.UserID])
			}
		}
	}
	if seen[silent] {
		t.Error("a friend who shares nothing got a card")
	}
	for id := range want {
		if !seen[id] {
			t.Errorf("friend %d has no card", id)
		}
	}
	if !seen[weightOnly] {
		t.Error("the weight-only friend has no card")
	}
}

// TestOverviewIsOneRollupScan: /overview read the same rows twice, once for
// the calorie totals and once for the macro totals. One scan now, and the
// macro totals still decide the dots.
func TestOverviewIsOneRollupScan(t *testing.T) {
	e := newV1Env(t)
	pool, counter := tracedPool(t)
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET macros_enabled = '{"calories":true,"protein":true}',
		macro_goals = '{"calories":2000,"protein":50}' WHERE id = $1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	today := time.Now().UTC().Format("2006-01-02")
	seedEntry(t, e, e.UserID, today, 500)

	h := &EntriesHandler{Pool: pool, Cfg: &config.Config{}}
	counter.Reset()
	rec := httptest.NewRecorder()
	h.Overview(rec, e.sessionRequest(http.MethodGet, "/overview", nil, e.UserID))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /overview: %d %s", rec.Code, rec.Body.String())
	}
	if n := counter.Count("FROM calorie_entries"); n != 1 {
		t.Errorf("/overview ran %d scans of calorie_entries, want 1: %q", n, counter.Queries())
	}
	var body struct {
		DailyStats []dailyStat `json:"dailyStats"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for _, s := range body.DailyStats {
		if s.Date != today {
			continue
		}
		for _, g := range s.Goals {
			if g.Metric == "protein" && g.Total != 10 {
				t.Errorf("today's protein total = %d, want 10", g.Total)
			}
		}
		return
	}
	t.Errorf("no day stat for %s", today)
}

// TestStreakHistoryLoadsOnlyTheWindow: the todo day lists loaded every
// completion a todo ever had to compute a streak that never looks further
// back than service.StreakLookbackDays — for a daily todo used for years,
// thousands of rows a request, growing by one a day. Only the window is loaded
// now, and the streak at its edge is unchanged.
func TestStreakHistoryLoadsOnlyTheWindow(t *testing.T) {
	e := newV1Env(t)
	var todoID int
	if err := e.Pool.QueryRow(e.Ctx, `INSERT INTO todos (user_id, name, schedule) VALUES ($1, 'Walk', '{"type":"daily"}')
		RETURNING id`, e.UserID).Scan(&todoID); err != nil {
		t.Fatal(err)
	}
	const asOf = "2026-06-30"
	const days = service.StreakLookbackDays + 35
	if _, err := e.Pool.Exec(e.Ctx, `INSERT INTO todo_completions (todo_id, user_id, completion_date)
		SELECT $1, $2, $3::date - g FROM generate_series(0, $4 - 1) g`, todoID, e.UserID, asOf, days); err != nil {
		t.Fatal(err)
	}

	hist, err := loadStreakHistory(e.Ctx, e.Pool, []int{todoID}, asOf)
	if err != nil {
		t.Fatal(err)
	}
	dates := hist[todoID]
	if len(dates) != service.StreakLookbackDays {
		t.Errorf("loaded %d completion dates of %d, want the %d-day window", len(dates), days, service.StreakLookbackDays)
	}
	for _, d := range dates {
		if d < service.StreakWindowStart(asOf) || d > asOf {
			t.Errorf("loaded %s, outside [%s, %s]", d, service.StreakWindowStart(asOf), asOf)
		}
	}

	// The day list's streak is the same as over the full history.
	tok := e.token(service.ScopeTodosRead)
	rec := e.get("/api/v1/todos/day/"+asOf, tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/todos/day/%s: %d %s", asOf, rec.Code, rec.Body.String())
	}
	var list v1List[v1TodoDay]
	decodeJSON(t, rec, &list)
	if len(list.Data) != 1 || list.Data[0].Streak != service.StreakLookbackDays || !list.Data[0].Completed {
		t.Errorf("day list = %+v, want one completed todo with a %d-day streak", list.Data, service.StreakLookbackDays)
	}
}

// TestSessionDeletesUseTheUserIndex: signing an account out everywhere
// (credential changes, account deletion) filtered "session" by a ::int cast of
// the userId in every row's JSON, a sequential scan that parsed the whole
// table (about 0.85 s at 400k sessions). The statements now match
// session_user_id_idx, and still delete exactly the account's sessions.
func TestSessionDeletesUseTheUserIndex(t *testing.T) {
	e := newV1Env(t)
	uid := e.UserID
	other := uid + 1_000_000
	mk := func(sid string, sess string) {
		t.Helper()
		if _, err := e.Pool.Exec(e.Ctx, `INSERT INTO "session" (sid, sess, expire) VALUES ($1, $2::json, now() + interval '1 day')`, sid, sess); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = e.Pool.Exec(context.Background(), `DELETE FROM "session" WHERE sid = $1`, sid) })
	}
	prefix := fmt.Sprintf("hotpath-%d-", uid)
	mk(prefix+"keep", fmt.Sprintf(`{"userId":%d}`, uid))
	mk(prefix+"drop", fmt.Sprintf(`{"userId":%d,"csrfToken":"x"}`, uid))
	mk(prefix+"other", fmt.Sprintf(`{"userId":%d}`, other))
	mk(prefix+"anon", `{"csrfToken":"y"}`)

	if err := invalidateUserSessions(e.Ctx, e.Pool, uid, prefix+"keep"); err != nil {
		t.Fatal(err)
	}
	left := map[string]bool{}
	rows, err := e.Pool.Query(e.Ctx, `SELECT sid FROM "session" WHERE sid LIKE $1`, prefix+"%")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			t.Fatal(err)
		}
		left[strings.TrimPrefix(sid, prefix)] = true
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	if !left["keep"] || left["drop"] || !left["other"] || !left["anon"] {
		t.Errorf("sessions left = %v, want keep, other and anon", left)
	}

	for name, sql := range map[string]string{"all": deleteUserSessionsSQL, "except": deleteUserSessionsExceptSQL} {
		// Not just the index name: with sequential scans priced out the
		// planner walks the partial index whole for any predicate. The
		// account must be the index condition.
		plan := explainGeneric(t, e, sql)
		if !strings.Contains(plan, "session_user_id_idx") || !regexp.MustCompile(`Index Cond: .*'userId'.*= `).MatchString(plan) {
			t.Errorf("%s: the plan does not look the account up in session_user_id_idx:\n%s", name, plan)
		}
	}
}

// explainGeneric returns the generic plan of sql (parameters left unbound),
// with sequential scans priced out so the plan names an index whenever one
// matches; a tiny test table would otherwise be scanned regardless.
func explainGeneric(t *testing.T, e *v1Env, sql string) string {
	t.Helper()
	tx, err := e.Pool.Begin(e.Ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(e.Ctx, `SET LOCAL enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	// The raw simple-query protocol: pgx would otherwise insist on binding
	// the $n placeholders that GENERIC_PLAN leaves open.
	results, err := tx.Conn().PgConn().Exec(e.Ctx, "EXPLAIN (GENERIC_PLAN) "+sql).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, res := range results {
		for _, row := range res.Rows {
			b.Write(row[0])
			b.WriteString("\n")
		}
	}
	return b.String()
}
