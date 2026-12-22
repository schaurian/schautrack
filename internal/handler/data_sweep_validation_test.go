package handler

// Regression tests for the input-validation findings of the backend data
// sweep (DATA-9, 20, 22, 25, 26, 27, 34). DB-backed ones use the v1 harness.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"schautrack/internal/database"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

func sweepWithParam(r *http.Request, key, val string) *http.Request {
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add(key, val)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
}

// sweepPlanUser gives the harness user complete body metrics and a weight
// logged today, and returns the session user.
func sweepPlanUser(t *testing.T, e *v1Env, kg float64) *model.User {
	t.Helper()
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE users SET weight_unit='kg', height_cm=180, birth_year=1990, sex='male', activity_level='moderate', timezone='UTC' WHERE id=$1`, e.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.UpsertWeightEntry(e.Ctx, e.Pool, e.UserID, time.Now().UTC().Format("2006-01-02"), kg, service.KeepBodyFat); err != nil {
		t.Fatal(err)
	}
	u, err := middleware.GetUserByID(e.Ctx, e.Pool, e.UserID)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func sweepPlanCall(e *v1Env, u *model.User, method, path, body string, fn func(*PlanHandler, http.ResponseWriter, *http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req = req.WithContext(middleware.WithTestUser(req.Context(), u))
	rec := httptest.NewRecorder()
	fn(&PlanHandler{Pool: e.Pool}, rec, req)
	return rec
}

// DATA-9: the pace field a goal's mode does not use was stored unvalidated:
// rate_per_week 150 on a date-mode goal overflowed NUMERIC(4,2) and a junk
// target_date on a rate-mode goal failed the DATE cast — 500s on both
// surfaces. It is now dropped.
func TestPlanGoalDropsOutOfModeFields(t *testing.T) {
	e := newV1Env(t)
	u := sweepPlanUser(t, e, 90)
	tok := e.allScopesToken()
	bodies := []string{
		`{"target_weight":80,"pace_mode":"date","target_date":"2027-12-01","rate_per_week":150}`,
		`{"target_weight":80,"pace_mode":"rate","rate_per_week":0.5,"target_date":"not-a-date"}`,
	}
	for _, body := range bodies {
		if rec := sweepPlanCall(e, u, http.MethodPut, "/plan/goal", body, (*PlanHandler).UpsertGoal); rec.Code != http.StatusOK {
			t.Errorf("SPA %s -> %d %s", body, rec.Code, rec.Body.String())
		}
		var rate *float64
		var date *string
		var mode string
		if err := e.Pool.QueryRow(e.Ctx, `SELECT pace_mode, rate_kg_per_week, target_date::text FROM weight_goals WHERE user_id=$1 AND status='active'`, e.UserID).Scan(&mode, &rate, &date); err != nil {
			t.Fatalf("reading the goal: %v", err)
		}
		if (mode == "date" && rate != nil) || (mode == "rate" && date != nil) {
			t.Errorf("%s mode goal stored the other mode's field: rate=%v date=%v", mode, rate, date)
		}
		if rec := e.put("/api/v1/plan/goal", tok, body); rec.Code != http.StatusOK {
			t.Errorf("v1 %s -> %d %s", body, rec.Code, rec.Body.String())
		}
	}
}

// DATA-27: a date-mode goal whose target is the current weight (maintain) was
// accepted but never got a budget, so apply-budget refused it.
func TestDateModeMaintainGoalGetsABudget(t *testing.T) {
	e := newV1Env(t)
	u := sweepPlanUser(t, e, 80)
	target := time.Now().UTC().AddDate(0, 6, 0).Format("2006-01-02")
	if rec := sweepPlanCall(e, u, http.MethodPut, "/plan/goal", `{"target_weight":80,"pace_mode":"date","target_date":"`+target+`"}`, (*PlanHandler).UpsertGoal); rec.Code != http.StatusOK {
		t.Fatalf("goal: %d %s", rec.Code, rec.Body.String())
	}
	if rec := sweepPlanCall(e, u, http.MethodGet, "/plan", "", (*PlanHandler).Get); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"budgetKcal"`) {
		t.Errorf("GET /plan for a maintain goal: %d, no budget in %s", rec.Code, rec.Body.String())
	}
	if rec := sweepPlanCall(e, u, http.MethodPost, "/plan/goal/apply-budget", "", (*PlanHandler).ApplyBudget); rec.Code != http.StatusOK {
		t.Errorf("apply-budget for an accepted maintain goal: %d %s", rec.Code, rec.Body.String())
	}
}

// DATA-20: a todo created without a name, or renamed to null, was stored as
// the literal "<nil>".
func TestTodoNameMustBeAString(t *testing.T) {
	e := newV1Env(t)
	h := &TodosHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	call := func(fn func(http.ResponseWriter, *http.Request), req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		fn(rec, req)
		return rec
	}
	for _, body := range []string{`{"schedule":{"type":"daily"}}`, `{"name":null,"schedule":{"type":"daily"}}`, `{"name":42,"schedule":{"type":"daily"}}`} {
		rec := call(h.Create, e.sessionRequest(http.MethodPost, "/api/todos", strings.NewReader(body), e.UserID))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("create %s -> %d %s, want 400", body, rec.Code, rec.Body.String())
		}
	}
	var id int
	if err := e.Pool.QueryRow(e.Ctx, `INSERT INTO todos (user_id, name, schedule) VALUES ($1, 'Walk', '{"type":"daily"}') RETURNING id`, e.UserID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	req := sweepWithParam(e.sessionRequest(http.MethodPut, "/api/todos/x", strings.NewReader(`{"name":null}`), e.UserID), "id", strconv.Itoa(id))
	if rec := call(h.Update, req); rec.Code != http.StatusBadRequest {
		t.Errorf("rename to null -> %d %s, want 400", rec.Code, rec.Body.String())
	}
	var n int
	_ = e.Pool.QueryRow(e.Ctx, `SELECT COUNT(*) FROM todos WHERE user_id=$1 AND name='<nil>'`, e.UserID).Scan(&n)
	if n != 0 {
		t.Errorf("%d todos named \"<nil>\"", n)
	}
}

// DATA-22: v1 PUT /weight refused a valid computed float, because %v
// rendered it past the parser's 12-byte input cap.
func TestV1PutWeightAcceptsComputedFloat(t *testing.T) {
	e := newV1Env(t)
	rec := e.put("/api/v1/weight/2026-08-01", e.allScopesToken(), `{"weight":82.28165591800001}`)
	if rec.Code/100 != 2 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var w float64
	if err := e.Pool.QueryRow(e.Ctx, `SELECT weight FROM weight_entries WHERE user_id=$1 AND entry_date='2026-08-01'`, e.UserID).Scan(&w); err != nil || w != 82.28 {
		t.Errorf("stored weight = %v (%v), want 82.28", w, err)
	}
}

// DATA-25: the session surface handed a \u0000 in a string to Postgres and
// answered 500; it is a 400 now, as on v1.
func TestSessionSurfaceRejectsNUL(t *testing.T) {
	e := newV1Env(t)
	cases := []struct {
		name string
		fn   func(http.ResponseWriter, *http.Request)
		path string
		body string
	}{
		{"notes", (&NotesHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}).Save, "/api/notes", `{"date":"2026-12-01","content":"a\u0000b"}`},
		{"entries", (&EntriesHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}).CreateEntry, "/entries", `{"amount":"100","entry_name":"a\u0000b","entry_date":"2026-12-01"}`},
		{"saved-foods", (&SavedFoodsHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}).Create, "/api/saved-foods", `{"name":"a\u0000b","amount":"100"}`},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		c.fn(rec, e.sessionRequest(http.MethodPost, c.path, strings.NewReader(c.body), e.UserID))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s with \\u0000: %d %s, want 400", c.name, rec.Code, rec.Body.String())
		}
	}

	var dst map[string]any
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"enabled":"x\u0000"}`))
	if err := ReadOptionalJSON(req, &dst); err == nil {
		t.Error("ReadOptionalJSON accepted a \\u0000")
	}
}

// DATA-26: save-entry-as-food stored the emoji untrimmed and uncapped.
func TestSaveFromEntryCleansEmoji(t *testing.T) {
	e := newV1Env(t)
	sh := &SavedFoodsHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	save := func(entryName, body string) (int, *string) {
		t.Helper()
		var id int
		if err := e.Pool.QueryRow(e.Ctx, `INSERT INTO calorie_entries (user_id, entry_date, amount, entry_name) VALUES ($1,'2026-12-01',100,$2) RETURNING id`, e.UserID, entryName).Scan(&id); err != nil {
			t.Fatal(err)
		}
		req := sweepWithParam(e.sessionRequest(http.MethodPost, "/api/entries/x/save-as-food", strings.NewReader(body), e.UserID), "id", strconv.Itoa(id))
		rec := httptest.NewRecorder()
		sh.SaveFromEntry(rec, req)
		var emoji *string
		_ = e.Pool.QueryRow(e.Ctx, `SELECT emoji FROM saved_foods WHERE user_id=$1 AND name=$2`, e.UserID, entryName).Scan(&emoji)
		return rec.Code, emoji
	}
	code, emoji := save("Toast", `{"emoji":"  `+strings.Repeat("🍞", 500)+`  "}`)
	if code/100 != 2 || emoji == nil || len(*emoji) > MaxSavedFoodEmoji || strings.TrimSpace(*emoji) != *emoji {
		t.Errorf("long emoji: %d, stored %q; want trimmed and at most %d bytes", code, derefStr(emoji), MaxSavedFoodEmoji)
	}
	if code, emoji := save("Jam", `{"emoji":"   "}`); code/100 != 2 || emoji != nil {
		t.Errorf("blank emoji: %d, stored %q; want NULL", code, derefStr(emoji))
	}
}

func derefStr(s *string) string {
	if s == nil {
		return "<NULL>"
	}
	return *s
}

// DATA-34: only the exact lowercase "false" turned barcode lookup off.
func TestBarcodeOffSpellings(t *testing.T) {
	h := &EntriesHandler{Settings: database.NewSettingsCache(nil)}
	for _, v := range []string{"false", "FALSE", "False", "0", "off", " no "} {
		t.Setenv("ENABLE_BARCODE", v)
		if h.isBarcodeEnabled(context.Background()) {
			t.Errorf("ENABLE_BARCODE=%q leaves barcode lookup on", v)
		}
	}
	for _, v := range []string{"true", "1", "yes"} {
		t.Setenv("ENABLE_BARCODE", v)
		if !h.isBarcodeEnabled(context.Background()) {
			t.Errorf("ENABLE_BARCODE=%q turns barcode lookup off", v)
		}
	}
}

// DATA-29: a new todo's sort_order was the active count, which after a delete
// equals an existing one and lands the todo mid-list. It goes last now.
func TestNewTodoSortsLast(t *testing.T) {
	e := newV1Env(t)
	// t1 (sort 0) was deleted; t2 and t3 remain at 1 and 2.
	if _, err := e.Pool.Exec(e.Ctx, `INSERT INTO todos (user_id, name, schedule, sort_order) VALUES
		($1, 't2', '{"type":"daily"}', 1), ($1, 't3', '{"type":"daily"}', 2)`, e.UserID); err != nil {
		t.Fatal(err)
	}
	h := &TodosHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}
	rec := httptest.NewRecorder()
	h.Create(rec, e.sessionRequest(http.MethodPost, "/api/todos", strings.NewReader(`{"name":"spa","schedule":{"type":"daily"}}`), e.UserID))
	if rec.Code != http.StatusOK {
		t.Fatalf("SPA create: %d %s", rec.Code, rec.Body.String())
	}
	if r := e.post("/api/v1/todos", e.allScopesToken(), `{"name":"v1","schedule":{"type":"daily"}}`); r.Code != http.StatusCreated {
		t.Fatalf("v1 create: %d %s", r.Code, r.Body.String())
	}
	got := map[string]int{}
	rows, err := e.Pool.Query(e.Ctx, `SELECT name, sort_order FROM todos WHERE user_id=$1`, e.UserID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var n string
		var o int
		_ = rows.Scan(&n, &o)
		got[n] = o
	}
	rows.Close()
	if got["spa"] != 3 || got["v1"] != 4 {
		t.Errorf("sort orders = %v, want spa 3 and v1 4 (after t3's 2)", got)
	}
}
