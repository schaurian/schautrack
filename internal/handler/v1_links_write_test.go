package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

// DB-backed tests for the v1 link writes (parity contract, B3), numbered as in
// the plan's B3 test list, plus the session handlers that now share their
// service functions. Skipped unless TEST_DATABASE_URL is set.

// linkListView is GET /api/v1/links as the tests read it.
type linkListView struct {
	Data []struct {
		UserID       int             `json:"user_id"`
		Label        *string         `json:"label"`
		SharesWithMe map[string]bool `json:"shares_with_me"`
		SharesToThem map[string]bool `json:"shares_to_them"`
	} `json:"data"`
	Pending struct {
		Incoming []v1LinkRequest `json:"incoming"`
		Outgoing []v1LinkRequest `json:"outgoing"`
	} `json:"pending"`
	MaxLinks       int `json:"max_links"`
	AvailableSlots int `json:"available_slots"`
}

func (e *v1Env) links(token string) linkListView {
	e.t.Helper()
	rec := e.get("/api/v1/links", token)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("GET /links = %d: %s", rec.Code, rec.Body.String())
	}
	requireSchema(e.t, rec, "LinkList")
	var out linkListView
	decodeJSON(e.t, rec, &out)
	return out
}

func (e *v1Env) del(path, token string) *httptest.ResponseRecorder {
	return e.do(call{Method: http.MethodDelete, Path: path, Token: token})
}

// requireProblemType asserts the status and the problem type's slug.
func requireProblemType(t *testing.T, rec *httptest.ResponseRecorder, status int, slug string) {
	t.Helper()
	p := requireProblem(t, rec, status)
	if !strings.HasSuffix(p.Type, "/"+slug) {
		t.Errorf("problem type = %q, want .../%s", p.Type, slug)
	}
}

// requestLink sends a link request over v1 and returns its id.
func (e *v1Env) requestLink(token, email string) int {
	e.t.Helper()
	rec := e.post("/api/v1/link-requests", token, fmt.Sprintf(`{"email":%q}`, email))
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("POST /link-requests = %d: %s", rec.Code, rec.Body.String())
	}
	var req v1LinkRequest
	decodeJSON(e.t, rec, &req)
	return req.ID
}

// Test 1: a request shows on both sides; only its target can accept it.
func TestV1LinkRequestIsAcceptedByItsTargetOnly(t *testing.T) {
	e := newV1Env(t)
	bID, bEmail := e.seedUser("-b")
	tokA := e.token(service.ScopeLinksWrite)
	tokB := e.tokenFor(bID, service.ScopeLinksWrite)

	// Case-insensitive, as on the web.
	rec := e.post("/api/v1/link-requests", tokA, fmt.Sprintf(`{"email":%q}`, strings.ToUpper(bEmail)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /link-requests = %d: %s", rec.Code, rec.Body.String())
	}
	requireSchema(t, rec, "LinkRequest")
	var sent v1LinkRequest
	decodeJSON(t, rec, &sent)
	if sent.Email != bEmail {
		t.Errorf("request email = %q, want %q", sent.Email, bEmail)
	}
	// A request has no GET of its own (API-39); Location names the list that
	// carries it, and that URL answers.
	if loc, want := rec.Header().Get("Location"), "/api/v1/links"; loc != want {
		t.Errorf("Location = %q, want %q", loc, want)
	}

	if got := e.get(rec.Header().Get("Location"), tokA); got.Code != http.StatusOK {
		t.Errorf("GET Location = %d, want 200", got.Code)
	}

	a, b := e.links(tokA), e.links(tokB)
	if len(a.Pending.Outgoing) != 1 || a.Pending.Outgoing[0].ID != sent.ID || len(a.Pending.Incoming) != 0 {
		t.Fatalf("A's pending = %+v, want one outgoing request %d", a.Pending, sent.ID)
	}
	if len(b.Pending.Incoming) != 1 || b.Pending.Incoming[0].ID != sent.ID || b.Pending.Incoming[0].Email != e.Email {
		t.Fatalf("B's pending = %+v, want one incoming request %d from %s", b.Pending, sent.ID, e.Email)
	}

	// The requester cannot accept their own request: to them it does not exist.
	accept := fmt.Sprintf("/api/v1/link-requests/%d/accept", sent.ID)
	requireProblem(t, e.post(accept, tokA, ""), http.StatusNotFound)
	if a := e.links(tokA); len(a.Data) != 0 || len(a.Pending.Outgoing) != 1 {
		t.Fatalf("the requester's refused accept changed state: links %+v, pending %+v", a.Data, a.Pending)
	}

	rec = e.post(accept, tokB, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("B accepting = %d: %s", rec.Code, rec.Body.String())
	}
	requireSchema(t, rec, "Link")
	var link v1Link
	decodeJSON(t, rec, &link)
	if link.UserID != e.UserID {
		t.Errorf("accepted link user_id = %d, want A (%d)", link.UserID, e.UserID)
	}

	a, b = e.links(tokA), e.links(tokB)
	if len(a.Data) != 1 || a.Data[0].UserID != bID || len(b.Data) != 1 || b.Data[0].UserID != e.UserID {
		t.Fatalf("after accept: A sees %+v, B sees %+v; want each other", a.Data, b.Data)
	}
	if len(a.Pending.Outgoing)+len(b.Pending.Incoming) != 0 {
		t.Errorf("the request is still pending: A %+v, B %+v", a.Pending, b.Pending)
	}
	if a.MaxLinks != MaxLinks || a.AvailableSlots != MaxLinks-1 {
		t.Errorf("A's slots = %d of %d, want %d of %d", a.AvailableSlots, a.MaxLinks, MaxLinks-1, MaxLinks)
	}
}

// Test 2: the slot limit, a self link, an unknown email, and a duplicate.
func TestV1LinkRequestRefusals(t *testing.T) {
	e := newV1Env(t)
	tokA := e.token(service.ScopeLinksWrite)

	requireProblemType(t, e.post("/api/v1/link-requests", tokA, fmt.Sprintf(`{"email":%q}`, e.Email)),
		http.StatusUnprocessableEntity, "self-link")
	requireProblemType(t, e.post("/api/v1/link-requests", tokA, `{"email":"nobody-at-all@v1.integration.test"}`),
		http.StatusNotFound, "no-such-account")
	requireProblem(t, e.post("/api/v1/link-requests", tokA, `{"email":"   "}`), http.StatusUnprocessableEntity)

	bID, bEmail := e.seedUser("-b")
	e.requestLink(tokA, bEmail)
	// Pending either way is already-linked.
	requireProblemType(t, e.post("/api/v1/link-requests", tokA, fmt.Sprintf(`{"email":%q}`, bEmail)),
		http.StatusConflict, "already-linked")
	requireProblemType(t, e.post("/api/v1/link-requests", e.tokenFor(bID, service.ScopeLinksWrite),
		fmt.Sprintf(`{"email":%q}`, e.Email)), http.StatusConflict, "already-linked")

	// Fill A's slots with accepted links, then ask one more account.
	for i := range MaxLinks {
		id, _ := e.seedUser(fmt.Sprintf("-slot%d", i))
		e.link(e.UserID, id, noShares(), noShares())
	}
	_, cEmail := e.seedUser("-c")
	requireProblemType(t, e.post("/api/v1/link-requests", tokA, fmt.Sprintf(`{"email":%q}`, cEmail)),
		http.StatusConflict, "link-limit")
	if got := e.links(tokA).AvailableSlots; got != 0 {
		t.Errorf("available_slots = %d at the limit, want 0", got)
	}
}

// Test 3: PATCH changes only the caller's own direction, and only the
// categories it names. The two directions start different and one category
// is already on, so writing the partner's row and replacing instead of
// merging both show.
func TestV1LinkPatchWritesOnlyTheCallersShares(t *testing.T) {
	e := newV1Env(t)
	bID, _ := e.seedUser("-b")
	// A (requester) shares nutrition with B; B (target) shares todos with A.
	e.link(e.UserID, bID, map[string]bool{service.ShareNutrition: true}, map[string]bool{service.ShareTodos: true})
	tokA := e.token(service.ScopeLinksWrite)
	tokB := e.tokenFor(bID, service.ScopeLinksWrite)

	rec := e.patch(fmt.Sprintf("/api/v1/links/%d", e.UserID), tokB, `{"shares_to_them":{"weight":true}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH = %d: %s", rec.Code, rec.Body.String())
	}
	requireSchema(t, rec, "Link")

	a := e.links(tokA)
	if len(a.Data) != 1 {
		t.Fatalf("A has %d links, want 1", len(a.Data))
	}
	with, to := a.Data[0].SharesWithMe, a.Data[0].SharesToThem
	if !with[service.ShareWeight] {
		t.Errorf("A's shares_with_me.weight = false after B shared weight: %v", with)
	}
	if !with[service.ShareTodos] {
		t.Errorf("A's shares_with_me.todos was dropped by a patch that did not name it: %v", with)
	}
	if !to[service.ShareNutrition] || to[service.ShareWeight] || to[service.ShareTodos] {
		t.Errorf("A's own shares_to_them changed: %v, want nutrition only", to)
	}

	b := e.links(tokB)
	if bw, bt := b.Data[0].SharesWithMe, b.Data[0].SharesToThem; !bw[service.ShareNutrition] || bw[service.ShareWeight] ||
		!bt[service.ShareWeight] || !bt[service.ShareTodos] {
		t.Errorf("B sees shares_with_me %v, shares_to_them %v; want nutrition, and todos+weight", bw, bt)
	}

	// Turning one off leaves the rest.
	e.patch(fmt.Sprintf("/api/v1/links/%d", e.UserID), tokB, `{"shares_to_them":{"todos":false}}`)
	if with := e.links(tokA).Data[0].SharesWithMe; with[service.ShareTodos] || !with[service.ShareWeight] {
		t.Errorf("after todos off, A's shares_with_me = %v, want weight only", with)
	}
}

// Test 4: the label is the caller's own; null clears it.
func TestV1LinkPatchLabel(t *testing.T) {
	e := newV1Env(t)
	bID, _ := e.seedUser("-b")
	e.link(e.UserID, bID, noShares(), noShares())
	tokA := e.token(service.ScopeLinksWrite)
	tokB := e.tokenFor(bID, service.ScopeLinksWrite)
	path := fmt.Sprintf("/api/v1/links/%d", bID)

	rec := e.patch(path, tokA, `{"label":"  Partner  "}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH label = %d: %s", rec.Code, rec.Body.String())
	}
	if got := e.links(tokA).Data[0].Label; got == nil || *got != "Partner" {
		t.Errorf("A's label = %v, want Partner", got)
	}
	if got := e.links(tokB).Data[0].Label; got != nil {
		t.Errorf("B's label = %q, want null: A's label is A's own", *got)
	}

	// A shares patch with no label key leaves the label alone.
	e.patch(path, tokA, `{"shares_to_them":{"notes":true}}`)
	if got := e.links(tokA).Data[0].Label; got == nil || *got != "Partner" {
		t.Errorf("a shares-only patch changed the label to %v", got)
	}

	requireProblem(t, e.patch(path, tokA, `{"label":"`+strings.Repeat("x", 121)+`"}`), http.StatusUnprocessableEntity)

	if rec := e.patch(path, tokA, `{"label":null}`); rec.Code != http.StatusOK {
		t.Fatalf("PATCH label null = %d: %s", rec.Code, rec.Body.String())
	}
	if got := e.links(tokA).Data[0].Label; got != nil {
		t.Errorf("label = %q after null, want cleared", *got)
	}

	// Not linked: 404, never a write.
	cID, _ := e.seedUser("-c")
	requireProblem(t, e.patch(fmt.Sprintf("/api/v1/links/%d", cID), tokA, `{"label":"x"}`), http.StatusNotFound)
}

// Requests and links share one id space; each DELETE touches only its own
// kind, and only the two parties can decline or cancel a request.
func TestV1LinkDeletesKeepRequestsAndLinksApart(t *testing.T) {
	e := newV1Env(t)
	bID, bEmail := e.seedUser("-b")
	cID, cEmail := e.seedUser("-c")
	dID, _ := e.seedUser("-d")
	tokA := e.token(service.ScopeLinksWrite)
	tokB := e.tokenFor(bID, service.ScopeLinksWrite)
	tokC := e.tokenFor(cID, service.ScopeLinksWrite)
	tokD := e.tokenFor(dID, service.ScopeLinksWrite)

	// A–D are linked; A has asked B and C.
	e.link(e.UserID, dID, noShares(), noShares())
	var linkAD int
	if err := e.Pool.QueryRow(e.Ctx, `SELECT id FROM account_links WHERE requester_id = $1 AND target_id = $2`,
		e.UserID, dID).Scan(&linkAD); err != nil {
		t.Fatal(err)
	}
	toB := e.requestLink(tokA, bEmail)
	toC := e.requestLink(tokA, cEmail)

	// DELETE /link-requests/{id} of an ACCEPTED link: 404, and the link stays.
	requireProblem(t, e.del(fmt.Sprintf("/api/v1/link-requests/%d", linkAD), tokA), http.StatusNotFound)
	// DELETE /links/{user_id} of an account with only a PENDING request: 404.
	requireProblem(t, e.del(fmt.Sprintf("/api/v1/links/%d", bID), tokA), http.StatusNotFound)
	// A third party cannot touch the request.
	requireProblem(t, e.del(fmt.Sprintf("/api/v1/link-requests/%d", toB), tokD), http.StatusNotFound)
	if a := e.links(tokA); len(a.Data) != 1 || len(a.Pending.Outgoing) != 2 {
		t.Fatalf("a refused delete changed state: %+v", a)
	}

	// B declines, A cancels the one to C.
	if rec := e.del(fmt.Sprintf("/api/v1/link-requests/%d", toB), tokB); rec.Code != http.StatusNoContent {
		t.Fatalf("decline = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := e.del(fmt.Sprintf("/api/v1/link-requests/%d", toC), tokA); rec.Code != http.StatusNoContent {
		t.Fatalf("cancel = %d: %s", rec.Code, rec.Body.String())
	}
	if c := e.links(tokC); len(c.Pending.Incoming) != 0 {
		t.Errorf("C still sees the cancelled request: %+v", c.Pending)
	}

	// Unlink from D's side.
	if rec := e.del(fmt.Sprintf("/api/v1/links/%d", e.UserID), tokD); rec.Code != http.StatusNoContent {
		t.Fatalf("unlink = %d: %s", rec.Code, rec.Body.String())
	}
	if a := e.links(tokA); len(a.Data) != 0 || len(a.Pending.Outgoing) != 0 {
		t.Errorf("after decline, cancel and unlink A still has %+v", a)
	}
	requireProblem(t, e.del(fmt.Sprintf("/api/v1/links/%d", dID), tokA), http.StatusNotFound)
}

// Test 9: the session handlers keep their JSON after moving onto the shared
// service functions.
func TestSessionLinkHandlersKeepTheirResponses(t *testing.T) {
	e := newV1Env(t)
	bID, bEmail := e.seedUser("-b")
	a := &model.User{ID: e.UserID, Email: e.Email}
	b := &model.User{ID: bID, Email: bEmail}
	h := &LinksHandler{Pool: e.Pool, Broker: sse.NewBroker(e.Pool)}

	run := func(fn http.HandlerFunc, user *model.User, path, body string, params map[string]string) (int, map[string]any) {
		t.Helper()
		rec := httptest.NewRecorder()
		fn(rec, postAs(user, path, body, params))
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: not JSON: %s", path, rec.Body.String())
		}
		return rec.Code, out
	}
	want := func(what string, code int, out map[string]any, wantCode int, key, wantMsg string) {
		t.Helper()
		if code != wantCode || out[key] != wantMsg {
			t.Errorf("%s = %d %v, want %d %s=%q", what, code, out, wantCode, key, wantMsg)
		}
	}

	code, out := run(h.LinkRequest, a, "/settings/link/request", `{"email":"nobody@v1.integration.test"}`, nil)
	want("unknown email", code, out, 404, "error", "No account found for that email.")
	code, out = run(h.LinkRequest, a, "/settings/link/request", fmt.Sprintf(`{"email":%q}`, e.Email), nil)
	want("self", code, out, 400, "error", "You cannot link to your own account.")

	code, out = run(h.LinkRequest, a, "/settings/link/request", fmt.Sprintf(`{"email":%q}`, bEmail), nil)
	want("request", code, out, 200, "message", "Request sent to "+bEmail+".")
	req, _ := out["request"].(map[string]any)
	reqID, _ := req["id"].(float64)
	if req["email"] != bEmail || reqID == 0 || req["created_at"] == nil {
		t.Errorf("request = %v, want id, email %s and created_at", req, bEmail)
	}

	code, out = run(h.LinkRequest, a, "/settings/link/request", fmt.Sprintf(`{"email":%q}`, bEmail), nil)
	want("again", code, out, 409, "error", "Request already sent and pending approval.")
	code, out = run(h.LinkRequest, b, "/settings/link/request", fmt.Sprintf(`{"email":%q}`, e.Email), nil)
	want("reverse", code, out, 409, "error", "They already sent you a request. Check incoming requests below.")

	respond := fmt.Sprintf(`{"request_id":%d,"action":"accept"}`, int(reqID))
	code, out = run(h.LinkRespond, a, "/settings/link/respond", respond, nil)
	want("requester accepts", code, out, 404, "error", "Request not found.")
	code, out = run(h.LinkRespond, b, "/settings/link/respond", respond, nil)
	want("accept", code, out, 200, "message", "Link request accepted.")
	code, out = run(h.LinkRequest, a, "/settings/link/request", fmt.Sprintf(`{"email":%q}`, bEmail), nil)
	want("linked", code, out, 409, "error", "You are already linked with this account.")

	id := strconv.Itoa(int(reqID))
	code, out = run(h.LinkLabel, a, "/links/"+id+"/label", `{"label":"Bee"}`, map[string]string{"id": id})
	want("label", code, out, 200, "label", "Bee")
	code, out = run(h.SetShares, a, "/links/"+id+"/shares", `{"weight":true,"bogus":true}`, map[string]string{"id": id})
	shares, _ := out["shares"].(map[string]any)
	if code != 200 || len(shares) != len(service.ShareCategories) || shares["weight"] != true || shares["nutrition"] != false {
		t.Errorf("shares = %d %v, want every category, weight only on", code, out)
	}
	// The session form replaces the map: a later save without weight turns it off.
	_, out = run(h.SetShares, a, "/links/"+id+"/shares", `{"notes":true}`, map[string]string{"id": id})
	if shares, _ := out["shares"].(map[string]any); shares["weight"] != false || shares["notes"] != true {
		t.Errorf("second save = %v, want notes only (replace, not merge)", out)
	}

	code, out = run(h.LinkRemove, b, "/settings/link/remove", fmt.Sprintf(`{"link_id":%d}`, int(reqID)), nil)
	want("remove", code, out, 200, "message", "Link removed.")
	code, out = run(h.LinkRemove, b, "/settings/link/remove", fmt.Sprintf(`{"link_id":%d}`, int(reqID)), nil)
	want("remove twice", code, out, 404, "error", "Link not found.")

	// A request cancelled by its sender, and one declined by its target.
	_, out = run(h.LinkRequest, a, "/settings/link/request", fmt.Sprintf(`{"email":%q}`, bEmail), nil)
	req, _ = out["request"].(map[string]any)
	reqID, _ = req["id"].(float64)
	code, out = run(h.LinkRemove, a, "/settings/link/remove", fmt.Sprintf(`{"link_id":%d}`, int(reqID)), nil)
	want("cancel", code, out, 200, "message", "Request cancelled.")
	_, out = run(h.LinkRequest, a, "/settings/link/request", fmt.Sprintf(`{"email":%q}`, bEmail), nil)
	req, _ = out["request"].(map[string]any)
	reqID, _ = req["id"].(float64)
	code, out = run(h.LinkRespond, b, "/settings/link/respond", fmt.Sprintf(`{"request_id":%d,"action":"decline"}`, int(reqID)), nil)
	want("decline", code, out, 200, "message", "Request declined.")
}

// b3IdempotencyFixtures seeds what the three B3 idempotent POSTs need to
// succeed for the harness user, for TestIdempotentPostsReplayInsteadOfDuplicating:
// an account to ask, a request TO the user to accept, and a plan with a budget.
func b3IdempotencyFixtures(t *testing.T, hh *idemHarness) map[string]struct{ path, body string } {
	t.Helper()
	seed := func(email string) int {
		del := func() { hh.pool.Exec(hh.ctx, `DELETE FROM users WHERE email = $1`, email) }
		del()
		t.Cleanup(del)
		var id int
		if err := hh.pool.QueryRow(hh.ctx,
			`INSERT INTO users (email, password_hash, email_verified) VALUES ($1, 'x', true) RETURNING id`,
			email).Scan(&id); err != nil {
			t.Fatalf("seeding %s: %v", email, err)
		}
		return id
	}
	const target = "idempotency-replay-target@handler.test"
	seed(target)
	asker := seed("idempotency-replay-asker@handler.test")
	var requestID int
	if err := hh.pool.QueryRow(hh.ctx,
		`INSERT INTO account_links (requester_id, target_id, status) VALUES ($1, $2, 'pending') RETURNING id`,
		asker, hh.userID).Scan(&requestID); err != nil {
		t.Fatalf("seeding a request: %v", err)
	}
	if _, err := hh.pool.Exec(hh.ctx, `
		UPDATE users SET weight_unit = 'kg', height_cm = 180, birth_year = 1990, sex = 'male',
			activity_level = 'moderate', timezone = 'UTC' WHERE id = $1`, hh.userID); err != nil {
		t.Fatalf("seeding metrics: %v", err)
	}
	today := service.FormatDateInTz(planClock(), "UTC")
	if _, err := hh.pool.Exec(hh.ctx,
		`INSERT INTO weight_entries (user_id, entry_date, weight) VALUES ($1, $2, 80)`, hh.userID, today); err != nil {
		t.Fatalf("seeding a weight: %v", err)
	}
	if _, err := hh.pool.Exec(hh.ctx, `
		INSERT INTO weight_goals (user_id, start_weight, start_date, target_weight, pace_mode, rate_kg_per_week)
		VALUES ($1, 80, $2, 75, 'rate', 0.5)`, hh.userID, today); err != nil {
		t.Fatalf("seeding a goal: %v", err)
	}
	return map[string]struct{ path, body string }{
		"POST /link-requests":             {"/link-requests", fmt.Sprintf(`{"email":%q}`, target)},
		"POST /link-requests/{id}/accept": {fmt.Sprintf("/link-requests/%d/accept", requestID), ""},
		"POST /plan/goal/apply-budget":    {"/plan/goal/apply-budget", ""},
	}
}
