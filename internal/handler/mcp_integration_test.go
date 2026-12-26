package handler

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"schautrack/internal/service"
)

// The /api/mcp endpoint, driven by the official SDK's own client over real
// HTTP against the real v1 route table and a real Postgres (v1Env). Every tool
// is called once; the authorization tests prove a tool can do no more than the
// same token can over REST.

type mcpEnv struct {
	*v1Env
	URL string
}

func newMCPEnv(t *testing.T) *mcpEnv {
	t.Helper()
	e := newV1Env(t)
	h := &V1Handler{Pool: e.Pool, BuildVersion: "mcp-test"}
	r := chi.NewRouter()
	r.Handle("/api/mcp", h.MCPHandler(e.Pool))
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return &mcpEnv{v1Env: e, URL: srv.URL + "/api/mcp"}
}

type headerTransport struct {
	header http.Header
}

func (h headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, vs := range h.header {
		r.Header[k] = vs
	}
	return http.DefaultTransport.RoundTrip(r)
}

// session connects the SDK client with the given bearer token.
func (e *mcpEnv) session(token string) *mcp.ClientSession {
	e.t.Helper()
	tr := &mcp.StreamableClientTransport{
		Endpoint:   e.URL,
		HTTPClient: &http.Client{Transport: headerTransport{http.Header{"Authorization": {"Bearer " + token}}}},
		MaxRetries: -1,
	}
	c := mcp.NewClient(&mcp.Implementation{Name: "schautrack-test", Version: "0"}, nil)
	s, err := c.Connect(e.Ctx, tr, nil)
	if err != nil {
		e.t.Fatalf("MCP connect failed: %v", err)
	}
	e.t.Cleanup(func() { _ = s.Close() })
	return s
}

// call runs a tool and returns its text and error flag.
func mcpCallTool(t *testing.T, s *mcp.ClientSession, name string, args any) (string, bool) {
	t.Helper()
	res, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: protocol error: %v", name, err)
	}
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String(), res.IsError
}

func mustTool(t *testing.T, s *mcp.ClientSession, name string, args any) map[string]any {
	t.Helper()
	text, isErr := mcpCallTool(t, s, name, args)
	if isErr {
		t.Fatalf("%s(%v) failed: %s", name, args, text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("%s: result is not a JSON object: %v (%s)", name, err, text)
	}
	return out
}

func TestMCPToolsList(t *testing.T) {
	e := newMCPEnv(t)
	s := e.session(e.token(service.ScopeEntriesRead))

	if got := s.InitializeResult().ServerInfo.Name; got != "schautrack" {
		t.Errorf("server name = %q", got)
	}
	res, err := s.ListTools(e.Ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
		if tool.Description == "" {
			t.Errorf("%s has no description", tool.Name)
		}
		if strings.Contains(tool.Name, "token") {
			t.Errorf("%s: tokens cannot mint tokens, so MCP must not manage them", tool.Name)
		}
	}
	// Pinned: a new tool is a deliberate change to this list.
	want := []string{"delete_entry", "get_day", "get_entry", "get_goals", "get_plan",
		"get_todos", "get_weight_history", "log_entry", "log_weight",
		"search_saved_foods", "set_todo_done", "track_saved_food", "update_entry"}
	sort.Strings(names)
	if !reflect.DeepEqual(names, want) {
		t.Errorf("tools = %v\nwant    %v", names, want)
	}
}

// TestMCPEveryTool calls each tool once with a full-scope token.
func TestMCPEveryTool(t *testing.T) {
	e := newMCPEnv(t)
	tok := e.allScopesToken()
	s := e.session(tok)

	// Entries: log, get, day summary, partial edit with an explicit null,
	// delete.
	logged := mustTool(t, s, "log_entry", map[string]any{"name": "Oatmeal", "calories": 300, "protein_g": 10})
	id := int(logged["id"].(float64))

	got := mustTool(t, s, "get_entry", map[string]any{"id": id})
	if got["name"] != "Oatmeal" {
		t.Errorf("get_entry name = %v", got["name"])
	}

	day := mustTool(t, s, "get_day", map[string]any{})
	if entries, _ := day["entries"].([]any); len(entries) != 1 {
		t.Errorf("get_day entries = %v", day["entries"])
	}
	totals, _ := day["totals"].(map[string]any)
	if totals == nil || totals["calories"] != float64(300) {
		t.Errorf("get_day totals = %v", day["totals"])
	}
	if day["date"] != logged["date"] {
		t.Errorf("get_day defaulted to %v, the entry was logged on %v", day["date"], logged["date"])
	}

	// Only calories changes; protein_g is cleared by its explicit null, and
	// the name, absent from the call, is untouched.
	upd := mustTool(t, s, "update_entry", map[string]any{"id": id, "calories": 350, "protein_g": nil})
	if upd["calories"] != float64(350) || upd["name"] != "Oatmeal" {
		t.Errorf("update_entry = %v", upd)
	}
	if m, _ := upd["macros"].(map[string]any); m != nil && m["protein_g"] != nil {
		t.Errorf("explicit null did not clear protein_g: %v", m)
	}

	if text, isErr := mcpCallTool(t, s, "delete_entry", map[string]any{"id": id}); isErr {
		t.Fatalf("delete_entry: %s", text)
	}
	if rec := e.get(fmt.Sprintf("/api/v1/entries/%d", id), tok); rec.Code != http.StatusNotFound {
		t.Errorf("entry still there after delete_entry: %d", rec.Code)
	}

	// Weight.
	w := mustTool(t, s, "log_weight", map[string]any{"weight": 81.5, "date": "2026-12-01"})
	if w["weight"] != 81.5 {
		t.Errorf("log_weight = %v", w)
	}
	hist := mustTool(t, s, "get_weight_history", map[string]any{"from": "2026-11-01", "limit": 10})
	if data, _ := hist["data"].([]any); len(data) != 1 {
		t.Errorf("get_weight_history = %v", hist)
	}

	// Todos.
	rec := e.post("/api/v1/todos", tok, `{"name":"Walk","schedule":{"type":"daily"}}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("seeding a todo: %d %s", rec.Code, rec.Body)
	}
	var todo struct{ ID int }
	_ = json.Unmarshal(rec.Body.Bytes(), &todo)
	// No date: today, the day the todo starts.
	todos := mustTool(t, s, "get_todos", map[string]any{})
	if data, _ := todos["data"].([]any); len(data) != 1 {
		t.Errorf("get_todos = %v", todos)
	}
	done := mustTool(t, s, "set_todo_done", map[string]any{"id": todo.ID, "completed": true})
	if done["completed"] != true {
		t.Errorf("set_todo_done = %v", done)
	}

	// Goals and plan.
	goals := mustTool(t, s, "get_goals", map[string]any{})
	if _, ok := goals["weight_unit"]; !ok {
		t.Errorf("get_goals = %v", goals)
	}
	if _, ok := goals["email"]; ok {
		t.Errorf("get_goals leaks account details: %v", goals)
	}
	mustTool(t, s, "get_plan", map[string]any{})

	// Saved foods: search filters by name, track logs an entry.
	for _, name := range []string{"Banana", "Greek yoghurt"} {
		if rec := e.post("/api/v1/saved-foods", tok, `{"name":"`+name+`","calories":100}`); rec.Code != http.StatusCreated {
			t.Fatalf("seeding a saved food: %d %s", rec.Code, rec.Body)
		}
	}
	found := mustTool(t, s, "search_saved_foods", map[string]any{"query": "yogh"})
	data, _ := found["data"].([]any)
	if len(data) != 1 {
		t.Fatalf("search_saved_foods = %v", found)
	}
	foodID := int(data[0].(map[string]any)["id"].(float64))
	tracked := mustTool(t, s, "track_saved_food", map[string]any{"id": foodID, "quantity": 2})
	if tracked["calories"] != float64(200) {
		t.Errorf("track_saved_food = %v", tracked)
	}
}

// TestMCPLogEntryIdempotencyKey: a retried call with the same key logs once.
func TestMCPLogEntryIdempotencyKey(t *testing.T) {
	e := newMCPEnv(t)
	s := e.session(e.token(service.ScopeEntriesWrite))

	args := map[string]any{"name": "Toast", "calories": 120, "idempotency_key": "retry-1"}
	first := mustTool(t, s, "log_entry", args)
	second := mustTool(t, s, "log_entry", args)
	if first["id"] != second["id"] {
		t.Errorf("retry created a second entry: %v then %v", first["id"], second["id"])
	}
	var n int
	if err := e.Pool.QueryRow(e.Ctx, `SELECT count(*) FROM calorie_entries WHERE user_id = $1`, e.UserID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("%d entries after a retried log_entry, want 1", n)
	}
}

// TestMCPRespectsScopes: a tool is refused exactly when its v1 route would be,
// and the refusal is a readable tool error, not a protocol failure.
func TestMCPRespectsScopes(t *testing.T) {
	e := newMCPEnv(t)
	s := e.session(e.token(service.ScopeEntriesRead))

	text, isErr := mcpCallTool(t, s, "log_entry", map[string]any{"name": "Cake", "calories": 500})
	if !isErr || !strings.Contains(text, "403") || !strings.Contains(text, service.ScopeEntriesWrite) {
		t.Errorf("log_entry with entries:read = (%q, isError=%v), want a 403 naming %s", text, isErr, service.ScopeEntriesWrite)
	}
	var n int
	if err := e.Pool.QueryRow(e.Ctx, `SELECT count(*) FROM calorie_entries WHERE user_id = $1`, e.UserID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("a refused log_entry still wrote %d entries", n)
	}
	for _, tool := range []string{"get_weight_history", "get_todos", "get_plan", "search_saved_foods"} {
		if text, isErr := mcpCallTool(t, s, tool, map[string]any{}); !isErr || !strings.Contains(text, "403") {
			t.Errorf("%s with entries:read = (%q, %v), want 403", tool, text, isErr)
		}
	}
	// The read it does hold works.
	mustTool(t, s, "get_day", map[string]any{})
}

func mcpInitBody() string {
	return `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"raw","version":"0"}}}`
}

func mcpRawPost(t *testing.T, url string, header http.Header) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, strings.NewReader(mcpInitBody()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if h := header.Get("Host"); h != "" {
		req.Host = h
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

// TestMCPRequiresBearerToken: no token, a bad token, and a session cookie
// alone are all turned away before the MCP layer, with the v1 401.
func TestMCPRequiresBearerToken(t *testing.T) {
	e := newMCPEnv(t)
	cases := map[string]http.Header{
		"no token":    {},
		"bad token":   {"Authorization": {"Bearer stk_not-a-real-token"}},
		"cookie only": {"Cookie": {"schautrack.sid=whatever"}},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			res := mcpRawPost(t, e.URL, h)
			if res.StatusCode != http.StatusUnauthorized {
				body, _ := io.ReadAll(res.Body)
				t.Fatalf("status = %d, want 401 (%s)", res.StatusCode, body)
			}
			if !strings.HasPrefix(res.Header.Get("WWW-Authenticate"), "Bearer") {
				t.Errorf("WWW-Authenticate = %q", res.Header.Get("WWW-Authenticate"))
			}
		})
	}
}

// TestMCPBehindReverseProxy: a proxy on the same machine connects over
// loopback with the public Host header. The SDK's DNS-rebinding guard would
// answer that with 403; this endpoint authenticates by bearer token instead.
func TestMCPBehindReverseProxy(t *testing.T) {
	e := newMCPEnv(t)
	res := mcpRawPost(t, e.URL, http.Header{
		"Authorization": {"Bearer " + e.token(service.ScopeEntriesRead)},
		"Host":          {"track.example.org"},
	})
	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(res.Body)
		t.Fatalf("status = %d, want 200 (%s)", res.StatusCode, body)
	}
}
