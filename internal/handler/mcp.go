package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"schautrack/internal/middleware"
	"schautrack/internal/service"
)

// The MCP (Model Context Protocol) endpoint at /api/mcp lets AI assistants use
// Schautrack: "what did I eat today", "log 300 kcal oatmeal".
//
// It is a thin adapter over /api/v1, never a second implementation of it.
// Every tool call becomes an in-process request to the real v1 router,
// carrying the caller's own `Authorization` header and nothing else. So the
// token lookup, the scope checks, the per-token limiter, request validation
// and Idempotency-Key handling are exactly the ones a REST client gets, and a
// tool cannot reach anything the same token could not reach over REST. Nothing
// here authorises anything from context values.
//
// Consequences that are deliberate:
//
//   - Bearer tokens only, like /api/v1: the endpoint is wrapped in the same
//     RequireAPIToken, and a session cookie is never forwarded to v1.
//   - No token management. Tokens are minted on the session surface only
//     (CLAUDE.md, v1 invariant 5), and no tool maps to it.
//   - Stateless: each POST is self-contained, so any replica can serve any
//     request. In-memory MCP sessions would break behind a load balancer.
//   - Plain JSON responses, not SSE: nothing here streams, and an SSE
//     response would only fight the server's write timeout.

// mcpMaxBody caps one JSON-RPC message, matching the v1 body limit.
const mcpMaxBody = maxV1Body

// mcpInstructions is sent to the client on initialize; assistants read it as
// general guidance for every tool.
const mcpInstructions = "Schautrack is a calorie tracker. Dates are YYYY-MM-DD in the " +
	"account's time zone; leaving a date out means today. Energy is in kcal, macros in " +
	"grams, weight in the account's unit (see get_goals). A tool that fails returns the " +
	"API's problem details, for example a missing token scope."

// MCPHandler returns the /api/mcp endpoint. Mount it beside /api/v1 behind the
// same per-IP limiter; it applies the token authentication itself.
func (h *V1Handler) MCPHandler(pool *pgxpool.Pool) http.Handler {
	// The tools call the v1 surface mounted at its production path, so the
	// paths (and with them the idempotency fingerprints and Location headers)
	// are the ones a REST client sees. A router of its own rather than the
	// one mounted in main: it is the same route table on the same V1Handler,
	// so limiters and caches are shared.
	api := chi.NewRouter()
	api.Mount("/api/v1", h.MountAPIV1(pool))

	srv := newMCPServer(api, h.BuildVersion)
	sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{
			Stateless:    true,
			JSONResponse: true,
			// The SDK's DNS-rebinding guard answers 403 when a request
			// reaches a loopback address with a non-localhost Host header —
			// which is every self-hosted instance behind nginx or Caddy on
			// the same machine. The guard protects servers that trust the
			// network position of the caller; this one requires a bearer
			// token that a rebinding page has no way to obtain or attach.
			DisableLocalhostProtection: true,
		})

	auth := h.Auth
	if auth == nil {
		auth = middleware.RequireAPIToken(pool)
	}
	return middleware.ProblemRecovery(auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, mcpMaxBody)
		sdk.ServeHTTP(w, r)
	})))
}

func newMCPServer(api http.Handler, version string) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "schautrack", Title: "Schautrack", Version: version},
		&mcp.ServerOptions{Instructions: mcpInstructions})
	for _, t := range mcpTools() {
		srv.AddTool(t.tool(), func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			c, err := newMCPCall(ctx, api, req)
			if err != nil {
				return mcpError(err.Error()), nil
			}
			return t.run(c), nil
		})
	}
	return srv
}

// --- one tool call --------------------------------------------------------

// mcpCall is one tools/call: its arguments and the way back into /api/v1.
type mcpCall struct {
	ctx  context.Context
	api  http.Handler
	auth string
	args map[string]json.RawMessage
}

func newMCPCall(ctx context.Context, api http.Handler, req *mcp.CallToolRequest) (*mcpCall, error) {
	c := &mcpCall{ctx: ctx, api: api, args: map[string]json.RawMessage{}}
	if req.Extra != nil && req.Extra.Header != nil {
		c.auth = req.Extra.Header.Get("Authorization")
	}
	if req.Params != nil && len(req.Params.Arguments) > 0 && string(req.Params.Arguments) != "null" {
		if err := json.Unmarshal(req.Params.Arguments, &c.args); err != nil {
			return nil, fmt.Errorf("arguments must be a JSON object")
		}
	}
	return c, nil
}

// take removes a routing argument (one that becomes part of the URL or a
// header rather than the body) and decodes it into dst. It reports whether
// the argument was present and not null.
func (c *mcpCall) take(key string, dst any) (bool, error) {
	raw, ok := c.args[key]
	delete(c.args, key)
	if !ok || string(raw) == "null" {
		return false, nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return false, fmt.Errorf("%s: wrong type", key)
	}
	return true, nil
}

// body is what is left of the arguments once the routing keys are taken: the
// request body, forwarded as the client sent it. Never decoded into a struct
// and re-encoded — that would turn an explicit null ("clear this field") into
// an absent key ("leave it alone"), the PATCH bug v1's Optional[T] exists for.
func (c *mcpCall) body() []byte {
	b, _ := json.Marshal(c.args)
	return b
}

type mcpResponse struct {
	status int
	body   []byte
}

func (r mcpResponse) ok() bool { return r.status >= 200 && r.status < 300 }

// do sends one request to /api/v1. Only the caller's Authorization header is
// carried over: no cookie, no session, no context-borne identity.
func (c *mcpCall) do(method, path string, query url.Values, body []byte, idempotencyKey string) mcpResponse {
	target := "/api/v1" + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var rd io.Reader = http.NoBody
	if body != nil {
		rd = bytes.NewReader(body)
	}
	// The tool's context descends from the /api/mcp request, which carries
	// that request's chi routing state. chi reuses a routing context it finds
	// on the request, so the inner router would route on the outer path. A
	// nil one makes it start fresh.
	ctx := context.WithValue(c.ctx, chi.RouteCtxKey, (*chi.Context)(nil))
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return mcpResponse{status: http.StatusBadRequest, body: []byte(`{"detail":"invalid request"}`)}
	}
	if c.auth != "" {
		req.Header.Set("Authorization", c.auth)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if idempotencyKey != "" {
		req.Header.Set(idempotencyHeader, idempotencyKey)
	}
	rec := &mcpRecorder{header: http.Header{}}
	c.api.ServeHTTP(rec, req)
	if rec.status == 0 {
		rec.status = http.StatusOK
	}
	return mcpResponse{status: rec.status, body: rec.buf.Bytes()}
}

// today is the account's current date, the default for every date argument.
// The user comes from the /api/mcp request's own authentication when the SDK
// passes its context through, and from GET /me otherwise. It decides a
// default, never an authorization.
func (c *mcpCall) today() (string, *mcpResponse) {
	if u := middleware.GetCurrentUser((&http.Request{}).WithContext(c.ctx)); u != nil {
		tz := u.GetTimezone()
		if tz == "" {
			tz = "UTC"
		}
		return todayIn(tz), nil
	}
	res := c.do(http.MethodGet, "/me", nil, nil, "")
	if !res.ok() {
		return "", &res
	}
	var me struct {
		User struct {
			Timezone *string `json:"timezone"`
		} `json:"user"`
	}
	tz := "UTC"
	if json.Unmarshal(res.body, &me) == nil && me.User.Timezone != nil && *me.User.Timezone != "" {
		tz = *me.User.Timezone
	}
	return todayIn(tz), nil
}

// dateArg takes an optional date argument, defaulting to today.
func (c *mcpCall) dateArg(key string) (string, *mcp.CallToolResult) {
	var d string
	ok, err := c.take(key, &d)
	if err != nil {
		return "", mcpError(err.Error())
	}
	if ok && d != "" {
		return d, nil
	}
	d, res := c.today()
	if res != nil {
		return "", mcpFromResponse(*res, "")
	}
	return d, nil
}

// idArg takes a required integer id argument.
func (c *mcpCall) idArg(key string) (int64, *mcp.CallToolResult) {
	var id int64
	ok, err := c.take(key, &id)
	if err != nil || !ok {
		return 0, mcpError(key + ": required integer")
	}
	return id, nil
}

// mcpRecorder buffers the v1 response. Every v1 route the tools reach answers
// with one JSON body, so nothing needs to stream.
type mcpRecorder struct {
	header http.Header
	status int
	buf    bytes.Buffer
}

func (r *mcpRecorder) Header() http.Header { return r.header }
func (r *mcpRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}
func (r *mcpRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.buf.Write(b)
}

// --- results --------------------------------------------------------------

func mcpText(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
}

func mcpError(s string) *mcp.CallToolResult {
	r := mcpText(s)
	r.IsError = true
	return r
}

// mcpJSON renders v as the tool's text result.
func mcpJSON(v any) *mcp.CallToolResult {
	b, err := json.Marshal(v)
	if err != nil {
		return mcpError("could not encode the result")
	}
	return mcpText(string(b))
}

// mcpFromResponse turns a v1 response into a tool result. A refusal is a tool
// error carrying the problem details (so the assistant can read "this token
// lacks entries:write"), not a JSON-RPC error: the call reached the tool fine.
// empty is the text for a successful response without a body (204).
func mcpFromResponse(res mcpResponse, empty string) *mcp.CallToolResult {
	if !res.ok() {
		msg := strings.TrimSpace(string(res.body))
		if msg == "" {
			msg = http.StatusText(res.status)
		}
		return mcpError(fmt.Sprintf("HTTP %d: %s", res.status, msg))
	}
	if len(bytes.TrimSpace(res.body)) == 0 {
		return mcpText(empty)
	}
	return mcpText(string(bytes.TrimSpace(res.body)))
}

// --- the tools ------------------------------------------------------------

type mcpTool struct {
	name, title, desc string
	schema            string
	readOnly          bool
	destructive       bool
	idempotent        bool
	run               func(c *mcpCall) *mcp.CallToolResult
}

func (t mcpTool) tool() *mcp.Tool {
	a := &mcp.ToolAnnotations{Title: t.title, ReadOnlyHint: t.readOnly, IdempotentHint: t.idempotent || t.readOnly}
	if !t.readOnly {
		d := t.destructive
		a.DestructiveHint = &d
	}
	closed := false
	a.OpenWorldHint = &closed
	return &mcp.Tool{Name: t.name, Title: t.title, Description: t.desc,
		InputSchema: json.RawMessage(t.schema), Annotations: a}
}

// JSON Schema fragments shared by the tool inputs.
const (
	mcpDateProp    = `{"type":"string","pattern":"^\\d{4}-\\d{2}-\\d{2}$","description":"YYYY-MM-DD. Defaults to today in the account's time zone."}`
	mcpIdemProp    = `{"type":"string","maxLength":255,"description":"Optional. Send the same key when retrying so the item is not logged twice."}`
	mcpMacroProps  = `"protein_g":{"type":["integer","null"],"minimum":0},"carbs_g":{"type":["integer","null"],"minimum":0},"fat_g":{"type":["integer","null"],"minimum":0},"fiber_g":{"type":["integer","null"],"minimum":0},"sugar_g":{"type":["integer","null"],"minimum":0}`
	mcpEmptyObject = `{"type":"object","properties":{},"additionalProperties":false}`
)

func mcpTools() []mcpTool {
	return []mcpTool{
		{
			name: "get_day", title: "Day summary", readOnly: true,
			desc:   "A day's calorie entries and totals against the goals. Needs entries:read.",
			schema: `{"type":"object","properties":{"date":` + mcpDateProp + `},"additionalProperties":false}`,
			run:    mcpGetDay,
		},
		{
			name: "get_entry", title: "Get entry", readOnly: true,
			desc:   "One calorie entry by id. Needs entries:read.",
			schema: `{"type":"object","properties":{"id":{"type":"integer"}},"required":["id"],"additionalProperties":false}`,
			run: func(c *mcpCall) *mcp.CallToolResult {
				id, bad := c.idArg("id")
				if bad != nil {
					return bad
				}
				return mcpFromResponse(c.do(http.MethodGet, "/entries/"+strconv.FormatInt(id, 10), nil, nil, ""), "")
			},
		},
		{
			name: "log_entry", title: "Log food",
			desc: "Log a calorie entry. Give calories (kcal) and a short name; macros in grams are optional. " +
				"Needs entries:write.",
			schema: `{"type":"object","properties":{"name":{"type":"string","maxLength":120,"description":"What was eaten."},` +
				`"calories":{"type":"integer","minimum":0,"description":"Energy in kcal."},"date":` + mcpDateProp + `,` +
				mcpMacroProps + `,"idempotency_key":` + mcpIdemProp + `},"additionalProperties":false}`,
			run: func(c *mcpCall) *mcp.CallToolResult {
				var key string
				if _, err := c.take("idempotency_key", &key); err != nil {
					return mcpError(err.Error())
				}
				return mcpFromResponse(c.do(http.MethodPost, "/entries", nil, c.body(), key), "")
			},
		},
		{
			name: "update_entry", title: "Edit entry",
			desc: "Change fields of a calorie entry. Only the fields you pass change; null clears a name or macro. " +
				"Needs entries:write.",
			schema: `{"type":"object","properties":{"id":{"type":"integer"},"name":{"type":["string","null"],"maxLength":120},` +
				`"calories":{"type":"integer","minimum":0},"date":{"type":"string","pattern":"^\\d{4}-\\d{2}-\\d{2}$","description":"Move the entry to this day."},` +
				mcpMacroProps + `},"required":["id"],"additionalProperties":false}`,
			idempotent: true,
			run: func(c *mcpCall) *mcp.CallToolResult {
				id, bad := c.idArg("id")
				if bad != nil {
					return bad
				}
				return mcpFromResponse(c.do(http.MethodPatch, "/entries/"+strconv.FormatInt(id, 10), nil, c.body(), ""), "")
			},
		},
		{
			name: "delete_entry", title: "Delete entry", destructive: true, idempotent: true,
			desc:   "Delete a calorie entry. Needs entries:write.",
			schema: `{"type":"object","properties":{"id":{"type":"integer"}},"required":["id"],"additionalProperties":false}`,
			run: func(c *mcpCall) *mcp.CallToolResult {
				id, bad := c.idArg("id")
				if bad != nil {
					return bad
				}
				return mcpFromResponse(c.do(http.MethodDelete, "/entries/"+strconv.FormatInt(id, 10), nil, nil, ""),
					fmt.Sprintf(`{"deleted":true,"id":%d}`, id))
			},
		},
		{
			name: "log_weight", title: "Log weight", idempotent: true,
			desc: "Record the weight for a day (one reading per day; a second call replaces it), in the account's unit. " +
				"Needs weight:write.",
			schema: `{"type":"object","properties":{"weight":{"type":"number","exclusiveMinimum":0},"date":` + mcpDateProp + `,` +
				`"body_fat":{"type":["number","null"],"description":"Body fat percent. Omit to keep the stored value; null clears it."}},` +
				`"required":["weight"],"additionalProperties":false}`,
			run: func(c *mcpCall) *mcp.CallToolResult {
				date, bad := c.dateArg("date")
				if bad != nil {
					return bad
				}
				return mcpFromResponse(c.do(http.MethodPut, "/weight/"+url.PathEscape(date), nil, c.body(), ""), "")
			},
		},
		{
			name: "get_weight_history", title: "Weight history", readOnly: true,
			desc: "Weight readings, newest first, optionally within a date range. Needs weight:read.",
			schema: `{"type":"object","properties":{"from":{"type":"string","pattern":"^\\d{4}-\\d{2}-\\d{2}$"},` +
				`"to":{"type":"string","pattern":"^\\d{4}-\\d{2}-\\d{2}$"},"limit":{"type":"integer","minimum":1,"maximum":200}},"additionalProperties":false}`,
			run: func(c *mcpCall) *mcp.CallToolResult {
				q := url.Values{}
				for _, k := range []string{"from", "to"} {
					var s string
					if _, err := c.take(k, &s); err != nil {
						return mcpError(err.Error())
					}
					if s != "" {
						q.Set(k, s)
					}
				}
				var limit int
				if ok, err := c.take("limit", &limit); err != nil {
					return mcpError(err.Error())
				} else if ok {
					q.Set("limit", strconv.Itoa(limit))
				}
				return mcpFromResponse(c.do(http.MethodGet, "/weight", q, nil, ""), "")
			},
		},
		{
			name: "get_todos", title: "Todos for a day", readOnly: true,
			desc:   "The todos due on a day and whether each is done. Needs todos:read.",
			schema: `{"type":"object","properties":{"date":` + mcpDateProp + `},"additionalProperties":false}`,
			run: func(c *mcpCall) *mcp.CallToolResult {
				date, bad := c.dateArg("date")
				if bad != nil {
					return bad
				}
				return mcpFromResponse(c.do(http.MethodGet, "/todos/day/"+url.PathEscape(date), nil, nil, ""), "")
			},
		},
		{
			name: "set_todo_done", title: "Tick off todo", idempotent: true,
			desc:   "Mark a todo done (completed=true) or not done on a day. Needs todos:write.",
			schema: `{"type":"object","properties":{"id":{"type":"integer"},"completed":{"type":"boolean"},"date":` + mcpDateProp + `},"required":["id","completed"],"additionalProperties":false}`,
			run: func(c *mcpCall) *mcp.CallToolResult {
				id, bad := c.idArg("id")
				if bad != nil {
					return bad
				}
				date, bad := c.dateArg("date")
				if bad != nil {
					return bad
				}
				return mcpFromResponse(c.do(http.MethodPut,
					"/todos/"+strconv.FormatInt(id, 10)+"/completions/"+url.PathEscape(date), nil, c.body(), ""), "")
			},
		},
		{
			name: "get_goals", title: "Goals and settings", readOnly: true,
			desc:   "The account's calorie and macro goals, weight unit and time zone. Any token.",
			schema: mcpEmptyObject,
			run: func(c *mcpCall) *mcp.CallToolResult {
				res := c.do(http.MethodGet, "/me", nil, nil, "")
				if !res.ok() {
					return mcpFromResponse(res, "")
				}
				var me struct {
					User map[string]json.RawMessage `json:"user"`
				}
				if err := json.Unmarshal(res.body, &me); err != nil {
					return mcpError("unexpected response from /me")
				}
				out := map[string]json.RawMessage{}
				for _, k := range []string{"daily_goal", "goals", "goal_modes", "goal_threshold", "weight_unit", "timezone", "week_start"} {
					if v, ok := me.User[k]; ok {
						out[k] = v
					}
				}
				return mcpJSON(out)
			},
		},
		{
			name: "get_plan", title: "Weight plan", readOnly: true,
			desc:   "The weight-loss plan: current weight, trend, BMI, weight goal and its calorie budget. Needs plan:read.",
			schema: mcpEmptyObject,
			run: func(c *mcpCall) *mcp.CallToolResult {
				return mcpFromResponse(c.do(http.MethodGet, "/plan", nil, nil, ""), "")
			},
		},
		{
			name: "search_saved_foods", title: "Search saved foods", readOnly: true,
			desc:   "Find saved foods by name (all of them without a query), most used first. Needs foods:read.",
			schema: `{"type":"object","properties":{"query":{"type":"string","description":"Case-insensitive part of the name."}},"additionalProperties":false}`,
			run:    mcpSearchSavedFoods,
		},
		{
			name: "track_saved_food", title: "Log saved food",
			desc: "Log a saved food as a calorie entry, optionally several units. Needs entries:write.",
			schema: `{"type":"object","properties":{"id":{"type":"integer","description":"Saved food id from search_saved_foods."},` +
				`"quantity":{"type":"integer","minimum":1,"maximum":99},"date":` + mcpDateProp + `,"idempotency_key":` + mcpIdemProp + `},` +
				`"required":["id"],"additionalProperties":false}`,
			run: func(c *mcpCall) *mcp.CallToolResult {
				id, bad := c.idArg("id")
				if bad != nil {
					return bad
				}
				var key string
				if _, err := c.take("idempotency_key", &key); err != nil {
					return mcpError(err.Error())
				}
				return mcpFromResponse(c.do(http.MethodPost, "/saved-foods/"+strconv.FormatInt(id, 10)+"/track", nil, c.body(), key), "")
			},
		},
	}
}

// mcpGetDay joins the day's entries with its totals: the two questions "what
// did I eat" and "how am I doing" are one question to an assistant.
func mcpGetDay(c *mcpCall) *mcp.CallToolResult {
	date, bad := c.dateArg("date")
	if bad != nil {
		return bad
	}
	entries := c.do(http.MethodGet, "/entries", url.Values{"date": {date}, "limit": {"200"}}, nil, "")
	if !entries.ok() {
		return mcpFromResponse(entries, "")
	}
	days := c.do(http.MethodGet, "/days", url.Values{"from": {date}, "to": {date}}, nil, "")
	if !days.ok() {
		return mcpFromResponse(days, "")
	}
	var el struct {
		Data    json.RawMessage `json:"data"`
		HasMore bool            `json:"has_more"`
	}
	var dl struct {
		Data      []json.RawMessage `json:"data"`
		Goal      json.RawMessage   `json:"goal"`
		Threshold json.RawMessage   `json:"threshold"`
	}
	if json.Unmarshal(entries.body, &el) != nil || json.Unmarshal(days.body, &dl) != nil {
		return mcpError("unexpected response from /api/v1")
	}
	out := map[string]any{"date": date, "entries": el.Data, "calorie_goal": dl.Goal, "goal_threshold_percent": dl.Threshold}
	if len(dl.Data) > 0 {
		out["totals"] = dl.Data[0]
	}
	if el.HasMore {
		out["more_entries"] = true
	}
	return mcpJSON(out)
}

func mcpSearchSavedFoods(c *mcpCall) *mcp.CallToolResult {
	var query string
	if _, err := c.take("query", &query); err != nil {
		return mcpError(err.Error())
	}
	res := c.do(http.MethodGet, "/saved-foods", nil, nil, "")
	if !res.ok() {
		return mcpFromResponse(res, "")
	}
	var list struct {
		Data []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(res.body, &list); err != nil {
		return mcpError("unexpected response from /saved-foods")
	}
	// GET /saved-foods has no search parameter; the filter runs here, on
	// a list that is already capped per account.
	q := strings.ToLower(strings.TrimSpace(query))
	matches := []json.RawMessage{}
	for _, f := range list.Data {
		var food struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(f, &food) == nil && strings.Contains(strings.ToLower(food.Name), q) {
			matches = append(matches, f)
		}
	}
	return mcpJSON(map[string]any{"data": matches})
}

// todayIn is today's date in tz, the default the v1 handlers use too.
func todayIn(tz string) string {
	return service.FormatDateInTz(time.Now(), tz)
}
