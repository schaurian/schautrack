package handler

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"schautrack/internal/apierr"
	"schautrack/internal/middleware"
	"schautrack/internal/model"
	"schautrack/internal/service"
	"schautrack/internal/sse"
)

// V1Handler serves the public, token-authenticated API at /api/v1.
type V1Handler struct {
	Pool   *pgxpool.Pool
	Broker *sse.Broker

	// BuildVersion is surfaced by GET /api/v1/me so a client can report which
	// server it is talking to.
	BuildVersion string

	// BaseURL is the public root this instance is reached at (config.BaseURL,
	// i.e. the BASE_URL environment variable). It becomes the sole `servers`
	// entry of GET /api/v1/openapi.json, so that a self-hosted instance's spec
	// points clients — including Swagger UI's "Try it out", which is where a
	// bearer token gets sent — at that instance and not at schautrack.com.
	// Empty means "not configured", which yields a relative server URL that
	// clients resolve against this instance anyway.
	BaseURL string

	// spec and docs cache the built OpenAPI document and its rendered HTML
	// page for this handler. Per-handler, not package-level, so one instance's
	// BaseURL can never be served to another.
	spec specCache
	docs specCache

	// Barcode and AIEstimate are the app's own handlers, injected rather than
	// reimplemented so the API and the UI cannot disagree about what a barcode
	// resolves to or how an estimate is billed. Nil means the server does not
	// offer the feature at all, in which case the route answers 404
	// feature-disabled rather than 500.
	Barcode    http.HandlerFunc
	AIEstimate http.HandlerFunc

	// BarcodeEnabled and AIAvailable decide per request whether the two
	// features above are on, so the admin panel's hot enable_barcode switch
	// and the AI settings take effect without a restart, and so the v1 route
	// and GET /me's server.features answer from the same function as the
	// session route and the dashboard (BarcodeEnabledFunc, AIAvailableFunc).
	// AI availability is per account: a personal key can make it available
	// to one user and not another. Nil means "on whenever the handler is
	// set", which is what tests that inject a stub handler rely on.
	BarcodeEnabled func(ctx context.Context) bool
	AIAvailable    func(r *http.Request, user *model.User) bool

	// AIUsage reports the account's AI-estimate allowance for GET /me's `ai`.
	// It is EntriesHandler.AIUsageV1, injected for the same reason as the two
	// above: the dashboard and the API must read one allowance. Nil (tests
	// without settings) reports nothing used and no cap.
	AIUsage func(r *http.Request, user *model.User) (v1AIUsage, error)

	// AIProvider is EntriesHandler.AIProviderKey: the provider a photo would go
	// to, recorded by PATCH /me ai_photo_consent. Nil = none configured.
	AIProvider func(r *http.Request, user *model.User) string

	// TokenLimiter throttles per API token. It is applied inside the
	// authenticated group, since the token it buckets by does not exist until
	// RequireAPIToken has run. Nil disables it, which is what the route-parity
	// test relies on to build the tree without dependencies.
	TokenLimiter *middleware.RateLimiter

	// AILimiter and BarcodeLimiter are sized to the operation, not to the API.
	// TokenLimiter guards the surface as a whole (dozens of cheap reads a
	// minute); an AI estimate spends the operator's money on every call and a
	// barcode lookup hammers a third-party database, and both are reachable
	// through the app at far lower ceilings. Without these, a token was the
	// cheapest path to the most expensive operations the server can perform.
	//
	// They compose with TokenLimiter rather than replacing it, and bucket per
	// ACCOUNT (see middleware.NewUserRateLimiter) so that minting more tokens
	// does not multiply the budget. Nil disables, as above.
	AILimiter      *middleware.RateLimiter
	BarcodeLimiter *middleware.RateLimiter

	// LinkRequestLimiter caps POST /link-requests per ACCOUNT. A link request
	// emails nobody but does reveal whether an address has an account, so it
	// is metered rather than left at the API-wide ceiling. Production passes
	// the same middleware.NewAccountRateLimiter instance that guards the app's
	// own POST /settings/link/request, so both surfaces draw on one budget.
	// Nil disables, as above.
	LinkRequestLimiter *middleware.RateLimiter

	// EventsRecheck is how often an open GET /events stream re-checks that
	// its token is still active. Zero means defaultEventsRecheck. Tests
	// shorten it.
	EventsRecheck time.Duration

	// Auth guards everything except GET /openapi.json. Nil means
	// middleware.RequireAPIToken(pool) — the production wiring — so forgetting
	// to set it cannot leave the surface unauthenticated.
	//
	// It exists as a field because the token lookup is the one dependency in
	// the chain that needs a database, and CI has none. A test that stubs it
	// drives the REAL route table, so what runs above each handler — scopes,
	// per-token and per-operation limiters, and their order — is asserted
	// against the thing production actually serves rather than a copy of it.
	Auth func(http.Handler) http.Handler
}

// optionalLimiter returns rl's middleware, or a pass-through when rl is nil, so
// the route table can name a limiter unconditionally and still be buildable
// from a zero-value V1Handler.
func optionalLimiter(rl *middleware.RateLimiter) func(http.Handler) http.Handler {
	if rl == nil {
		return func(next http.Handler) http.Handler { return next }
	}
	return rl.Middleware
}

// limitedBy puts an operation limiter directly around a handler, for routes
// wrapped in withIdempotency. The limiter must sit INSIDE that wrapper: a
// replay of a stored response does no work (no provider call, no lookup), so
// it must not spend the account's budget. With the limiter outside, a client
// retrying a timed-out estimate to collect the result it already paid for got
// 429 instead. A request that does execute still passes the limiter, and its
// 429 releases the key like any other error.
func limitedBy(rl *middleware.RateLimiter, next http.HandlerFunc) http.HandlerFunc {
	if rl == nil {
		return next
	}
	return rl.Middleware(next).ServeHTTP
}

// MountAPIV1 builds the /api/v1 sub-router.
//
// The whole v1 route table lives in this one function, on purpose: it is the
// single artifact the OpenAPI document is checked against. TestV1RoutesMatchSpec
// walks the router this returns and fails if it and the spec disagree in either
// direction, which is what stops the documentation from drifting the way the
// hand-written docs/api-internal.md did.
//
// It is constructible with a zero-value V1Handler so that test can build the
// route tree without a database.
func (h *V1Handler) MountAPIV1(pool *pgxpool.Pool) chi.Router {
	r := chi.NewRouter()

	// Panics are an error path like any other, so they must answer in the v1
	// error format too. The globally-mounted middleware.Recovery writes the
	// legacy {"ok": false} envelope, which would break invariant #3 at exactly
	// the moment a client most needs a machine-readable error. Recovering here
	// — inside the mount, so this runs first and the global one never sees the
	// panic — keeps the decision in the route table rather than in a path
	// prefix check somewhere else. Same reasoning as the 404/405 overrides
	// below.
	r.Use(middleware.ProblemRecovery)

	// The spec is public: a client must be able to fetch it before it has a
	// token, and it contains no user data. /docs is the same document rendered
	// for humans, public for the same reason.
	r.Get("/openapi.json", h.OpenAPI)
	r.Get("/docs", h.Docs)

	auth := h.Auth
	if auth == nil {
		auth = middleware.RequireAPIToken(pool)
	}

	r.Group(func(r chi.Router) {
		r.Use(auth)
		if h.TokenLimiter != nil {
			r.Use(h.TokenLimiter.Middleware)
		}

		// GET /me needs no scope beyond a valid token — it is how a client
		// discovers which scopes it actually holds. Writing settings is a
		// different matter and is scoped.
		r.Get("/me", h.Me)
		r.With(middleware.RequireScope(service.ScopeSettingsWrite)).Patch("/me", h.UpdateMeV1)

		// Server-sent events for the app's realtime refresh. Any token may
		// connect; what it receives is filtered by its scopes (B2).
		r.Get("/events", h.EventsV1)

		// Per-day totals and status dots for the calendar strip.
		r.With(middleware.RequireScope(service.ScopeEntriesRead)).Get("/days", h.DaysV1)

		r.With(middleware.RequireScope(service.ScopeLinksRead)).Get("/links", h.ListLinksV1)
		r.With(middleware.RequireScope(service.ScopeLinksWrite)).Patch("/links/{user_id}", h.UpdateLinkV1)
		r.With(middleware.RequireScope(service.ScopeLinksWrite)).Delete("/links/{user_id}", h.DeleteLinkV1)

		r.Route("/link-requests", func(r chi.Router) {
			// Scope before limiter, as on the AI and barcode routes: a 403
			// must not spend the account's request budget.
			// The limiter sits inside withIdempotency (limitedBy).
			r.With(middleware.RequireScope(service.ScopeLinksWrite)).
				Post("/", h.withIdempotency(limitedBy(h.LinkRequestLimiter, h.CreateLinkRequestV1)))
			r.With(middleware.RequireScope(service.ScopeLinksWrite)).Post("/{id}/accept", h.withIdempotency(h.AcceptLinkRequestV1))
			r.With(middleware.RequireScope(service.ScopeLinksWrite)).Delete("/{id}", h.DeleteLinkRequestV1)
		})

		// Barcode lookup is food data, so it rides on foods:read rather than
		// getting a scope of its own.
		//
		// The scope check runs BEFORE the limiter on both of the routes below:
		// a 403 costs nothing to serve, and letting a wrongly-scoped token burn
		// the account's estimate budget would let it deny service to the
		// correctly-scoped token beside it.
		//
		// The feature gate runs before the limiter too: a disabled lookup must
		// not spend the account's lookup budget.
		r.With(middleware.RequireScope(service.ScopeFoodsRead), h.requireBarcode,
			optionalLimiter(h.BarcodeLimiter)).Get("/barcode/{code}", h.BarcodeV1)

		// Its own scope, implied by nothing: every call spends real money.
		//
		// Idempotent since #359, and it is the endpoint that most needs to be:
		// a retried estimate spends the operator's AI budget twice AND burns a
		// second slot in the account's daily cap, for a photo the caller
		// already paid to analyse. It used to reject the header outright, which
		// was honest but left the most expensive operation on the surface as
		// the only one a timeout could silently double.
		//
		// The limiter sits inside withIdempotency so a replay is free
		// (limitedBy), and the wrapper buffers under the estimate's own body
		// limit, not the generic 1 MB one.
		//
		// UploadDeadline gives the photo longer than the server's 15 s
		// ReadTimeout to arrive. It runs after the scope check, so a token
		// that may not estimate never gets the long window, and OUTSIDE
		// withIdempotencyLimit, which is the first thing to read the body.
		//
		// requireAIEstimate answers 404 feature-disabled before any of that:
		// before the body is read (a 10 MB photo upload for a refusal), before
		// withIdempotencyLimit can store the refusal under the caller's key
		// (a retry after the operator enables AI would replay the 404), and
		// before the limiter spends a slot.
		r.With(middleware.RequireScope(service.ScopeAIEstimate), h.requireAIEstimate,
			middleware.UploadDeadline(UploadReadTimeout, UploadWriteTimeout)).
			Post("/ai/estimate", h.withIdempotencyLimit(maxAIRequestBytes, limitedBy(h.AILimiter, h.EstimateV1)))

		r.Route("/entries", func(r chi.Router) {
			r.With(middleware.RequireScope(service.ScopeEntriesRead)).Get("/", h.ListEntries)
			r.With(middleware.RequireScope(service.ScopeEntriesWrite)).Post("/", h.withIdempotency(h.CreateEntryV1))
			// Static segments, so chi matches them before /{id}.
			r.With(middleware.RequireScope(service.ScopeEntriesRead)).Get("/recent", h.RecentFoodsV1)
			// Copies the caller's own entries (never a linked account's) to a
			// day; idempotent, since a retried copy would log the selection twice.
			r.With(middleware.RequireScope(service.ScopeEntriesWrite)).Post("/copy", h.withIdempotency(h.CopyEntriesV1))
			r.With(middleware.RequireScope(service.ScopeEntriesRead)).Get("/{id}", h.GetEntryV1)
			r.With(middleware.RequireScope(service.ScopeEntriesWrite)).Patch("/{id}", h.UpdateEntryV1)
			r.With(middleware.RequireScope(service.ScopeEntriesWrite)).Delete("/{id}", h.DeleteEntryV1)
			// It READS an entry and WRITES a saved food, so it needs both:
			// foods:write alone must not reveal an entry's contents.
			r.With(middleware.RequireScope(service.ScopeFoodsWrite),
				middleware.RequireScope(service.ScopeEntriesRead)).Post("/{id}/save-as-food", h.withIdempotency(h.SaveEntryAsFoodV1))
		})

		// Weight is keyed by date, not by surrogate id: there is exactly one
		// weight per user per day (enforced by a unique index), so the date IS
		// the natural key. That makes PUT genuinely idempotent — "my scale says
		// 82.4 today" is the same statement however many times it is sent.
		r.Route("/weight", func(r chi.Router) {
			r.With(middleware.RequireScope(service.ScopeWeightRead)).Get("/", h.ListWeight)
			r.With(middleware.RequireScope(service.ScopeWeightRead)).Get("/{date}", h.GetWeightV1)
			r.With(middleware.RequireScope(service.ScopeWeightWrite)).Put("/{date}", h.PutWeightV1)
			r.With(middleware.RequireScope(service.ScopeWeightWrite)).Delete("/{date}", h.DeleteWeightV1)
		})

		r.Route("/todos", func(r chi.Router) {
			r.With(middleware.RequireScope(service.ScopeTodosRead)).Get("/", h.ListTodosV1)
			r.With(middleware.RequireScope(service.ScopeTodosWrite)).Post("/", h.withIdempotency(h.CreateTodoV1))
			r.With(middleware.RequireScope(service.ScopeTodosRead)).Get("/day/{date}", h.TodosForDayV1)
			r.With(middleware.RequireScope(service.ScopeTodosWrite)).Patch("/{id}", h.UpdateTodoV1)
			r.With(middleware.RequireScope(service.ScopeTodosWrite)).Delete("/{id}", h.DeleteTodoV1)
			r.With(middleware.RequireScope(service.ScopeTodosWrite)).Put("/{id}/completions/{date}", h.SetTodoCompletionV1)
		})

		r.Route("/saved-foods", func(r chi.Router) {
			r.With(middleware.RequireScope(service.ScopeFoodsRead)).Get("/", h.ListSavedFoodsV1)
			r.With(middleware.RequireScope(service.ScopeFoodsWrite)).Post("/", h.withIdempotency(h.CreateSavedFoodV1))
			r.With(middleware.RequireScope(service.ScopeFoodsWrite)).Patch("/{id}", h.UpdateSavedFoodV1)
			r.With(middleware.RequireScope(service.ScopeFoodsWrite)).Delete("/{id}", h.DeleteSavedFoodV1)
			// Tracking a saved food CREATES a calorie entry, so it is gated on
			// entries:write, not foods:write. Scoping it by the resource in the
			// URL rather than by the resource it mutates would let a
			// foods-only token write entries.
			r.With(middleware.RequireScope(service.ScopeEntriesWrite)).Post("/{id}/track", h.withIdempotency(h.TrackSavedFoodV1))
		})

		r.Route("/notes", func(r chi.Router) {
			r.With(middleware.RequireScope(service.ScopeNotesRead)).Get("/{date}", h.GetNoteV1)
			r.With(middleware.RequireScope(service.ScopeNotesWrite)).Put("/{date}", h.PutNoteV1)
		})

		r.Route("/plan", func(r chi.Router) {
			r.With(middleware.RequireScope(service.ScopePlanRead)).Get("/", h.GetPlanV1)
			r.With(middleware.RequireScope(service.ScopePlanWrite)).Put("/metrics", h.PutPlanMetricsV1)
			r.With(middleware.RequireScope(service.ScopePlanWrite)).Delete("/metrics", h.DeletePlanMetricsV1)
			r.With(middleware.RequireScope(service.ScopePlanWrite)).Put("/goal", h.PutPlanGoalV1)
			r.With(middleware.RequireScope(service.ScopePlanWrite)).Delete("/goal", h.DeletePlanGoalV1)
			// Applying the budget rewrites the account's calorie goal, which is
			// a settings write: plan:write alone must not change it.
			r.With(middleware.RequireScope(service.ScopePlanWrite),
				middleware.RequireScope(service.ScopeSettingsWrite)).Post("/goal/apply-budget", h.withIdempotency(h.ApplyPlanBudgetV1))
		})
	})

	// chi's own 404/405 render text/plain; override them so that EVERY
	// response from /api/v1 — including the ones chi generates before any
	// handler runs — is problem+json. A client can then parse errors
	// unconditionally instead of sniffing the content type.
	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		apierr.Write(w, r, apierr.NotFound("No such endpoint. See GET /api/v1/openapi.json."))
	})
	// A 405 must carry Allow (RFC 9110 §15.5.6). chi computes the allowed
	// methods for its own 405 but does not hand them to a custom handler, so
	// they are recomputed here by matching the path against this route table.
	api := r
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		if allow := allowedMethods(api, r); allow != "" {
			w.Header().Set("Allow", allow)
		}
		apierr.Write(w, r, apierr.New(http.StatusMethodNotAllowed, "method-not-allowed",
			"Method not allowed", "That method is not supported on this endpoint."))
	})

	return r
}

// allowedMethods lists the methods r's path is routed for, for the Allow
// header of a 405. It matches the full URL path against the outermost router
// of the request (chi's rctx.Routes), so it gives the same answer whether the
// 405 comes from this router, from a sub-router such as /link-requests (whose
// own RoutePath is relative to it), or from a test serving this router
// directly; routes is the fallback when there is no route context.
func allowedMethods(routes chi.Routes, r *http.Request) string {
	if rctx := chi.RouteContext(r.Context()); rctx != nil && rctx.Routes != nil {
		routes = rctx.Routes
	}
	var allow []string
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if routes.Match(chi.NewRouteContext(), m, r.URL.Path) {
			allow = append(allow, m)
		}
	}
	return strings.Join(allow, ", ")
}
