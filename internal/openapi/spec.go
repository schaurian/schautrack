package openapi

import (
	"fmt"
	"sort"
	"strings"

	"schautrack/internal/service"
)

// APIVersion is the version of the /api/v1 contract itself, independent of the
// application build. It changes when the contract changes, not when the server
// is redeployed — so a client can pin against it meaningfully.
const APIVersion = "1.0.0"

// Endpoint is one (method, path) pair with the scope that guards it.
type Endpoint struct {
	Method string
	Path   string
	Scope  string // "" means: any valid token, no scope required
}

// Operations returns every operation in the document, sorted. This is the
// canonical list the route-parity test compares against the live chi router.
func (d *Document) Operations() []Endpoint {
	var out []Endpoint
	for path, item := range d.Paths {
		for method, op := range item.Operations() {
			out = append(out, Endpoint{Method: method, Path: path, Scope: op.Scope})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	return out
}

// scopeList renders the grantable scopes as a Markdown table for the API
// description, generated from service.ScopeDescriptions so the spec cannot
// list a scope the server does not honour.
func scopeList() string {
	s := "\n\n| Scope | Grants |\n| --- | --- |\n"
	for _, d := range service.ScopeDescriptions {
		s += fmt.Sprintf("| `%s` | %s |\n", d.Scope, d.Description)
	}
	return s
}

const apiDescription = `The Schautrack public API.

## Authentication

Every endpoint except ` + "`/openapi.json`" + ` and ` + "`/docs`" + ` requires a
**personal access token**, sent as a bearer token:

` + "```" + `
Authorization: Bearer stk_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
` + "```" + `

Create one under **Settings → API tokens**. The token is shown once and cannot be
retrieved again. Tokens can be scoped and given an expiry, and can be revoked at
any time.

Session cookies are **not** accepted here. Because the API never treats a cookie
as authentication, no cross-site request can carry credentials to it — which is
why there is no CSRF token to manage.

## Scopes

A token carries an explicit set of scopes. A ` + "`:write`" + ` scope implies the
matching ` + "`:read`" + `, so ` + "`entries:write`" + ` alone is enough to both read and
write entries.

Calling an endpoint without its scope returns ` + "`403`" + ` with a
` + "`required_scope`" + ` field naming what is missing.

## Errors

Errors are [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem details,
served as ` + "`application/problem+json`" + `:

` + "```json" + `
{
  "type": "https://schautrack.com/problems/validation-failed",
  "title": "Validation failed",
  "status": 422,
  "detail": "One or more macro values are out of range.",
  "instance": "/api/v1/entries",
  "invalid_params": [{ "name": "protein_g", "reason": "must be between 0 and 999" }]
}
` + "```" + `

Branch on ` + "`type`" + `, not on ` + "`detail`" + `: the type URI is stable, the prose is not.

Besides the generic types each status carries (` + "`validation-failed`" + `,
` + "`not-found`" + `, ` + "`conflict`" + ` and so on), these name a specific cause:

| Type | Status | Meaning |
| --- | --- | --- |
| ` + "`auto-calc-requires-macros`" + ` | 422 | ` + "`auto_calc_calories`" + ` needs protein, carbs and fat enabled. |
| ` + "`no-current-weight`" + ` | 409 | A weight goal starts from the latest reading, and none is logged. |
| ` + "`no-budget`" + ` | 409 | The plan has no budget to apply: no active goal, or incomplete body metrics. |
| ` + "`budget-out-of-range`" + ` | 409 | The plan's budget is outside the 1–9999 kcal a calorie goal allows; the goal's pace is too steep. |
| ` + "`link-limit`" + ` | 409 | You or the other account already has the maximum number of links. |
| ` + "`already-linked`" + ` | 409 | The accounts are linked already, or a request between them is pending. |
| ` + "`no-such-account`" + ` | 404 | No account has that email. |
| ` + "`self-link`" + ` | 422 | An account cannot link to itself. |
| ` + "`feature-disabled`" + ` | 404 | The operator turned this optional feature off (barcode lookup, AI estimates, events); see ` + "`server.features`" + ` on ` + "`GET /me`" + `. |
| ` + "`ai-daily-limit`" + ` | 429 | The account has used today's AI-estimate allowance on the server's key. |
| ` + "`ai-photo-consent-required`" + ` | 403 | The account has not agreed to send food photos and descriptions to the AI provider configured now. Record it with ` + "`PATCH /me`" + ` ` + "`ai_photo_consent: true`" + ` after asking the user. |
| ` + "`upstream-unavailable`" + ` | 502, 504 | A service this one depends on (the food database, the AI provider) failed or timed out. Retry later. |
| ` + "`body-too-large`" + ` | 413 | The request body exceeds the size limit. |
| ` + "`method-not-allowed`" + ` | 405 | The path exists but not for this method. The ` + "`Allow`" + ` header lists the methods it takes. |
| ` + "`idempotency-key-reused`" + ` | 409 | The ` + "`Idempotency-Key`" + ` was already used for a different request. Use a new key. |
| ` + "`too-many-streams`" + ` | 429 | The account already holds the maximum number of open ` + "`GET /events`" + ` streams on the server instance that answered. Close one, or retry after ` + "`Retry-After`" + ` seconds. |
| ` + "`idempotency-in-flight`" + ` | 409 | A request with this ` + "`Idempotency-Key`" + ` is still running. Retry the same key after ` + "`Retry-After`" + ` seconds. |

The ` + "`type`" + ` URIs are **stable identifiers, not endpoints**. Every instance,
self-hosted ones included, emits the same ` + "`https://schautrack.com/problems/…`" + `
URIs on purpose, so a client can recognise a problem type without knowing which
host produced it. Do not dereference them, and do not expect a self-hosted
instance to rewrite them to its own domain. This document's ` + "`servers`" + ` URL,
by contrast, *is* an endpoint, and always names the instance that served it.

## Dates and time zones

Dates are ` + "`YYYY-MM-DD`" + ` in the **account's** time zone. Omitting a date means
"today" for that account, not for the machine making the request. Timestamps are
RFC 3339 UTC; each entry also carries ` + "`local_time`" + ` rendered in the account's
zone.

## Pagination

` + "`GET /entries`" + ` and ` + "`GET /weight`" + ` are paginated by keyset. Pass the
` + "`next_cursor`" + ` from a response back as ` + "`cursor`" + ` to fetch the next
page; stop when ` + "`has_more`" + ` is false. Cursors are opaque — do not
construct them.

## Null and absent

In a ` + "`PATCH`" + ` body, a key you leave out is left unchanged. ` + "`null`" + ` clears a
field only where the schema allows ` + "`null`" + `; on any other field (` + "`timezone`" + `,
` + "`features.notes`" + `, an entry's ` + "`calories`" + `, …) it is refused with ` + "`422`" + `
naming the field, never silently ignored.

## Retrying safely

Every ` + "`PUT`" + ` here is idempotent by construction: the URL names the resource
and the body states the desired state, so repeating one changes nothing.

` + "`POST`" + ` is different. If a request to create an entry times out, you cannot
know whether it landed. Send an ` + "`Idempotency-Key`" + ` header — any string you
generate once per logical operation and reuse when retrying:

` + "```" + `
Idempotency-Key: 5f8c1e2a-meal-breakfast-2026-08-05
` + "```" + `

The first request executes and its response is stored. Any retry with the same
key replays that response, with ` + "`Idempotency-Replayed: true`" + `, instead of
logging the meal twice. Keys are remembered for 24 hours. A replay costs no
per-account rate-limit budget, since it does no work.

- Reusing a key with a *different* body returns ` + "`409`" + ` of type
  ` + "`idempotency-key-reused`" + ` rather than silently discarding the new request.
  Use a new key.
- A retry that arrives while the original is still running returns ` + "`409`" + ` of
  type ` + "`idempotency-in-flight`" + ` with ` + "`Retry-After`" + `. Retry the same key.
- A request that fails, including one whose client disconnected before it
  finished, releases its key, so the retry is a fresh attempt rather than a
  replay of the error. A request that succeeded after its client gave up is
  still stored, and the retry replays it.
- If the server stopped mid-request, the key is released after 5 minutes.

Every ` + "`POST`" + ` accepts the header: ` + "`POST /entries`" + `,
` + "`POST /todos`" + `, ` + "`POST /saved-foods`" + `,
` + "`POST /saved-foods/{id}/track`" + `, ` + "`POST /entries/{id}/save-as-food`" + `,
` + "`POST /entries/copy`" + `,
` + "`POST /link-requests`" + `, ` + "`POST /link-requests/{id}/accept`" + `,
` + "`POST /plan/goal/apply-budget`" + ` and ` + "`POST /ai/estimate`" + `. The operation
parameter lists say which, and they are not advisory: a future ` + "`POST`" + ` that
cannot honour the header will reject it with ` + "`400`" + ` instead of ignoring it.
An accepted request is therefore always a request whose retry semantics are
what you asked for.

## Rate limits

Three limits apply: one per IP address, one per token, and — on the
endpoints that cost real resources or probe other accounts — one per account. ` + "`POST /ai/estimate`" + `
and ` + "`GET /barcode/{code}`" + ` reach a paid provider and a third-party food
database respectively, so they are capped at the same rate the app's own UI
gets rather than at the API-wide ceiling; a token is not a cheaper route to
them than a browser. ` + "`POST /link-requests`" + ` is capped per account too, since
each request tells the caller whether an email has an account; that budget is
shared with the app's own link-request form, so the API is not a second one.

Exceeding any of the three returns ` + "`429`" + ` with a ` + "`Retry-After`" + `
header giving the number of seconds until the window reopens. Honour it rather
than retrying blindly.`

// CanonicalBaseURL is the URL of the Schautrack-hosted instance. It is the base
// cmd/apidocs bakes into the committed api/openapi.json and docs/api-v1.md, so
// those two artifacts describe one fixed, reviewable host instead of whatever
// machine happened to run the generator. A running server never uses it: it
// serves its own BASE_URL — see Build.
const CanonicalBaseURL = "https://schautrack.com"

// servers returns the single `servers` entry for the instance serving this
// document.
//
// There is exactly one entry, and it is this instance. A hardcoded list naming
// schautrack.com used to ship to every deployment, which meant a self-hoster's
// spec pointed clients — Swagger UI's "Try it out" above all, which sends the
// caller's `stk_…` bearer token to servers[0] — at a host they do not control.
// A long-lived token leaked that way is a durable exposure, so the server URL
// has to follow the instance.
func servers(baseURL string) []Server {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		// No BASE_URL configured. A relative server URL is resolved by the
		// client against the URL the document itself was fetched from (OpenAPI
		// 3.1 §4.8.5), which keeps an unconfigured instance pointing at itself.
		// Deriving an absolute URL from the request's Host header instead would
		// put an attacker-supplied value into the published contract, so the
		// relative form is both simpler and safer.
		return []Server{{URL: "/api/v1", Description: serverDescription}}
	}
	return []Server{{URL: base + "/api/v1", Description: serverDescription}}
}

const serverDescription = "This instance. Every deployment serves its own URL here, so tools that read this document — Swagger UI's \"Try it out\" included — send credentials only to the host the document came from."

// Build assembles the OpenAPI document.
//
// version is the running build version, surfaced so a reader can tell which
// deployment served the spec. baseURL is the public root this instance is
// reached at (config.BaseURL / the BASE_URL environment variable); it becomes
// the sole `servers` entry as <baseURL>/api/v1. An empty baseURL yields the
// relative "/api/v1", which every client resolves against this instance.
func Build(version, baseURL string) *Document {
	d := &Document{
		OpenAPI: "3.1.0",
		Info: Info{
			Title:       "Schautrack API",
			Version:     APIVersion,
			Summary:     "Read and write your Schautrack calorie, weight, todo, and food data.",
			Description: apiDescription + scopeList(),
			License:     &License{Name: "AGPL-3.0-or-later", Identifier: "AGPL-3.0-or-later"},
			Contact:     &Contact{Name: "Schautrack", URL: "https://schautrack.com"},
		},
		Servers: servers(baseURL),
		Tags: []Tag{
			{Name: "Account", Description: "Who the token belongs to and what it may do."},
			{Name: "Entries", Description: "Calorie entries and their macros."},
			{Name: "Weight", Description: "Daily weight readings."},
			{Name: "Todos", Description: "Recurring todos and their completions."},
			{Name: "Saved foods", Description: "Reusable quick-add foods."},
			{Name: "Notes", Description: "One free-text note per day."},
			{Name: "Plan", Description: "The weight-loss plan and its projections."},
			{Name: "Links", Description: "Accounts that share data with you, and the requests to link."},
			{Name: "AI", Description: "Nutrition estimation from photos."},
			{Name: "Realtime", Description: "Server-sent events that tell a client when to refetch."},
			{Name: "Meta", Description: "The API's own description."},
		},
		Components: Components{
			Schemas:         schemas(),
			SecuritySchemes: securitySchemes(),
			Responses:       sharedResponses(),
		},
		// Applied to every operation unless overridden; /openapi.json opts out
		// with an explicit empty requirement.
		Security: []SecurityRequirement{{"bearerAuth": {}}},
	}
	d.Paths = paths()
	for p, item := range parityPaths() {
		d.Paths[p] = item
	}
	applyBodyLimitResponses(d)
	applyIdempotencyReplayedHeader(d)
	applyIdempotencyConflictResponses(d)
	d.Info.Version = APIVersion
	if version != "" {
		d.Info.Description += "\n\n---\n\nServed by build `" + version + "`."
	}
	return d
}

// applyBodyLimitResponses declares 413 on every operation that accepts a
// request body.
//
// Derived rather than written per operation on purpose. decodeV1 caps every v1
// body at maxV1Body and answers 413 when it is exceeded, so the response is a
// property of "this operation takes a body" — not of any individual endpoint.
// Listing it by hand meant only the AI image upload documented it (#349), and
// a client generated from the document had no 413 branch for the other
// thirteen: an oversized payload surfaced as an unhandled status rather than
// as the size error it is.
//
// An operation that already declares its own 413 keeps it — POST /ai/estimate
// has a different limit and says so.
func applyBodyLimitResponses(d *Document) {
	for _, item := range d.Paths {
		for _, op := range item.Operations() {
			if op.RequestBody == nil || op.Responses["413"] != nil {
				continue
			}
			op.Responses["413"] = respRef("PayloadTooLarge")
		}
	}
}

// applyIdempotencyReplayedHeader declares the Idempotency-Replayed response
// header on the success responses of every operation that accepts an
// Idempotency-Key.
//
// The header is how a caller tells a replay from a fresh create — the status
// code cannot, because a replay deliberately repeats the original 201. It was
// described in prose but never declared, so it did not exist for any generated
// client (#360); code reading `response.headers["Idempotency-Replayed"]` had to
// be written by hand against documentation.
//
// Keyed off the request parameter rather than a list of paths so the two cannot
// disagree: an endpoint that starts honouring the key documents the header in
// the same commit, and one that stops loses it.
func applyIdempotencyReplayedHeader(d *Document) {
	header := Header{
		Description: "Present and `true` only on a replayed response — the request matched a stored " +
			"Idempotency-Key and nothing new was created. Absent on the first request. This is the " +
			"only way to distinguish a replay from a fresh create, since a replay repeats the " +
			"original status code.",
		Schema: boolean(""),
	}
	for _, item := range d.Paths {
		for _, op := range item.Operations() {
			if !acceptsIdempotencyKey(op) {
				continue
			}
			for code, resp := range op.Responses {
				if code < "200" || code > "299" || resp == nil {
					continue
				}
				if resp.Headers == nil {
					resp.Headers = map[string]Header{}
				}
				if _, ok := resp.Headers["Idempotency-Replayed"]; !ok {
					resp.Headers["Idempotency-Replayed"] = header
				}
			}
		}
	}
}

// applyIdempotencyConflictResponses declares 409 on every operation that
// accepts an Idempotency-Key and does not declare one already.
//
// Any such operation can answer 409 — a reused key, or a retry racing its
// original — whatever its own domain conflicts are. Written per operation, the
// one endpoint with no domain 409 (POST /ai/estimate) left it out, so a
// generated client had no branch for the response a retry most often gets.
// Derived from the parameter, like the replay header, so the two cannot drift.
func applyIdempotencyConflictResponses(d *Document) {
	for _, item := range d.Paths {
		for _, op := range item.Operations() {
			if !acceptsIdempotencyKey(op) || op.Responses["409"] != nil {
				continue
			}
			op.Responses["409"] = &Response{
				Description: "The `Idempotency-Key` was used for a different request " +
					"(`idempotency-key-reused`), or the original request is still running " +
					"(`idempotency-in-flight`, with `Retry-After`).",
				Content: problemBody(),
			}
		}
	}
}

func acceptsIdempotencyKey(op *Operation) bool {
	for _, p := range op.Parameters {
		if p.In == "header" && p.Name == "Idempotency-Key" {
			return true
		}
	}
	return false
}

func securitySchemes() map[string]*SecurityScheme {
	return map[string]*SecurityScheme{
		"bearerAuth": {
			Type:         "http",
			Scheme:       "bearer",
			BearerFormat: "stk_<43 base64url characters>",
			Description: "A personal access token from Settings → API tokens. " +
				"Send it as `Authorization: Bearer stk_…`.",
		},
	}
}

func sharedResponses() map[string]*Response {
	r := func(desc string) *Response {
		return &Response{Description: desc, Content: problemBody()}
	}
	return map[string]*Response{
		"Unauthorized":      r("No token, or the token is unknown, revoked, or expired."),
		"InsufficientScope": r("The token is valid but lacks the scope this endpoint requires. The `required_scope` field names it."),
		"NotFound":          r("No such resource, or it belongs to another account."),
		"BadRequest":        r("The request is malformed — unparseable JSON, an unknown field, or a bad query parameter."),
		"Unprocessable":     r("The request is well-formed but its values are rejected. `invalid_params` lists the offending fields."),
		"Conflict":          r("The request collides with existing state — a duplicate name, a limit already reached, or a feature not enabled — or, with an `Idempotency-Key`, the key was used for a different request (`idempotency-key-reused`) or its original is still running (`idempotency-in-flight`)."),
		"RateLimited": {
			Description: "Too many requests. The `Retry-After` header gives the number of seconds until the window reopens.",
			Content:     problemBody(),
			Headers: map[string]Header{
				"Retry-After": {Description: "Seconds to wait before retrying.", Schema: integer("")},
			},
		},
		"ServerError": r("An unexpected server-side failure."),
		"PayloadTooLarge": r("The request body exceeds the 1 MB limit. Attached to every operation " +
			"that takes a body — the cap is enforced in the decoder, not per endpoint."),
	}
}

// linkedUserParam lets a read endpoint return a linked account's data.
var linkedUserParam = Parameter{
	Name: "user", In: "query",
	Description: "Read a linked account's data instead of your own. Pass the `user_id` from " +
		"`GET /links`. Requires the `links:read` scope AND that the account shares this " +
		"category with you; otherwise 403. Shared data is read-only — no write endpoint accepts this.",
	Schema: integer(""),
}

// idempotencyParam documents the opt-in retry-safety header. It belongs on
// every endpoint that creates something; an endpoint that does not honour it
// must reject it with 400 rather than ignore it, so this list is not advisory.
var idempotencyParam = Parameter{
	Name: "Idempotency-Key", In: "header",
	Description: "Optional. A key you generate once per logical operation and reuse when retrying. " +
		"The first request executes and its response is stored; a retry with the same key replays " +
		"that response instead of creating a second record, and carries `Idempotency-Replayed: true`. " +
		"Reusing a key for a different request body is rejected with 409 `idempotency-key-reused`; " +
		"a retry while the original is still running gets 409 `idempotency-in-flight` with `Retry-After`. " +
		"Keys are remembered for 24 hours.",
	Schema: str(""),
}

func schemas() map[string]*Schema {
	macros := object("Macronutrients in grams. `null` means the macro was not recorded, which is distinct from a recorded zero.",
		map[string]*Schema{
			"protein_g": nullInt("Protein, grams."),
			"carbs_g":   nullInt("Carbohydrates, grams."),
			"fat_g":     nullInt("Fat, grams."),
			"fiber_g":   nullInt("Fibre, grams."),
			"sugar_g":   nullInt("Sugar, grams."),
		}, "protein_g", "carbs_g", "fat_g", "fiber_g", "sugar_g")

	macroInputProps := func() map[string]*Schema {
		return map[string]*Schema{
			"protein_g": withRange(nullInt("Protein, grams."), 0, 999),
			"carbs_g":   withRange(nullInt("Carbohydrates, grams."), 0, 999),
			"fat_g":     withRange(nullInt("Fat, grams."), 0, 999),
			"fiber_g":   withRange(nullInt("Fibre, grams."), 0, 999),
			"sugar_g":   withRange(nullInt("Sugar, grams."), 0, 999),
		}
	}

	entryProps := map[string]*Schema{
		"id":         integer("Server-assigned identifier."),
		"date":       dateStr("The day this entry belongs to, in the account's time zone."),
		"calories":   integer("Energy in kilocalories. May be negative to record a correction."),
		"name":       nullStr("What was eaten. Up to 120 bytes."),
		"macros":     ref("Macros"),
		"created_at": dateTime("When the entry was recorded (UTC)."),
		"local_time": str("`created_at` rendered as HH:MM in the account's time zone."),
	}

	entryInput := object("A new calorie entry. Supply `calories`, at least one macro, or both.",
		mergeProps(map[string]*Schema{
			"date":     dateStr("Defaults to today in the account's time zone."),
			"calories": withRange(integer("Energy in kilocalories."), -9999, 9999),
			"name":     str("What was eaten."),
			"restore": boolean("Set `true` when putting back an entry you deleted (Undo): `calories` is " +
				"then required and stored exactly as sent, even when the account computes calories from " +
				"macros. Omit it for a new entry."),
		}, macroInputProps()))

	entryPatch := object("Fields to change. Omit a field to leave it alone; send `null` to clear a macro or the name.",
		mergeProps(map[string]*Schema{
			"date": dateStr("Move the entry to another day."),
			"calories": withRange(integer("Energy in kilocalories. When the account computes calories from macros, "+
				"rejected with `422` if the entry has protein, carbs or fat after this update; accepted otherwise."), -9999, 9999),
			"name": nullStr("What was eaten. `null` clears it."),
		}, macroInputProps()))

	savedFoodProps := map[string]*Schema{
		"id":           integer("Server-assigned identifier."),
		"name":         str("Food name. Unique per account, case-insensitively."),
		"emoji":        nullStr("Optional emoji shown next to the name."),
		"calories":     nullInt("Energy per unit, kilocalories."),
		"macros":       ref("Macros"),
		"use_count":    integer("How many units have been tracked from this food."),
		"last_used_at": nullable(dateTime("When it was last tracked.")),
		"created_at":   dateTime("When it was created (UTC)."),
		"updated_at":   dateTime("When it was last changed (UTC)."),
	}

	// The plan's ten schemas are built separately — inline they would bury
	// everything else in this function.
	return mergeProps(map[string]*Schema{
		"Macros": macros,

		"Entry": object("A calorie entry.", entryProps,
			"id", "date", "calories", "name", "macros", "created_at", "local_time"),
		"EntryInput": entryInput,
		"EntryPatch": entryPatch,
		"EntryList": object("A page of entries.", map[string]*Schema{
			"data":        array(ref("Entry"), "The entries, newest first."),
			"has_more":    boolean("Whether another page exists."),
			"next_cursor": nullStr("Pass back as `cursor` to fetch the next page. Opaque — do not parse."),
		}, "data"),

		"EntryCopyInput": object("What to copy and where. Send exactly one of `entry_ids` and `source_date`.", map[string]*Schema{
			"entry_ids": {Type: "array", Items: integer("An entry id."),
				Description: "Ids of your own entries to copy, at most 100. Duplicates are copied once. If any id is not one of " +
					"your entries, nothing is copied and the request answers `404`."},
			"source_date": dateStr("Copy every entry of this day (at most 100)."),
			"date":        dateStr("The day the copies are logged on. Defaults to today in the account's time zone."),
		}),
		"CopiedEntries": object("The entries the copy created.", map[string]*Schema{
			"data": array(ref("Entry"), "The new entries, in the order the originals were logged."),
		}, "data"),
		"RecentFood": object("A distinct food you logged recently: one name, calorie value and set of macros.", map[string]*Schema{
			"entry_id": integer("The most recently logged entry with these values. To log the food again, copy it: " +
				"`POST /entries/copy` with `entry_ids: [entry_id]`."),
			"name":      str("The entry name."),
			"calories":  integer("Calories, kcal."),
			"macros":    ref("Macros"),
			"count":     integer("How many times it was logged in the window."),
			"last_date": dateStr("The latest day it was logged on."),
		}, "entry_id", "name", "calories", "macros", "count", "last_date"),
		"RecentFoodList": object("Recent foods, most often logged first.", map[string]*Schema{
			"data": array(ref("RecentFood"), "The foods."),
		}, "data"),

		"Weight": object("A weight reading. One per account per day.", map[string]*Schema{
			"date":       dateStr("The day this reading belongs to."),
			"weight":     number("The reading, in `unit`."),
			"body_fat":   nullable(number("Body fat as a percentage, or `null` when the day carries no measurement.")),
			"unit":       {Type: "string", Enum: []any{"kg", "lb"}, Description: "The account's weight unit. Readings are stored as entered and never converted."},
			"created_at": dateTime("When first recorded (UTC)."),
			"updated_at": dateTime("When last changed (UTC)."),
		}, "date", "weight", "body_fat", "unit", "created_at", "updated_at"),
		"WeightInput": object("A weight reading.", map[string]*Schema{
			"weight": withRange(number("The reading, in the account's unit."), 0.01, 1500),
			"body_fat": nullable(withRange(number(
				"Body fat as a percentage, rounded to one decimal. **Omit** to leave any stored "+
					"reading for that day untouched — which is what makes a weight-only scale "+
					"integration safe to retry. Send `null` to clear it. Writing a value switches "+
					"the account's body-fat field on if it was off, so the reading is visible in "+
					"the app; clearing never switches it back off."),
				0.1, service.MaxBodyFatPct)),
		}, "weight"),
		"WeightList": object("A page of weight readings, newest first.", map[string]*Schema{
			"data":        array(ref("Weight"), "The readings."),
			"has_more":    boolean("Whether another page exists."),
			"next_cursor": nullStr("Pass back as `cursor` to fetch the next page. Opaque — do not parse."),
		}, "data"),

		"Todo": object("A recurring todo.", map[string]*Schema{
			"id":          integer("Server-assigned identifier."),
			"name":        str("What to do."),
			"schedule":    ref("Schedule"),
			"time_of_day": nullStr("Optional HH:MM the todo is due at."),
			"sort_order":  integer("Display order."),
			"created_at":  dateTime("When it was created (UTC)."),
		}, "id", "name", "schedule", "time_of_day", "sort_order", "created_at"),
		"Schedule": object("When a todo recurs.", map[string]*Schema{
			"type": {Type: "string", Enum: []any{"daily", "weekdays"}, Description: "`daily` every day; `weekdays` on the listed days of the week."},
			"days": array(withRange(integer("ISO day of the week: 1 = Monday … 7 = Sunday."), 1, 7),
				"Required, and not empty, when `type` is `weekdays`; any other value is refused with 422. "+
					"Duplicates are ignored. Absent for `daily`."),
		}, "type"),
		"TodoInput": object("A new todo.", map[string]*Schema{
			"name":        {Type: "string", Description: "What to do. Up to 100 characters; a longer name is refused, not truncated.", MaxLength: intp(100)},
			"schedule":    ref("Schedule"),
			"time_of_day": nullStr("Optional HH:MM."),
		}, "name", "schedule"),
		"TodoPatch": object("Fields to change.", map[string]*Schema{
			"name":        {Type: "string", Description: "What to do. Up to 100 characters.", MaxLength: intp(100)},
			"schedule":    ref("Schedule"),
			"time_of_day": nullStr("`null` clears the time."),
		}),
		"TodoList": object("Todo definitions.", map[string]*Schema{
			"data": array(ref("Todo"), "The todos, in display order."),
		}, "data"),
		"TodoDay": object("A todo as it applies to one date.", map[string]*Schema{
			"id":           integer("The todo's identifier."),
			"name":         str("What to do."),
			"time_of_day":  nullStr("HH:MM it is due at, if set."),
			"completed":    boolean("Whether it is done on this date."),
			"streak":       integer("Consecutive scheduled days completed, ending on this date."),
			"missed_since": nullStr("The first scheduled day missed, if the streak is broken. Never a day before the todo was created (on its owner's calendar), so a todo created today has none."),
		}, "id", "name", "time_of_day", "completed", "streak", "missed_since"),
		"TodoDayList": object("Todos scheduled for a date.", map[string]*Schema{
			"data": array(ref("TodoDay"), "Timed todos first, in time order, then untimed."),
		}, "data"),
		"CompletionInput": object("The desired completion state.", map[string]*Schema{
			"completed": boolean("`true` marks it done on this date, `false` clears it. Required: a body " +
				"without it, or with `null`, is refused with 422 rather than read as `false`."),
		}, "completed"),
		"Completion": object("A todo's completion state on a date.", map[string]*Schema{
			"todo_id":   integer("The todo."),
			"date":      dateStr("The date."),
			"completed": boolean("The resulting state."),
		}, "todo_id", "date", "completed"),

		"SavedFood": object("A reusable quick-add food.", savedFoodProps,
			"id", "name", "emoji", "calories", "macros", "use_count", "last_used_at", "created_at", "updated_at"),
		"SavedFoodInput": object("A new saved food.",
			mergeProps(map[string]*Schema{
				"name": {Type: "string", Description: "Food name, up to 80 characters; a longer one is refused, " +
					"not truncated. Must be unique for the account.", MaxLength: intp(80)},
				"emoji":    {Type: "string", Description: "Optional emoji, up to 16 characters.", MaxLength: intp(16)},
				"calories": withRange(integer("Energy per unit, kilocalories."), -9999, 9999),
			}, macroInputProps()), "name"),
		"SavedFoodPatch": object("Fields to change. `null` clears a nullable field; `null` on `name` is refused with 422.",
			mergeProps(map[string]*Schema{
				"name":     {Type: "string", Description: "Food name, up to 80 characters.", MaxLength: intp(80)},
				"emoji":    {Type: []string{"string", "null"}, Description: "Up to 16 characters. `null` clears the emoji.", MaxLength: intp(16)},
				"calories": withRange(nullInt("Energy per unit."), -9999, 9999),
			}, macroInputProps())),
		"SavedFoodList": object("Saved foods, most-used first. Never partial.", map[string]*Schema{
			"data": array(ref("SavedFood"), "Every saved food on the account."),
		}, "data"),
		"TrackInput": object("How to log this food.", map[string]*Schema{
			"date":     dateStr("Defaults to today in the account's time zone."),
			"quantity": withRange(integer("How many units to log."), 1, 99),
		}),

		"Note": object("One day's free-text note.", map[string]*Schema{
			"date":       dateStr("The day."),
			"content":    str("The note. Empty when no note is set."),
			"updated_at": nullable(dateTime("When it was last written (UTC). `null` when there is no note.")),
		}, "date", "content", "updated_at"),
		"NoteInput": object("The note's full content. Writing an empty string deletes it.", map[string]*Schema{
			"content": {Type: "string", Description: "Up to 10000 characters (Unicode code points). Required: " +
				"a body without it, or with `null`, is refused with 422 — only an explicit `\"\"` deletes the note.",
				MaxLength: intp(10000)},
		}, "content"),

		"Me": object("The authenticated account, the token, and the account's enabled features.", map[string]*Schema{
			"user": object("The account this token belongs to.", map[string]*Schema{
				"id":          integer("Account identifier."),
				"email":       str("Account email."),
				"timezone":    str("IANA time zone. Determines what `today` and every bare date mean."),
				"weight_unit": {Type: "string", Enum: []any{"kg", "lb"}, Description: "The unit weight readings are stored in."},
				"daily_goal":  nullInt("Daily calorie goal, if set — the same goal the web app shows. Equals `goals.calories`; kept for older clients."),
				"language":    nullStr("UI language, if set."),
				"week_start": nullEnumStr("The first day of the week the account picked. `null` is automatic: "+
					"the client derives it from its locale.", "monday", "sunday", "saturday"),
				"goals":      describedRef("MacroGoals", "The goal per metric."),
				"goal_modes": describedRef("MacroModes", "How each goal is judged."),
				"enabled":    describedRef("MacroToggles", "Which metrics are tracked."),
				"goal_threshold": withRange(integer("How far over a goal, in percent, a day may go before "+
					"its status turns `over_threshold`."), 0, 99),
				"onboarding_completed": boolean("The welcome tour has been completed or skipped."),
				"ai":                   describedRef("AIUsage", "Today's AI-estimate allowance."),
				"today_sections": array(ref("TodaySection"), "The Today page's sections in the account's order, "+
					"every known section exactly once. A section the account never placed (one added later) "+
					"appears where the default order puts it, visible. Default order: "+todaySectionList+"."),
			}, "id", "email", "timezone", "weight_unit", "daily_goal", "language", "week_start",
				"goals", "goal_modes", "enabled", "goal_threshold", "onboarding_completed", "ai", "today_sections"),
			"token": object("The token that authenticated this request.", map[string]*Schema{
				"id":         integer("Token identifier."),
				"name":       str("The label given when it was created."),
				"prefix":     str("The token's non-secret prefix."),
				"scopes":     array(str("A granted scope."), "Everything this token may do."),
				"expires_at": nullable(dateTime("When it stops working. `null` means never.")),
			}, "id", "name", "prefix", "scopes", "expires_at"),
			"server": object("The server answering.", map[string]*Schema{
				"version": str("The running build version."),
				"today":   dateStr("Today's date in the account's time zone."),
				"features": object(
					"Which OPTIONAL endpoints this deployment actually serves. Separate from the "+
						"account-level `features` below on purpose: this is how the operator configured "+
						"the instance, that is what the user switched on, and a client needs to tell "+
						"\"you turned this off\" apart from \"this server does not offer it\". Both fields "+
						"are always present and reflect the configuration at the time of the request; "+
						"`ai_estimate` also counts the account's own AI key when the server has none.",
					map[string]*Schema{
						"barcode": boolean("`GET /barcode/{code}` will attempt a lookup. When `false` it " +
							"answers 404 `feature-disabled`. Follows the operator's setting at the time " +
							"of the request, so it can change without a server restart."),
						"ai_estimate": boolean("An AI provider is configured and usable for this account " +
							"(the server's key, or the account's own key when the server has none), so " +
							"`POST /ai/estimate` is live. When `false` it answers 404 `feature-disabled` " +
							"before reading the photo. The account's daily cap still applies on top."),
					}, "barcode", "ai_estimate"),
			}, "version", "today", "features"),
			"features": object(
				"Per-account opt-ins that change how the rest of the API behaves. "+
					"`todos`, `notes` and `body_fat` are switched through `PATCH /me` `features`; "+
					"`macros` and `auto_calc_calories` follow from `enabled` and `auto_calc_calories` there. "+
					"Every field is always present.",
				map[string]*Schema{
					"body_fat": boolean("Body-fat readings are enabled. When `false` a stored " +
						"reading is not shown in the app."),
					"todos": boolean("Todos are enabled in the app. The todo endpoints work either " +
						"way, but a todo created while this is `false` is invisible to the user."),
					"notes": boolean("Daily notes are enabled. When `false`, `GET` and `PUT " +
						"/notes/{date}` answer `409`."),
					"macros": boolean("At least one macro (protein, carbs, fat, fiber, sugar) is " +
						"enabled for this account, so macro values are shown in the app."),
					"auto_calc_calories": boolean("Calories are computed from macros. When `true`, " +
						"`POST /entries` derives `calories` from protein, carbs and fat when it was given any " +
						"(unless `restore` is `true`), and `PATCH /entries/{id}` rejects `calories` with a `422` " +
						"on an entry that has protein, carbs or fat after the update."),
				}, "body_fat", "todos", "notes", "macros", "auto_calc_calories"),
		}, "user", "token", "server", "features"),

		"TodaySection": object("One section of the Today page.", map[string]*Schema{
			"id":      enumStr("The section.", service.DefaultTodaySections...),
			"visible": boolean("Whether Today shows it. Always `true` for `entries`."),
		}, "id", "visible"),

		"Link": object("A linked account, from your point of view.", map[string]*Schema{
			"user_id": integer("Pass this as the `user` query parameter on a read endpoint."),
			"email":   str("The linked account's email."),
			"label":   nullStr("The name you gave this link, if any."),
			// Both maps are written out by hand rather than generated from
			// service.ShareCategories, so a new category has to be added in
			// BOTH places here as well as in the Go constant.
			// TestDecodeShareFlagsIsTotal fails if these drift apart.
			"shares_with_me": object("What this account shares WITH you — the only categories `?user=` will serve.", map[string]*Schema{
				"nutrition":  boolean("Calorie entries and macros."),
				"weight":     boolean("Weight readings."),
				"todos":      boolean("Todos and completions."),
				"notes":      boolean("Daily notes."),
				"savedfoods": boolean("Quick-add items, readable via `GET /saved-foods?user=`."),
			}, "nutrition", "weight", "todos", "notes", "savedfoods"),
			"shares_to_them": object("What you share back with them.", map[string]*Schema{
				"nutrition":  boolean("Calorie entries and macros."),
				"weight":     boolean("Weight readings."),
				"todos":      boolean("Todos and completions."),
				"notes":      boolean("Daily notes."),
				"savedfoods": boolean("Quick-add items, readable via `GET /saved-foods?user=`."),
			}, "nutrition", "weight", "todos", "notes", "savedfoods"),
			"timezone": str("Their IANA time zone. Their timestamps are rendered in it, not yours."),
			"macros_enabled": object("Which macros this account tracks. Only those come with its shared entries "+
				"(`GET /entries?user=`: the others are `null`) and day totals (`GET /days?user=`); show the rest as not shared.", map[string]*Schema{
				"protein": boolean("Tracks protein."),
				"carbs":   boolean("Tracks carbs."),
				"fat":     boolean("Tracks fat."),
				"fiber":   boolean("Tracks fiber."),
				"sugar":   boolean("Tracks sugar."),
			}, "protein", "carbs", "fat", "fiber", "sugar"),
		}, "user_id", "email", "label", "shares_with_me", "shares_to_them", "timezone", "macros_enabled"),
		"LinkList": object("Accounts linked to yours, the requests waiting for an answer, and the free slots.", map[string]*Schema{
			"data":            array(ref("Link"), "The linked accounts."),
			"pending":         describedRef("PendingLinks", "Link requests waiting for an answer."),
			"max_links":       integer("How many links an account may have."),
			"available_slots": integer("How many more links this account may make: `max_links` minus the accepted links."),
		}, "data", "pending", "max_links", "available_slots"),

		"SettingsPatch": object("Account settings to change. Omit a field to leave it alone.", map[string]*Schema{
			"daily_goal":  withRange(nullInt("Daily calorie goal, the same one the web app edits. `null` clears it."), 1, 9999),
			"timezone":    str("IANA time zone name, e.g. `Europe/Berlin`. Decides what every bare date means."),
			"weight_unit": {Type: "string", Enum: []any{"kg", "lb"}, Description: "Display unit. Changing it does NOT convert stored readings — they are kept as entered."},
			"language":    nullStr("UI language: one of en, de, es, fr, it, nl, pl, pt. `null` restores automatic."),
			"week_start": nullEnumStr("First day of the week: `monday`, `sunday` or `saturday`. `null` restores "+
				"automatic (the client's locale decides).", "monday", "sunday", "saturday"),
			"goals":      describedRef("MacroGoalsPatch", "Goals to change; merged into the stored ones."),
			"goal_modes": describedRef("MacroModesPatch", "Modes to change; merged into the stored ones."),
			"enabled":    describedRef("MacroTogglesPatch", "Metrics to switch on or off; merged into the stored ones."),
			"goal_threshold": withRange(integer("Percent over a goal before a day turns `over_threshold`. "+
				"Out of range is rejected with `422`, not clamped."), 0, 99),
			"auto_calc_calories": boolean("Compute calories from protein, carbs and fat. `true` needs all three " +
				"enabled after this patch, else `422` `auto-calc-requires-macros`."),
			"features":             describedRef("FeaturesPatch", "Opt-ins to switch."),
			"onboarding_completed": boolean("Mark the welcome tour done. Only `true` is accepted."),
			"ai_photo_consent": boolean("`true` records consent to send food photos to the AI provider configured now " +
				"(`422` when there is none); `false` withdraws it. `POST /ai/estimate` refuses photos and descriptions without it."),
			"today_sections": {
				Type: []string{"array", "null"}, Items: ref("TodaySection"), MaxItems: intp(len(service.DefaultTodaySections)),
				Description: "The Today page's order and visibility. Each section at most once; a section left out " +
					"keeps its default place. `entries` cannot be hidden (`422`). The `visible` of `todos` and " +
					"`notes` IS `features.todos` / `features.notes`: it is written there, and a body that sets both " +
					"must agree (`422`). `null` restores the default order and shows every section except todos and " +
					"notes, whose switches it leaves alone.",
			},
		}),

		"EstimateInput": object("A food photo, or a description of the meal in words, to estimate. "+
			"Send `image` (with `context` as an optional hint), or `context` alone. A request with neither is a 400.", map[string]*Schema{
			"image": str("The photo as a `data:image/...;base64,...` URI. Maximum 10 MB. Omit it to estimate from `context` alone."),
			"context": {Type: "string", Description: "With `image`: an optional hint, e.g. \"a large bowl\", up to 200 characters. " +
				"Without `image`: the meal itself, e.g. \"two eggs, a slice of rye bread with butter, black coffee\", " +
				"1 to 1000 characters after trimming. Either way the text is sent to the AI provider.", MaxLength: intp(1000)},
		}),
		"Estimate": {
			Type:        "object",
			Description: "The model's nutrition estimate. Shape follows the app's AI response.",
			Properties: map[string]*Schema{
				"calories":   integer("Total kcal. For a description, the sum of `items[].calories`."),
				"food":       str("A short name for the food or meal."),
				"confidence": str("`high`, `medium` or `low`."),
				"macros":     {Type: "object", Description: "Total grams of each macro the account tracks (whole numbers); `null` when it tracks none.", AdditionalProperties: true},
				"items": array(object("One food of a described meal.", map[string]*Schema{
					"name":     str("The food, in the description's language."),
					"grams":    integer("The model's weight for it, in grams."),
					"calories": integer("kcal for those grams."),
					"macros":   {Type: "object", Description: "Grams of each tracked macro for those grams, to one decimal. Scale by grams to rescale the item.", AdditionalProperties: true},
				}), "Present only on an estimate from a description (no `image`): the meal split into foods, which the totals add up to. "+
					"Empty when the model gave no breakdown."),
			},
			AdditionalProperties: true,
		},
		"BarcodeProduct": {
			Type: "object",
			Description: "The product as resolved from OpenFoodFacts, or a not-found result. Energy is in kcal; " +
				"a product labelled only in kJ is converted. The data is Open Food Facts' (ODbL): show " +
				"`source` with a link to `sourceUrl` wherever you display it.",
			Properties: map[string]*Schema{
				"source":    str("Always `openfoodfacts`."),
				"sourceUrl": str("The product's page on Open Food Facts."),
			},
			AdditionalProperties: true,
		},

		"Problem": object("An RFC 9457 problem details object.", map[string]*Schema{
			"type":     str("Stable URI identifying the problem type. Branch on this."),
			"title":    str("Short, human-readable summary of the problem type."),
			"status":   integer("The HTTP status code."),
			"detail":   str("Human-readable explanation specific to this occurrence."),
			"instance": str("The request path that produced it."),
			"invalid_params": array(object("A rejected field.", map[string]*Schema{
				"name":   str("The field's name."),
				"reason": str("Why it was rejected."),
			}, "name", "reason"), "Present on validation failures."),
			"required_scope": str("Present on 403s: the scope the token is missing."),
		}, "type", "title", "status"),
	}, planSchemas(), paritySchemas())
}

// planSchemas describes GET /plan: one component per Go type behind
// service.PlanResponse.
//
// Named components rather than one free-form blob, which is what this was until
// it turned out that "additionalProperties: true" also means "Document.Validate
// checks nothing". /plan carries the largest payload in the API and the one that
// changes most often, and it had silently gained three undocumented fields.
// Writing the shape down is what puts it under the same drift check as every
// other response (internal/handler.TestPlanMatchesSchema); the docs and the
// generated clients getting real types instead of Record<string, unknown> are
// the bonus.
//
// Sub-objects are separate components rather than inline ones so the reference
// page renders a field table for each — an inline object renders as the word
// "object" and nothing else.
//
// Weight-valued fields are in the account's unit throughout, and the payload
// says which unit that is in its top-level `unit`. Nothing here is named after
// a unit: four fields used to be (minKg, maxKg, rateKgPerWeek, slopeKgPerWeek)
// while service.ConvertPlanResponseToDisplayUnit converted them like every
// other weight, so a pound account was served pounds in a field called `minKg`
// — a silent 2.2x for any client that believed the name.
// schaurian/schautrack#361 renamed them and added `unit`.
func planSchemas() map[string]*Schema {
	// Appended to every weight-valued description. It names the field that
	// resolves the unit rather than saying "the account's unit", because a
	// client holding the payload can act on the former and not the latter.
	const inUnit = " In the unit given by the plan's `unit` field."

	return map[string]*Schema{
		"Plan": object("The weight-loss plan: body metrics, active goal, computed budget, "+
			"projected curve, and trend analysis. Every field is always present; those that depend "+
			"on data the account has not supplied are `null`. Every weight-valued field is in the "+
			"unit named by `unit` — read it rather than assuming kilograms.",
			map[string]*Schema{
				"unit": enumStr("The unit every weight-valued field in this payload is in: `kg` or `lb`. "+
					"The plan is computed in kilograms and converted once, on the way out, to the account's "+
					"configured unit; this field records which one that was, so the numbers can be read "+
					"without a second call to `/me`.", "kg", "lb"),
				"metrics":       describedRef("PlanMetrics", "The body metrics the plan is computed from."),
				"currentWeight": nullable(number("The most recent weight reading. `null` when none is logged." + inUnit)),
				"bmi":           nullable(number("Body mass index. `null` without both a height and a weight.")),
				"bmiCategory":   nullEnumStr("The band `bmi` falls in: `underweight`, `normal`, `overweight` or `obese`.", "underweight", "normal", "overweight", "obese"),
				"composition":   nullableRef("BodyComposition", "Derived from the most recent body-fat reading. `null` when none was recorded."),
				"healthyRange":  nullableRef("HealthyRange", "The healthy weight range for the account's height. `null` without a height and a weight."),
				"goal":          nullableRef("WeightGoal", "The active weight goal. `null` when none is set."),
				"computed":      nullableRef("PlanComputed", "The budget and projection. `null` unless the body metrics are complete AND an active goal has a usable pace."),
				"trend":         nullableRef("PlanTrend", "Observed progress. `null` when no goal is set; present but flagged `insufficient_data` when there are too few readings."),
				"currentCalorieGoal": nullInt("The account's daily calorie target as it stands now, which need not equal " +
					"`computed.budgetKcal` — the recommendation is only applied when the user accepts it."),
				"series":     array(ref("SeriesPoint"), "Logged weight readings from the last 180 days, oldest first."),
				"warnings":   array(ref("PlanWarning"), "Safety notes about this plan. Empty when there is nothing to flag."),
				"disclaimer": str("Fixed text to show alongside the numbers. The plan is an estimate, not medical advice."),
			},
			"unit", "metrics", "currentWeight", "bmi", "bmiCategory", "composition", "healthyRange", "goal",
			"computed", "trend", "currentCalorieGoal", "series", "warnings", "disclaimer"),

		"PlanMetrics": object("The body metrics the plan is computed from. Each is `null` until the account supplies it; set them with `PUT /plan/metrics`.",
			map[string]*Schema{
				"heightCm":      nullable(number("Height in centimetres. Never converted — this is not a weight.")),
				"birthYear":     nullInt("Year of birth; age is derived from it."),
				"sex":           nullEnumStr("`male`, `female` or `other`. Used by the Mifflin–St Jeor formula and the calorie floor.", "male", "female", "other"),
				"activityLevel": nullEnumStr("`sedentary`, `light`, `moderate`, `active` or `very_active`. Decides the multiplier applied to BMR to reach TDEE.", "sedentary", "light", "moderate", "active", "very_active"),
				"complete":      boolean("Whether all four are set. `computed` stays `null` while this is `false`."),
			}, "heightCm", "birthYear", "sex", "activityLevel", "complete"),

		"BodyComposition": object("Body composition derived from the most recent body-fat reading. That reading can be "+
			"older than the current weight — body composition is measured less often — so `date` says when it was taken.",
			map[string]*Schema{
				"date":       dateStr("The day the body-fat reading was recorded."),
				"bodyFatPct": number("Body fat as a percentage of total mass. A percentage, so never unit-converted."),
				"leanMass":   number("Fat-free mass at that reading." + inUnit),
				"fatMass":    number("Fat mass at that reading." + inUnit),
				"category":   nullEnumStr("The band `bodyFatPct` falls in for this sex: `essential`, `athletic`, `fitness`, `average` or `obese`. `null` when the sex is unknown — the bands genuinely differ by sex, so no label is given rather than a wrong one.", "essential", "athletic", "fitness", "average", "obese"),
				"ageDays":    integer("Whole days between `date` and today. Negative is possible and means fresh: `date` is the account's local date while today is the server's, so a few hours of timezone skew can put the reading marginally ahead."),
				"stale":      boolean("Whether the reading is too old to choose the BMR formula (older than 90 days). A stale reading is still reported — it is the account's most recent measurement — but `computed.bmrFormula` falls back to `mifflin_st_jeor` instead of `katch_mcardle`."),
			}, "date", "bodyFatPct", "leanMass", "fatMass", "category", "ageDays", "stale"),

		"HealthyRange": object("The weight range corresponding to a BMI of 18.5 to 24.9 at the account's height.",
			map[string]*Schema{
				"min": number("Lower bound." + inUnit),
				"max": number("Upper bound." + inUnit),
			}, "min", "max"),

		"WeightGoal": object("The active weight goal, echoed in the account's unit. Set it with `PUT /plan/goal` "+
			"(scope `plan:write`).",
			map[string]*Schema{
				"id":            integer("Goal identifier."),
				"user_id":       integer("The account that owns it."),
				"start_weight":  number("Weight when the goal was set." + inUnit),
				"start_date":    dateStr("The day the goal was set."),
				"target_weight": number("The target." + inUnit),
				"pace_mode":     enumStr("`rate` sets a weekly pace directly; `date` derives one from `target_date`.", "rate", "date"),
				"rate_per_week": number("The requested pace per week. Present when `pace_mode` is `rate`." + inUnit +
					" Renamed from `rate_kg_per_week`, which was not necessarily kilograms: the goal is stored and " +
					"echoed in the account's own unit. `PUT /plan/goal` still accepts the old key on input so existing " +
					"clients keep working."),
				"target_date":    dateStr("The requested finish date. Present when `pace_mode` is `date`."),
				"activity_level": enumStr("The activity level recorded with the goal: `sedentary`, `light`, `moderate`, `active` or `very_active`.", "sedentary", "light", "moderate", "active", "very_active"),
				"status":         enumStr("`active`, `achieved` or `abandoned` — always `active` here, since this endpoint only returns the active goal.", "active", "achieved", "abandoned"),
				"achieved_at":    dateTime("When the goal was met (UTC). Absent while it is active."),
				"created_at":     dateTime("When the goal was created (UTC)."),
				"updated_at":     dateTime("When it was last changed (UTC)."),
			}, "id", "user_id", "start_weight", "start_date", "target_weight", "pace_mode", "status", "created_at", "updated_at"),

		"PlanComputed": object("The energy budget and the projection it produces.",
			map[string]*Schema{
				"bmr":           number("Basal metabolic rate, kcal/day, per `bmrFormula`."),
				"tdee":          number("Total daily energy expenditure: BMR times the activity factor, kcal/day."),
				"budgetKcal":    integer("The recommended daily intake, kcal."),
				"budgetClamped": boolean("Whether the budget was raised to the safe floor for this sex. The matching `budget_clamped` warning is also emitted."),
				"ratePerWeek":   number("The goal's pace per week." + inUnit),
				"etaWeeks":      number("Weeks to the target at that pace."),
				"etaDate":       nullable(dateStr("The date `etaWeeks` lands on. `null` when the ETA is not a finite number.")),
				"planCurve": array(ref("CurvePoint"), "Projected weight week by week. It decelerates: BMR is recomputed at each "+
					"simulated weight, so the deficit shrinks as the weight does. Stops at the target, at a plateau, or after 160 weeks."),
				"bmrFormula": enumStr("Which estimator produced `bmr`: `katch_mcardle` when a body-fat reading was available (it works off lean mass, the more accurate basis), `mifflin_st_jeor` otherwise.",
					"mifflin_st_jeor", "katch_mcardle"),
			}, "bmr", "tdee", "budgetKcal", "budgetClamped", "ratePerWeek", "etaWeeks", "etaDate", "planCurve", "bmrFormula"),

		"CurvePoint": object("One week of the projected curve.", map[string]*Schema{
			"week":   integer("Weeks from now. Week 0 is the starting weight."),
			"weight": number("Projected weight that week." + inUnit),
		}, "week", "weight"),

		"PlanTrend": object("Observed progress: a least-squares fit over the readings from the last 30 days. "+
			"Independent of the body metrics, so it works even when `computed` is `null`.",
			map[string]*Schema{
				"slopePerWeek":   number("Fitted change per week, negative when losing." + inUnit),
				"hasData":        boolean("Whether there were enough readings — two, at least a week apart — to fit a line."),
				"projectedWeeks": number("Weeks to the target at the observed rate. `-1` when it cannot be projected."),
				"projectedDate":  nullable(dateStr("The date `projectedWeeks` lands on. `null` when it cannot be projected.")),
				"status": enumStr("Progress against the plan's pace: `ahead` from 110%, `on_track` from 85%, `behind` below that. "+
					"`stalled` when the fitted change is under 0.05 per week, `wrong_direction` when it moves away from the target, "+
					"`insufficient_data` when `hasData` is false.",
					"insufficient_data", "stalled", "wrong_direction", "behind", "on_track", "ahead"),
			}, "slopePerWeek", "hasData", "projectedWeeks", "projectedDate", "status"),

		"SeriesPoint": object("One logged weight reading, as charted.", map[string]*Schema{
			"date":    dateStr("The day of the reading."),
			"weight":  number("The reading." + inUnit),
			"bodyFat": number("Body fat percentage recorded with it. Absent when the scale reported weight only."),
		}, "date", "weight"),

		"PlanWarning": object("A safety note about the plan. Branch on `code`; `message` is English prose that can change.",
			map[string]*Schema{
				"code": enumStr("What is being flagged: `budget_clamped` (the budget was raised to the safe floor), "+
					"`aggressive_rate` (the pace exceeds 1% of body weight per week), `target_underweight` or `target_obese` "+
					"(the target weight falls in that BMI band).",
					"budget_clamped", "aggressive_rate", "target_underweight", "target_obese"),
				"message": str("Human-readable explanation, in English."),
			}, "code", "message"),
	}
}

// mergeProps combines maps of named schemas — properties, or the components
// map itself. Later maps win on key collision.
func mergeProps(maps ...map[string]*Schema) map[string]*Schema {
	out := map[string]*Schema{}
	for _, m := range maps {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

func intp(n int) *int { return &n }

// respRef points at a shared response in components.
func respRef(name string) *Response {
	// OpenAPI allows $ref for responses, but modelling that would mean a
	// Response union type used in exactly one place. Copying the shared
	// definition keeps the struct simple and the output self-contained, which
	// matters more for a document people read than DRY does.
	return sharedResponses()[name]
}

// errs builds the error responses an operation can return, always including
// the ones every authenticated endpoint shares.
func errs(extra map[string]*Response) map[string]*Response {
	out := map[string]*Response{
		"401": respRef("Unauthorized"),
		"403": respRef("InsufficientScope"),
		"429": respRef("RateLimited"),
		"500": respRef("ServerError"),
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

// ok200 is a plain successful JSON response.
func ok200(desc string, s *Schema) *Response {
	return &Response{Description: desc, Content: jsonBody(s)}
}

// created201 is a creation response with a Location header.
func created201(desc string, s *Schema, location string) *Response {
	return &Response{
		Description: desc,
		Content:     jsonBody(s),
		Headers: map[string]Header{
			"Location": {Description: location, Schema: str("")},
		},
	}
}

var noContent204 = &Response{Description: "Deleted. No body."}

func paths() map[string]*PathItem {
	dateParam := Parameter{
		Name: "date", In: "path", Required: true,
		Description: "A calendar date in the account's time zone.",
		Schema:      dateStr(""),
	}
	idParam := Parameter{
		Name: "id", In: "path", Required: true,
		Description: "The resource's identifier.",
		Schema:      integer(""),
	}
	limitParam := Parameter{
		Name: "limit", In: "query",
		Description: "Maximum results to return. Values above 200 are clamped to 200.",
		Schema:      withRange(&Schema{Type: "integer", Default: 50}, 1, 200),
	}

	return map[string]*PathItem{
		"/openapi.json": {Get: &Operation{
			OperationID: "getOpenAPI",
			Summary:     "This document",
			Description: "Returns this OpenAPI description. Needs no token.",
			Tags:        []string{"Meta"},
			Security:    []SecurityRequirement{{}},
			Responses: map[string]*Response{
				"200": ok200("The OpenAPI 3.1 document.", &Schema{Type: "object", AdditionalProperties: true}),
			},
		}},

		"/docs": {Get: &Operation{
			OperationID: "getDocs",
			Summary:     "This document, rendered for humans",
			Description: "The same description as `/openapi.json`, rendered as a self-contained HTML " +
				"reference page. Needs no token.",
			Tags:     []string{"Meta"},
			Security: []SecurityRequirement{{}},
			Responses: map[string]*Response{
				"200": {
					Description: "The API reference page.",
					Content:     map[string]MediaType{"text/html": {Schema: str("")}},
				},
			},
		}},

		"/me": {
			Get: &Operation{
				OperationID: "getMe",
				Summary:     "The authenticated account and token",
				Description: "Requires a valid token but no particular scope — this is how a client discovers " +
					"which scopes it holds and, via `features`, which optional features the account has on.",
				Tags:      []string{"Account"},
				Responses: merge(map[string]*Response{"200": ok200("The account, the token, the server, and the account's enabled features.", ref("Me"))}, errs(nil)),
			},
			Patch: &Operation{
				OperationID: "updateMe",
				Summary:     "Change account settings",
				Description: "Goals, their modes and toggles, the threshold, the feature opt-ins, the time zone, " +
					"the unit and the language. Each object is merged into what is stored: an absent key is left " +
					"alone. Authentication settings (password, 2FA, passkeys, email) are deliberately NOT — those are " +
					"step-up gated in the app, and step-up is meaningless for a bearer token, so allowing them " +
					"would turn one leaked token into account takeover.",
				Tags:        []string{"Account"},
				Scope:       service.ScopeSettingsWrite,
				Security:    []SecurityRequirement{{"bearerAuth": {service.ScopeSettingsWrite}}},
				RequestBody: &RequestBody{Required: true, Content: jsonBody(ref("SettingsPatch"))},
				Responses: merge(map[string]*Response{
					"200": ok200("The updated account.", ref("Me")),
					"400": respRef("BadRequest"), "422": respRef("Unprocessable"),
				}, errs(nil)),
			},
		},

		"/entries": {
			Get: &Operation{
				OperationID: "listEntries",
				Summary:     "List calorie entries",
				Description: "Newest first. Filter by a single `date`, or by a `from`/`to` range — not both. Paginated by keyset.",
				Tags:        []string{"Entries"},
				Scope:       service.ScopeEntriesRead,
				Security:    []SecurityRequirement{{"bearerAuth": {service.ScopeEntriesRead}}},
				Parameters: []Parameter{
					{Name: "date", In: "query", Description: "Return entries for this single day.", Schema: dateStr("")},
					{Name: "from", In: "query", Description: "Start of an inclusive date range.", Schema: dateStr("")},
					{Name: "to", In: "query", Description: "End of an inclusive date range.", Schema: dateStr("")},
					limitParam,
					{Name: "cursor", In: "query", Description: "The `next_cursor` from a previous response.", Schema: str("")},
					linkedUserParam,
				},
				Responses: merge(map[string]*Response{
					"200": ok200("A page of entries.", ref("EntryList")),
					"400": respRef("BadRequest"),
					"422": respRef("Unprocessable"),
				}, errs(nil)),
			},
			Post: &Operation{
				OperationID: "createEntry",
				Summary:     "Create a calorie entry",
				Description: "Needs `calories`, at least one macro, or both. When the account computes calories from macros " +
					"and the body has protein, carbs or fat, a supplied `calories` is replaced by the computed value — " +
					"unless `restore` is `true`, which Undo sends to put a deleted entry back with its stored calories.",
				Tags:        []string{"Entries"},
				Scope:       service.ScopeEntriesWrite,
				Security:    []SecurityRequirement{{"bearerAuth": {service.ScopeEntriesWrite}}},
				Parameters:  []Parameter{idempotencyParam},
				RequestBody: &RequestBody{Required: true, Content: jsonBody(ref("EntryInput"))},
				Responses: merge(map[string]*Response{
					"201": created201("The created entry.", ref("Entry"), "URL of the created entry."),
					"400": respRef("BadRequest"),
					"409": respRef("Conflict"),
					"422": respRef("Unprocessable"),
				}, errs(nil)),
			},
		},
		"/entries/copy": {Post: &Operation{
			OperationID: "copyEntries", Summary: "Copy entries to a day",
			Description: "Copies some of your own entries (`entry_ids`), or every entry of one day (`source_date`), " +
				"to `date` (today by default), in one transaction: either every copy is made or none is. " +
				"Each copy keeps the name, calories and all five macros and is logged now. Calories follow the rules of a " +
				"new entry: when the account computes calories from macros and the entry has protein, carbs or fat, " +
				"the computed value replaces the stored one. Only your own entries can be copied — a linked " +
				"account's entry id answers `404`.",
			Tags: []string{"Entries"}, Scope: service.ScopeEntriesWrite,
			Security:    []SecurityRequirement{{"bearerAuth": {service.ScopeEntriesWrite}}},
			Parameters:  []Parameter{idempotencyParam},
			RequestBody: &RequestBody{Required: true, Content: jsonBody(ref("EntryCopyInput"))},
			Responses: merge(map[string]*Response{
				"201": {Description: "The created entries.", Content: jsonBody(ref("CopiedEntries"))},
				"400": respRef("BadRequest"), "404": respRef("NotFound"),
				"409": respRef("Conflict"), "422": respRef("Unprocessable"),
			}, errs(nil)),
		}},
		"/entries/recent": {Get: &Operation{
			OperationID: "listRecentFoods", Summary: "Recently logged foods",
			Description: "Your distinct named entries of the last 30 days (today included), de-duplicated by name, " +
				"calories and macros, most often logged first and, among equals, most recently logged first. " +
				"Entries without a name are left out. Your own account only.",
			Tags: []string{"Entries"}, Scope: service.ScopeEntriesRead,
			Security: []SecurityRequirement{{"bearerAuth": {service.ScopeEntriesRead}}},
			Parameters: []Parameter{
				{Name: "limit", In: "query", Description: "How many foods to return. Default 20.", Schema: withRange(integer(""), 1, 50)},
			},
			Responses: merge(map[string]*Response{
				"200": ok200("The foods.", ref("RecentFoodList")),
				"422": respRef("Unprocessable"),
			}, errs(nil)),
		}},
		"/entries/{id}": {
			Get: &Operation{
				OperationID: "getEntry", Summary: "Fetch one calorie entry",
				Description: "Pass the same `user` you listed with: an id from `GET /entries?user=42` " +
					"belongs to account 42, so fetching it needs `?user=42` too. Without it the lookup " +
					"is scoped to your own account and returns 404.",
				Tags: []string{"Entries"}, Scope: service.ScopeEntriesRead,
				Security:   []SecurityRequirement{{"bearerAuth": {service.ScopeEntriesRead}}},
				Parameters: []Parameter{idParam, linkedUserParam},
				Responses: merge(map[string]*Response{
					"200": ok200("The entry.", ref("Entry")),
					"400": respRef("BadRequest"), "404": respRef("NotFound"),
				}, errs(nil)),
			},
			Patch: &Operation{
				OperationID: "updateEntry", Summary: "Change a calorie entry",
				Description: "Only the fields present in the body are changed. Send `null` to clear the name or a macro. " +
					"When the account computes calories from macros, they are recomputed only when the update changes " +
					"protein, carbs or fat; any other change keeps the stored calories.",
				Tags: []string{"Entries"}, Scope: service.ScopeEntriesWrite,
				Security:    []SecurityRequirement{{"bearerAuth": {service.ScopeEntriesWrite}}},
				Parameters:  []Parameter{idParam},
				RequestBody: &RequestBody{Required: true, Content: jsonBody(ref("EntryPatch"))},
				Responses: merge(map[string]*Response{
					"200": ok200("The updated entry.", ref("Entry")),
					"400": respRef("BadRequest"), "404": respRef("NotFound"),
					"422": respRef("Unprocessable"),
				}, errs(nil)),
			},
			Delete: &Operation{
				OperationID: "deleteEntry", Summary: "Delete a calorie entry",
				Tags: []string{"Entries"}, Scope: service.ScopeEntriesWrite,
				Security:   []SecurityRequirement{{"bearerAuth": {service.ScopeEntriesWrite}}},
				Parameters: []Parameter{idParam},
				Responses: merge(map[string]*Response{
					"204": noContent204, "400": respRef("BadRequest"), "404": respRef("NotFound"),
				}, errs(nil)),
			},
		},

		"/weight": {Get: &Operation{
			OperationID: "listWeight", Summary: "List weight readings",
			Description: "Newest first, optionally bounded by `from`/`to`.",
			Tags:        []string{"Weight"}, Scope: service.ScopeWeightRead,
			Security: []SecurityRequirement{{"bearerAuth": {service.ScopeWeightRead}}},
			Parameters: []Parameter{
				{Name: "from", In: "query", Description: "Start of an inclusive date range.", Schema: dateStr("")},
				{Name: "to", In: "query", Description: "End of an inclusive date range.", Schema: dateStr("")},
				limitParam,
				{Name: "cursor", In: "query", Description: "The `next_cursor` from a previous response.", Schema: str("")},
				linkedUserParam,
			},
			Responses: merge(map[string]*Response{
				"200": ok200("The readings.", ref("WeightList")),
				"400": respRef("BadRequest"), "422": respRef("Unprocessable"),
			}, errs(nil)),
		}},
		"/weight/{date}": {
			Get: &Operation{
				OperationID: "getWeight", Summary: "Fetch one day's weight",
				Description: "Pass the same `user` you listed with — a date from `GET /weight?user=42` " +
					"is a reading on account 42, and without `?user=42` this looks in your own " +
					"readings and returns 404. `unit` is always the unit of whoever the reading " +
					"belongs to; readings are never converted.",
				Tags: []string{"Weight"}, Scope: service.ScopeWeightRead,
				Security:   []SecurityRequirement{{"bearerAuth": {service.ScopeWeightRead}}},
				Parameters: []Parameter{dateParam, linkedUserParam},
				Responses: merge(map[string]*Response{
					"200": ok200("The reading.", ref("Weight")),
					"400": respRef("BadRequest"), "404": respRef("NotFound"),
				}, errs(nil)),
			},
			Put: &Operation{
				OperationID: "putWeight", Summary: "Record a day's weight",
				Description: "Idempotent: repeating the same request is harmless, which makes it safe for a scale integration to retry. Returns 201 the first time a date is written and 200 thereafter. " +
					"`body_fat` is three-state: omit it and any stored reading for that day is left alone, send `null` to clear it, send a number to record it.",
				Tags: []string{"Weight"}, Scope: service.ScopeWeightWrite,
				Security:    []SecurityRequirement{{"bearerAuth": {service.ScopeWeightWrite}}},
				Parameters:  []Parameter{dateParam},
				RequestBody: &RequestBody{Required: true, Content: jsonBody(ref("WeightInput"))},
				Responses: merge(map[string]*Response{
					"200": ok200("The reading was replaced.", ref("Weight")),
					"201": created201("The reading was created.", ref("Weight"), "URL of the reading."),
					"400": respRef("BadRequest"), "422": respRef("Unprocessable"),
				}, errs(nil)),
			},
			Delete: &Operation{
				OperationID: "deleteWeight", Summary: "Delete a day's weight",
				Tags: []string{"Weight"}, Scope: service.ScopeWeightWrite,
				Security:   []SecurityRequirement{{"bearerAuth": {service.ScopeWeightWrite}}},
				Parameters: []Parameter{dateParam},
				Responses: merge(map[string]*Response{
					"204": noContent204, "400": respRef("BadRequest"), "404": respRef("NotFound"),
				}, errs(nil)),
			},
		},

		"/todos": {
			Get: &Operation{
				OperationID: "listTodos", Summary: "List todo definitions",
				Description: "The recurring todos themselves. For what is due on a given day, use `/todos/day/{date}`. " +
					"Accepts `user` under the same `todos` share category as that endpoint.",
				Tags: []string{"Todos"}, Scope: service.ScopeTodosRead,
				Security:   []SecurityRequirement{{"bearerAuth": {service.ScopeTodosRead}}},
				Parameters: []Parameter{linkedUserParam},
				Responses: merge(map[string]*Response{
					"200": ok200("The todos.", ref("TodoList")),
					"400": respRef("BadRequest"),
				}, errs(nil)),
			},
			Post: &Operation{
				OperationID: "createTodo", Summary: "Create a todo",
				Tags: []string{"Todos"}, Scope: service.ScopeTodosWrite,
				Security:    []SecurityRequirement{{"bearerAuth": {service.ScopeTodosWrite}}},
				Parameters:  []Parameter{idempotencyParam},
				RequestBody: &RequestBody{Required: true, Content: jsonBody(ref("TodoInput"))},
				Responses: merge(map[string]*Response{
					"201": created201("The created todo.", ref("Todo"), "URL of the created todo."),
					"400": respRef("BadRequest"), "409": respRef("Conflict"),
					"422": respRef("Unprocessable"),
				}, errs(nil)),
			},
		},
		"/todos/day/{date}": {Get: &Operation{
			OperationID: "listTodosForDay", Summary: "Todos due on a date",
			Description: "The todos actually scheduled for that date, with completion, streak, and missed-since. Timed todos come first in time order. " +
				"A todo appears from the day it was created on its owner's calendar; an earlier day lists it only if it has a completion there.",
			Tags: []string{"Todos"}, Scope: service.ScopeTodosRead,
			Security:   []SecurityRequirement{{"bearerAuth": {service.ScopeTodosRead}}},
			Parameters: []Parameter{dateParam, linkedUserParam},
			Responses: merge(map[string]*Response{
				"200": ok200("The todos due that day.", ref("TodoDayList")),
				"400": respRef("BadRequest"),
			}, errs(nil)),
		}},
		"/todos/{id}": {
			Patch: &Operation{
				OperationID: "updateTodo", Summary: "Change a todo",
				Tags: []string{"Todos"}, Scope: service.ScopeTodosWrite,
				Security:    []SecurityRequirement{{"bearerAuth": {service.ScopeTodosWrite}}},
				Parameters:  []Parameter{idParam},
				RequestBody: &RequestBody{Required: true, Content: jsonBody(ref("TodoPatch"))},
				Responses: merge(map[string]*Response{
					"200": ok200("The updated todo.", ref("Todo")),
					"400": respRef("BadRequest"), "404": respRef("NotFound"),
					"422": respRef("Unprocessable"),
				}, errs(nil)),
			},
			Delete: &Operation{
				OperationID: "deleteTodo", Summary: "Delete a todo",
				Description: "The todo is archived rather than erased, so its completion history and streaks survive. It disappears from every read endpoint either way.",
				Tags:        []string{"Todos"}, Scope: service.ScopeTodosWrite,
				Security:   []SecurityRequirement{{"bearerAuth": {service.ScopeTodosWrite}}},
				Parameters: []Parameter{idParam},
				Responses: merge(map[string]*Response{
					"204": noContent204, "400": respRef("BadRequest"), "404": respRef("NotFound"),
				}, errs(nil)),
			},
		},
		"/todos/{id}/completions/{date}": {Put: &Operation{
			OperationID: "setTodoCompletion", Summary: "Mark a todo done or not done",
			Description: "States the desired result rather than toggling, so a retried request cannot silently undo itself.",
			Tags:        []string{"Todos"}, Scope: service.ScopeTodosWrite,
			Security:    []SecurityRequirement{{"bearerAuth": {service.ScopeTodosWrite}}},
			Parameters:  []Parameter{idParam, dateParam},
			RequestBody: &RequestBody{Required: true, Content: jsonBody(ref("CompletionInput"))},
			Responses: merge(map[string]*Response{
				"200": ok200("The resulting completion state.", ref("Completion")),
				"400": respRef("BadRequest"), "404": respRef("NotFound"),
			}, errs(nil)),
		}},

		"/saved-foods": {
			Get: &Operation{
				OperationID: "listSavedFoods", Summary: "List saved foods",
				Description: "Most-used first, then most-recently-used, then newest first. " +
					"Not paginated: an account holds at most 200 saved foods, so this always " +
					"returns the complete set.\n\n" +
					"**Your own foods by default.** Pass `user` to read a linked account's " +
					"instead, which requires `links:read` and that they share the `savedfoods` " +
					"category with you. Without `user` the response is unchanged: your own foods, " +
					"all of them, never mixed with anyone else's.\n\n" +
					"Reading someone's saved food does not let you log it through this API: " +
					"`POST /saved-foods/{id}/track` accepts your own ids only. Create a normal " +
					"entry from the values instead.",
				Tags: []string{"Saved foods"}, Scope: service.ScopeFoodsRead,
				Security:   []SecurityRequirement{{"bearerAuth": {service.ScopeFoodsRead}}},
				Parameters: []Parameter{linkedUserParam},

				Responses: merge(map[string]*Response{
					"200": ok200("The saved foods.", ref("SavedFoodList")),
					"400": respRef("BadRequest"),
				}, errs(nil)),
			},
			Post: &Operation{
				OperationID: "createSavedFood", Summary: "Create a saved food",
				Tags: []string{"Saved foods"}, Scope: service.ScopeFoodsWrite,
				Security:    []SecurityRequirement{{"bearerAuth": {service.ScopeFoodsWrite}}},
				Parameters:  []Parameter{idempotencyParam},
				RequestBody: &RequestBody{Required: true, Content: jsonBody(ref("SavedFoodInput"))},
				Responses: merge(map[string]*Response{
					"201": created201("The created food.", ref("SavedFood"), "URL of the created food."),
					"400": respRef("BadRequest"), "409": respRef("Conflict"),
					"422": respRef("Unprocessable"),
				}, errs(nil)),
			},
		},
		"/saved-foods/{id}": {
			Patch: &Operation{
				OperationID: "updateSavedFood", Summary: "Change a saved food",
				Tags: []string{"Saved foods"}, Scope: service.ScopeFoodsWrite,
				Security:    []SecurityRequirement{{"bearerAuth": {service.ScopeFoodsWrite}}},
				Parameters:  []Parameter{idParam},
				RequestBody: &RequestBody{Required: true, Content: jsonBody(ref("SavedFoodPatch"))},
				Responses: merge(map[string]*Response{
					"200": ok200("The updated food.", ref("SavedFood")),
					"400": respRef("BadRequest"), "404": respRef("NotFound"),
					"409": respRef("Conflict"), "422": respRef("Unprocessable"),
				}, errs(nil)),
			},
			Delete: &Operation{
				OperationID: "deleteSavedFood", Summary: "Delete a saved food",
				Tags: []string{"Saved foods"}, Scope: service.ScopeFoodsWrite,
				Security:   []SecurityRequirement{{"bearerAuth": {service.ScopeFoodsWrite}}},
				Parameters: []Parameter{idParam},
				Responses: merge(map[string]*Response{
					"204": noContent204, "400": respRef("BadRequest"), "404": respRef("NotFound"),
				}, errs(nil)),
			},
		},
		"/saved-foods/{id}/track": {Post: &Operation{
			OperationID: "trackSavedFood", Summary: "Log a saved food as an entry",
			Description: "Creates a calorie entry from the saved food and returns it. Requires `entries:write`, not `foods:write` — it writes an entry. " +
				"The body is optional: send none to log one unit today. A saved food with neither calories nor any macro answers `422`, as `POST /entries` does.",
			Tags: []string{"Saved foods"}, Scope: service.ScopeEntriesWrite,
			Security:    []SecurityRequirement{{"bearerAuth": {service.ScopeEntriesWrite}}},
			Parameters:  []Parameter{idParam, idempotencyParam},
			RequestBody: &RequestBody{Content: jsonBody(ref("TrackInput"))},
			Responses: merge(map[string]*Response{
				"201": created201("The created entry.", ref("Entry"), "URL of the created entry."),
				"400": respRef("BadRequest"), "404": respRef("NotFound"),
				"409": respRef("Conflict"), "422": respRef("Unprocessable"),
			}, errs(nil)),
		}},

		"/notes/{date}": {
			Get: &Operation{
				OperationID: "getNote", Summary: "Fetch a day's note",
				Description: "A day with no note returns 200 with empty content, not 404.",
				Tags:        []string{"Notes"}, Scope: service.ScopeNotesRead,
				Security:   []SecurityRequirement{{"bearerAuth": {service.ScopeNotesRead}}},
				Parameters: []Parameter{dateParam, linkedUserParam},
				Responses: merge(map[string]*Response{
					"200": ok200("The note.", ref("Note")),
					"400": respRef("BadRequest"), "409": respRef("Conflict"),
				}, errs(nil)),
			},
			Put: &Operation{
				OperationID: "putNote", Summary: "Write a day's note",
				Description: "Replaces the whole note. Writing an empty string deletes it. Returns 409 when daily notes are not enabled for the account.",
				Tags:        []string{"Notes"}, Scope: service.ScopeNotesWrite,
				Security:    []SecurityRequirement{{"bearerAuth": {service.ScopeNotesWrite}}},
				Parameters:  []Parameter{dateParam},
				RequestBody: &RequestBody{Required: true, Content: jsonBody(ref("NoteInput"))},
				Responses: merge(map[string]*Response{
					"200": ok200("The stored note.", ref("Note")),
					"400": respRef("BadRequest"), "409": respRef("Conflict"),
					"422": respRef("Unprocessable"),
				}, errs(nil)),
			},
		},

		"/links": {Get: &Operation{
			OperationID: "listLinks", Summary: "List linked accounts",
			Description: "The accounts linked to yours, what each shares with you, and what you share back. " +
				"Use `user_id` as the `user` parameter on a read endpoint.",
			Tags: []string{"Links"}, Scope: service.ScopeLinksRead,
			Security:  []SecurityRequirement{{"bearerAuth": {service.ScopeLinksRead}}},
			Responses: merge(map[string]*Response{"200": ok200("The linked accounts.", ref("LinkList"))}, errs(nil)),
		}},

		"/barcode/{code}": {Get: &Operation{
			OperationID: "lookupBarcode", Summary: "Look up a product by barcode",
			Description: "Resolves an EAN-8, UPC-A, or EAN-13 barcode via OpenFoodFacts. " +
				"Rate limited per account at the same rate as the app's own scanner, since it " +
				"queries the same third-party database. " +
				"Returns 404 when the food database does not know the product, and also when " +
				"barcode lookup is disabled on the server (`feature-disabled`).",
			Tags: []string{"Saved foods"}, Scope: service.ScopeFoodsRead,
			Security: []SecurityRequirement{{"bearerAuth": {service.ScopeFoodsRead}}},
			Parameters: []Parameter{{
				Name: "code", In: "path", Required: true,
				Description: "An 8-13 digit barcode. The GS1 check digit is verified.",
				Schema:      str(""),
			}},
			Responses: merge(map[string]*Response{
				"200": ok200("The product.", ref("BarcodeProduct")),
				"400": respRef("BadRequest"),
				"404": respRef("NotFound"),
				"422": respRef("Unprocessable"),
				"502": {Description: "The food database failed to answer (`upstream-unavailable`). A product it does not know is a 404, not a 502.", Content: problemBody()},
				"504": {Description: "The food database did not answer in time.", Content: problemBody()},
			}, errs(nil)),
		}},

		"/ai/estimate": {Post: &Operation{
			OperationID: "estimateFromPhoto", Summary: "Estimate nutrition from a food photo or a description",
			Description: "Requires the `ai:estimate` scope, which no other scope implies — every call " +
				"spends the operator's AI budget, so it must be granted deliberately. The account's " +
				"daily AI limit applies here exactly as it does in the app, as does a per-account " +
				"rate limit matching the app's own estimate endpoint — this is not a cheaper path " +
				"to the provider. Returns 404 `feature-disabled` when no AI provider is usable for " +
				"the account, before the body is read; `GET /me` reports whether one is, under " +
				"`server.features.ai_estimate`. " +
				"Returns 403 `ai-photo-consent-required` until the account has agreed to send food " +
				"photos and descriptions to the provider configured now (`user.ai.photo_consent` on `GET /me`; record it " +
				"with `PATCH /me` `ai_photo_consent: true` after asking the user). Consent given for one " +
				"provider does not cover another, so an operator's provider switch asks again. " +
				"Honours `Idempotency-Key`, and this is the endpoint it matters most on: a retried " +
				"estimate would spend the AI budget twice and burn a second slot in the account's " +
				"daily cap, for a photo already analysed. " +
				"Without `image`, `context` is the meal described in words and the answer adds `items`, " +
				"the foods with their grams, for the user to correct before logging; it is one estimate " +
				"against the same allowance and limits as a photo.",
			Tags: []string{"AI"}, Scope: service.ScopeAIEstimate,
			Security:    []SecurityRequirement{{"bearerAuth": {service.ScopeAIEstimate}}},
			Parameters:  []Parameter{idempotencyParam},
			RequestBody: &RequestBody{Required: true, Content: jsonBody(ref("EstimateInput"))},
			Responses: merge(map[string]*Response{
				"200": ok200("The estimate.", ref("Estimate")),
				"400": respRef("BadRequest"), "404": respRef("NotFound"),
				"403": {Description: "The token lacks a required scope (type `.../problems/insufficient-scope`), " +
					"or the account has not agreed to send food photos and descriptions to the configured AI provider " +
					"(type `.../problems/ai-photo-consent-required`).",
					Content: problemBody()},
				"408": {Description: "The image did not finish uploading within the route's upload window " +
					"(several minutes): the connection is too slow (type `.../problems/request-timeout`).",
					Content: problemBody()},
				"413": {Description: "The image exceeds the 10 MB limit.", Content: problemBody()},
				"429": {
					Description: "Rate limited, or the account's daily AI allowance is used up " +
						"(type `.../problems/ai-daily-limit`).",
					Content: problemBody(),
					Headers: map[string]Header{
						"Retry-After": {Description: "Seconds to wait before retrying.", Schema: integer("")},
					},
				},
			}, errs(nil)),
		}},

		"/plan": {Get: &Operation{
			OperationID: "getPlan", Summary: "The weight-loss plan",
			Description: "Never writes. Unlike the app's own plan endpoint, this one has no side effect — a " +
				"`plan:read` token cannot change state, so a goal that has been reached is reported " +
				"but not transitioned.\n\n" +
				"**Your own plan only, deliberately.** This endpoint does not accept `user`: the plan " +
				"is a projection over body metrics and a weight goal, and account linking has no " +
				"share category covering either. A linked account's weight readings are readable " +
				"via `GET /weight?user=`; the plan built from them is not.",
			Tags: []string{"Plan"}, Scope: service.ScopePlanRead,
			Security:  []SecurityRequirement{{"bearerAuth": {service.ScopePlanRead}}},
			Responses: merge(map[string]*Response{"200": ok200("The plan.", ref("Plan"))}, errs(nil)),
		}},
	}
}

// merge combines response maps; the first argument wins on collision.
func merge(primary, fallback map[string]*Response) map[string]*Response {
	out := map[string]*Response{}
	for k, v := range fallback {
		out[k] = v
	}
	for k, v := range primary {
		out[k] = v
	}
	return out
}

// --- Parity contract (B1) ------------------------------------------------------
//
// Everything below is what the native app needs so that everything the web UI
// can do is reachable over /api/v1: the goals on /me, the calendar strip, the
// link and plan writes, save-as-food and the event stream. The Go side of each
// schema is in internal/handler/v1_parity_types.go; the handler contract tests
// (v1_parity_spec_test.go) hold the two to each other.

// goalMetrics are the keys of every per-metric object: calories first, then
// the macros in service.MacroKeys order.
var goalMetrics = []string{"calories", "protein", "carbs", "fat", "fiber", "sugar"}

// perMetric builds an object with one property per goal metric. required
// decides whether every key must be present (responses) or none (PATCH).
func perMetric(desc string, leaf func(metric string) *Schema, required bool) *Schema {
	props := map[string]*Schema{}
	for _, m := range goalMetrics {
		props[m] = leaf(m)
	}
	if !required {
		return object(desc, props)
	}
	return object(desc, props, goalMetrics...)
}

// metricNoun names a metric and its unit for a description.
func metricNoun(m string) string {
	if m == "calories" {
		return "Calories, kcal per day."
	}
	return strings.ToUpper(m[:1]) + m[1:] + ", grams per day."
}

func paritySchemas() map[string]*Schema {
	shareFlags := func(desc string) *Schema {
		return object(desc, map[string]*Schema{
			"nutrition":  boolean("Calorie entries and macros."),
			"weight":     boolean("Weight readings."),
			"todos":      boolean("Todos and completions."),
			"notes":      boolean("Daily notes."),
			"savedfoods": boolean("Quick-add items."),
		})
	}

	return map[string]*Schema{
		"MacroGoals": perMetric("The account's goal per metric. `null` means no goal. A macro's goal is "+
			"reported even while that macro is disabled, so a settings form can round-trip it.",
			func(m string) *Schema { return nullInt(metricNoun(m)) }, true),
		"MacroModes": perMetric("How each goal is judged: `limit` (stay at or under) or `target` (reach it). "+
			"Every metric has one: a mode never set is reported as its default, `target` for protein and fiber "+
			"and `limit` for the rest.",
			func(m string) *Schema { return enumStr(metricNoun(m), "limit", "target") }, true),
		"MacroToggles": perMetric("Which metrics are tracked. Calories are on unless switched off; each macro is "+
			"off unless switched on.",
			func(m string) *Schema { return boolean(metricNoun(m)) }, true),
		"AIUsage": object("Today's AI-estimate allowance for this account.", map[string]*Schema{
			"used_today":  integer("Estimates used today, in the account's time zone."),
			"daily_limit": nullInt("The account's daily cap. `null` means unlimited."),
			"remaining":   nullInt("Estimates left today. `null` means unlimited."),
			"provider": nullStr("The company a food photo is sent to for an estimate (\"OpenAI\", \"Anthropic\", " +
				"\"Google Gemini\", \"Ollama\"), for the disclosure next to the photo picker. `null` when none is configured."),
			"photo_consent": boolean("The account agreed to send food photos to this `provider`. Clients ask before the " +
				"first estimate while it is `false`; consent given for one provider does not cover another."),
		}, "used_today", "daily_limit", "remaining", "provider", "photo_consent"),

		"MacroGoalsPatch": perMetric("Goals to change. `null` clears that goal; an absent key is left alone.",
			func(m string) *Schema {
				return withRange(nullInt(metricNoun(m)), 1, 9999)
			}, false),
		"MacroModesPatch": perMetric("Modes to change. A mode cannot be cleared, so `null` is rejected with `422`.",
			func(m string) *Schema { return enumStr(metricNoun(m), "limit", "target") }, false),
		"MacroTogglesPatch": perMetric("Metrics to switch on or off. `null` is rejected with `422`. "+
			"Switching protein, carbs or fat off also switches `auto_calc_calories` off.",
			func(m string) *Schema { return boolean(metricNoun(m)) }, false),
		"FeaturesPatch": object("Per-account opt-ins to switch. An absent key is left alone.", map[string]*Schema{
			"todos":    boolean("Todos."),
			"notes":    boolean("Daily notes."),
			"body_fat": boolean("Body-fat readings."),
		}),

		"DotReason": object("The metric that decided an `over` or `over_threshold` status.", map[string]*Schema{
			"metric": enumStr("Which metric.", goalMetrics...),
			"total":  integer("The day's total for that metric."),
			"goal":   integer("The goal it was compared against."),
			"mode":   enumStr("The goal's mode.", "limit", "target"),
		}, "metric", "total", "goal", "mode"),
		"DayGoal": object("One goal on one day: the day's total for that metric against the goal, with its own status.", map[string]*Schema{
			"metric": enumStr("Which metric.", goalMetrics...),
			"total":  integer("The day's total for that metric (kcal, or grams for a macro)."),
			"goal":   integer("The goal."),
			"mode":   enumStr("The goal's mode: `limit` (stay at or under) or `target` (reach at least).", "limit", "target"),
			"status": enumStr("This goal's own status, in the vocabulary of the day's `status`: `zero` (nothing logged), "+
				"`pending`, `under`, `over` or `over_threshold`.",
				"zero", "pending", "under", "over", "over_threshold"),
		}, "metric", "total", "goal", "mode", "status"),
		"DayStat": object("One day's totals and status.", map[string]*Schema{
			"date":     dateStr("The day, in the account's time zone."),
			"calories": integer("Total kilocalories logged."),
			"macros": object("Total macros logged, grams. Your own day lists all five; a linked account's "+
				"(`?user=`) only the macros that account tracks, the others are not shared.", map[string]*Schema{
				"protein": integer("Protein."), "carbs": integer("Carbohydrates."), "fat": integer("Fat."),
				"fiber": integer("Fibre."), "sugar": integer("Sugar."),
			}),
			"entry_count": integer("How many entries the day has."),
			"status": enumStr("The status dot: `none` (no goal), `zero` (nothing logged), `under`, `pending` "+
				"(the account's today, with a limit not yet reached or a target not yet met: still open, not a "+
				"verdict), `over` (a limit exceeded within the threshold, or a target missed), or "+
				"`over_threshold` (a limit exceeded by more than the threshold).",
				"none", "zero", "under", "pending", "over", "over_threshold"),
			"reason": nullableRef("DotReason", "Set only when `status` is `over` or `over_threshold`."),
			"goals": array(ref("DayGoal"), "One entry per goal the account sets (calories first, then protein, carbs, "+
				"fat, fiber, sugar), on every day, logged or not. Empty when the account sets no goal."),
		}, "date", "calories", "macros", "entry_count", "status", "reason", "goals"),
		"Days": object("Per-day totals for a date range, judged against the goals of the account they belong to.", map[string]*Schema{
			"data":      array(ref("DayStat"), "One row per day in [`from`, `to`], ascending."),
			"goal":      nullInt("That account's calorie goal. `null` when none is set."),
			"threshold": integer("That account's goal threshold, percent."),
		}, "data", "goal", "threshold"),

		"LinkRequest": object("A pending link request.", map[string]*Schema{
			"id":         integer("Pass this to the accept and delete endpoints."),
			"email":      str("The other account's email."),
			"created_at": dateTime("When the request was sent."),
		}, "id", "email", "created_at"),
		"PendingLinks": object("Link requests waiting for an answer.", map[string]*Schema{
			"incoming": array(ref("LinkRequest"), "Requests sent to you. Accept or decline them."),
			"outgoing": array(ref("LinkRequest"), "Requests you sent. Delete one to cancel it."),
		}, "incoming", "outgoing"),
		"LinkRequestInput": object("Whom to ask.", map[string]*Schema{
			"email": str("The other account's email."),
		}, "email"),
		"LinkPatch": object("Link settings to change. Omit a field to leave it alone.", map[string]*Schema{
			"label":          {Type: []string{"string", "null"}, Description: "Your name for this link, up to 120 characters. `null` clears it.", MaxLength: intp(120)},
			"shares_to_them": shareFlags("What you share with them. An absent category is left alone."),
		}),
		"AppliedBudget": object("The plan's budget, now the account's calorie goal.", map[string]*Schema{
			"budget": integer("The daily calorie goal that was written, kcal."),
		}, "budget"),

		"PlanMetricsInput": object("The body metrics. PUT replaces all four: an absent field is cleared, like `null`.", map[string]*Schema{
			"height_cm":      withRange(nullable(number("Height in centimetres.")), 50, 300),
			"birth_year":     nullInt("Year of birth, from 1900 to ten years ago."),
			"sex":            nullEnumStr("Used by the BMR formula and the calorie floor.", "male", "female", "other"),
			"activity_level": nullEnumStr("Decides the multiplier from BMR to TDEE.", "sedentary", "light", "moderate", "active", "very_active"),
		}),
		"PlanGoalInput": object("A weight goal. Weights are in the account's unit. The start weight is the latest "+
			"reading, so one must be logged first.", map[string]*Schema{
			"target_weight": number("The target, in the account's unit."),
			"pace_mode":     enumStr("`rate` sets a weekly pace directly; `date` derives one from `target_date`.", "rate", "date"),
			"rate_per_week": nullable(number("The pace per week, in the account's unit. Required when `pace_mode` is `rate`.")),
			"target_date":   nullable(dateStr("The finish date. Required when `pace_mode` is `date`.")),
		}, "target_weight", "pace_mode"),
	}
}

func parityPaths() map[string]*PathItem {
	idParam := Parameter{
		Name: "id", In: "path", Required: true,
		Description: "The resource's identifier.",
		Schema:      integer(""),
	}
	linkUserParam := Parameter{
		Name: "user_id", In: "path", Required: true,
		Description: "The linked account's `user_id`, as `GET /links` reports it.",
		Schema:      integer(""),
	}
	bearer := func(scopes ...string) []SecurityRequirement {
		return []SecurityRequirement{{"bearerAuth": scopes}}
	}
	planOK := ok200("The plan, recomputed.", ref("Plan"))

	return map[string]*PathItem{
		"/days": {Get: &Operation{
			OperationID: "listDays", Summary: "Per-day totals and status",
			Description: "One row per day in the inclusive range, for the calendar strip. Both dates are " +
				"required and the range spans at most 400 days. With `user`, the days are judged against " +
				"THAT account's goals, modes and threshold, in its time zone.",
			Tags: []string{"Entries"}, Scope: service.ScopeEntriesRead,
			Security: bearer(service.ScopeEntriesRead),
			Parameters: []Parameter{
				{Name: "from", In: "query", Required: true, Description: "First day, inclusive.", Schema: dateStr("")},
				{Name: "to", In: "query", Required: true, Description: "Last day, inclusive.", Schema: dateStr("")},
				linkedUserParam,
			},
			Responses: merge(map[string]*Response{
				"200": ok200("The days.", ref("Days")),
				"400": respRef("BadRequest"), "422": respRef("Unprocessable"),
			}, errs(nil)),
		}},

		"/entries/{id}/save-as-food": {Post: &Operation{
			OperationID: "saveEntryAsFood", Summary: "Save an entry as a saved food",
			Description: "Creates a saved food from one of your own entries. Needs `foods:write` AND " +
				"`entries:read`: it reads an entry, so a foods-only token must not see one. Another " +
				"account's entry id answers `404`.",
			Tags: []string{"Saved foods"}, Scope: service.ScopeFoodsWrite,
			Security:   bearer(service.ScopeFoodsWrite, service.ScopeEntriesRead),
			Parameters: []Parameter{idParam, idempotencyParam},
			Responses: merge(map[string]*Response{
				"201": created201("The created food.", ref("SavedFood"), "URL of the created food."),
				"400": respRef("BadRequest"), "404": respRef("NotFound"), "409": respRef("Conflict"),
			}, errs(nil)),
		}},

		"/events": {Get: &Operation{
			OperationID: "streamEvents", Summary: "Change notifications",
			Description: "A server-sent event stream that tells a client when to refetch. Needs no particular " +
				"scope; each event is delivered only when the token could read what changed: " +
				"`entry-change` needs `entries:read` or `weight:read`, `todo-change` `todos:read`, " +
				"`note-change` `notes:read`, `saved-food-change` `foods:read`, `link-*` `links:read`; " +
				"`settings-change`, `ready` and `ping` always arrive. An event caused by another account " +
				"also needs `links:read`. Payloads are hints, not data: refetch rather than trusting them. " +
				"An account may hold at most 10 open streams per server instance (behind a load balancer, " +
				"that is per replica); one more is refused with `429` and the `too-many-streams` problem type. " +
				"A stream's slot is freed when it disconnects.",
			Tags: []string{"Realtime"},
			Responses: merge(map[string]*Response{
				"200": {
					Description: "The event stream. It stays open; reconnect with backoff when it drops.",
					Content:     map[string]MediaType{"text/event-stream": {Schema: str("Server-sent events.")}},
				},
			}, errs(nil)),
		}},

		"/links/{user_id}": {
			Patch: &Operation{
				OperationID: "updateLink", Summary: "Rename a link or change what you share",
				Tags: []string{"Links"}, Scope: service.ScopeLinksWrite,
				Security:    bearer(service.ScopeLinksWrite),
				Parameters:  []Parameter{linkUserParam},
				RequestBody: &RequestBody{Required: true, Content: jsonBody(ref("LinkPatch"))},
				Responses: merge(map[string]*Response{
					"200": ok200("The updated link.", ref("Link")),
					"400": respRef("BadRequest"), "404": respRef("NotFound"), "422": respRef("Unprocessable"),
				}, errs(nil)),
			},
			Delete: &Operation{
				OperationID: "deleteLink", Summary: "Remove a link",
				Description: "Unlinks the two accounts. Neither sees the other's data afterwards.",
				Tags:        []string{"Links"}, Scope: service.ScopeLinksWrite,
				Security:   bearer(service.ScopeLinksWrite),
				Parameters: []Parameter{linkUserParam},
				Responses: merge(map[string]*Response{
					"204": noContent204, "400": respRef("BadRequest"), "404": respRef("NotFound"),
				}, errs(nil)),
			},
		},

		"/link-requests": {Post: &Operation{
			OperationID: "createLinkRequest", Summary: "Ask another account to link",
			Description: "Rate limited per account, sharing one budget with the app's own link-request form. " +
				"Problem types: `no-such-account` (404), `self-link` (422), " +
				"`already-linked` (409, also when a request is already pending either way) and `link-limit` " +
				"(409, either account has no free slot).",
			Tags: []string{"Links"}, Scope: service.ScopeLinksWrite,
			Security:    bearer(service.ScopeLinksWrite),
			Parameters:  []Parameter{idempotencyParam},
			RequestBody: &RequestBody{Required: true, Content: jsonBody(ref("LinkRequestInput"))},
			Responses: merge(map[string]*Response{
				"201": created201("The outgoing request.", ref("LinkRequest"),
					"`/api/v1/links`, where the pending request is listed. A request has no URL of its own; "+
						"cancel it with `DELETE /link-requests/{id}` using the returned `id`."),
				"400": respRef("BadRequest"), "404": respRef("NotFound"),
				"409": respRef("Conflict"), "422": respRef("Unprocessable"),
			}, errs(nil)),
		}},
		"/link-requests/{id}/accept": {Post: &Operation{
			OperationID: "acceptLinkRequest", Summary: "Accept an incoming link request",
			Description: "Problem type `link-limit` (409) when either account has no free slot.",
			Tags:        []string{"Links"}, Scope: service.ScopeLinksWrite,
			Security:   bearer(service.ScopeLinksWrite),
			Parameters: []Parameter{idParam, idempotencyParam},
			Responses: merge(map[string]*Response{
				"200": ok200("The new link.", ref("Link")),
				"400": respRef("BadRequest"), "404": respRef("NotFound"), "409": respRef("Conflict"),
			}, errs(nil)),
		}},
		"/link-requests/{id}": {Delete: &Operation{
			OperationID: "deleteLinkRequest", Summary: "Decline or cancel a link request",
			Description: "Declines an incoming request or cancels an outgoing one.",
			Tags:        []string{"Links"}, Scope: service.ScopeLinksWrite,
			Security:   bearer(service.ScopeLinksWrite),
			Parameters: []Parameter{idParam},
			Responses: merge(map[string]*Response{
				"204": noContent204, "400": respRef("BadRequest"), "404": respRef("NotFound"),
			}, errs(nil)),
		}},

		"/plan/metrics": {
			Put: &Operation{
				OperationID: "putPlanMetrics", Summary: "Set the body metrics",
				Description: "Replaces all four metrics; an absent field is cleared.",
				Tags:        []string{"Plan"}, Scope: service.ScopePlanWrite,
				Security:    bearer(service.ScopePlanWrite),
				RequestBody: &RequestBody{Required: true, Content: jsonBody(ref("PlanMetricsInput"))},
				Responses: merge(map[string]*Response{
					"200": planOK, "400": respRef("BadRequest"), "422": respRef("Unprocessable"),
				}, errs(nil)),
			},
			Delete: &Operation{
				OperationID: "deletePlanMetrics", Summary: "Erase the body metrics",
				Description: "Withdraws the body metrics. The plan stops computing a budget until they are set again.",
				Tags:        []string{"Plan"}, Scope: service.ScopePlanWrite,
				Security: bearer(service.ScopePlanWrite),
				Responses: merge(map[string]*Response{
					"200": planOK, "400": respRef("BadRequest"),
				}, errs(nil)),
			},
		},
		"/plan/goal": {
			Put: &Operation{
				OperationID: "putPlanGoal", Summary: "Set the weight goal",
				Description: "Creates or replaces the active goal, starting from the latest weight reading. " +
					"Problem type `no-current-weight` (409) when no weight is logged.",
				Tags: []string{"Plan"}, Scope: service.ScopePlanWrite,
				Security:    bearer(service.ScopePlanWrite),
				RequestBody: &RequestBody{Required: true, Content: jsonBody(ref("PlanGoalInput"))},
				Responses: merge(map[string]*Response{
					"200": planOK, "400": respRef("BadRequest"),
					"409": respRef("Conflict"), "422": respRef("Unprocessable"),
				}, errs(nil)),
			},
			Delete: &Operation{
				OperationID: "deletePlanGoal", Summary: "Abandon the weight goal",
				Tags: []string{"Plan"}, Scope: service.ScopePlanWrite,
				Security: bearer(service.ScopePlanWrite),
				Responses: merge(map[string]*Response{
					"200": planOK, "400": respRef("BadRequest"), "404": respRef("NotFound"),
				}, errs(nil)),
			},
		},
		"/plan/goal/apply-budget": {Post: &Operation{
			OperationID: "applyPlanBudget", Summary: "Make the plan's budget the calorie goal",
			Description: "Writes the plan's computed daily budget to the account's calorie goal. Needs " +
				"`plan:write` AND `settings:write`, because it changes a setting. Problem type `no-budget` " +
				"(409) when the plan has no budget: no active goal, or incomplete body metrics. Problem type " +
				"`budget-out-of-range` (409) when the budget is outside the 1–9999 kcal a calorie goal allows.",
			Tags: []string{"Plan"}, Scope: service.ScopePlanWrite,
			Security:   bearer(service.ScopePlanWrite, service.ScopeSettingsWrite),
			Parameters: []Parameter{idempotencyParam},
			Responses: merge(map[string]*Response{
				"200": ok200("The goal that was written.", ref("AppliedBudget")),
				"400": respRef("BadRequest"), "409": respRef("Conflict"),
			}, errs(nil)),
		}},
	}
}

// todaySectionList is the default Today order, for the descriptions.
var todaySectionList = "`" + strings.Join(service.DefaultTodaySections, "`, `") + "`"
