# Claude Code Context

This document contains important context and decisions for Claude Code when working on this project.

## Project Overview

**Schautrack** is a calorie tracking web application built with Go (chi router) and PostgreSQL. It supports:
- User authentication with optional 2FA (TOTP) and backup codes
- Passkeys / WebAuthn — passwordless login and step-up (`handler/passkeys.go`, `service/passkeys.go`, enabled via `PASSKEYS_RP_ID`)
- OIDC / OpenID Connect SSO — single external provider, invite-aware, with brand logo detection (`handler/oidc.go`, `service/oidc.go`, enabled via `OIDC_ISSUER`)
- Step-up (re-)authentication — a grace-windowed elevation required for sensitive auth-method changes (`handler/stepup.go`, `middleware/stepup`, `STEP_UP_TTL`)
- Email verification and transactional email — registration verification, email-change verification, password reset, and 2FA-reset emails (`handler/auth_email.go`, `service/email.go`; requires SMTP)
- Captcha — SVG challenge on login / registration / verification-resend for brute-force protection (`service/captcha.go`, `GET /auth/captcha`)
- Calorie entry tracking with daily goals
- AI-powered calorie estimation from food photos (OpenAI, Claude, Gemini, or Ollama)
- Macro (macronutrient) tracking — protein, carbs, fat, fiber, sugar (`service/macros.go`, `POST /settings/macros`)
- Saved foods — reusable quick-add favorites that can be tracked into entries (`handler/saved_foods.go`, `/api/saved-foods`)
- Copy entries and recent foods — copy selected entries or a whole day to another day in one atomic call, and re-log a recent food with one tap; own entries only (`handler/entries_copy.go`, `POST /entries/copy`, `GET /entries/recent`, v1 `/api/v1/entries/copy` and `/recent`)
- Recurring per-day todos (`handler/todos.go`, `service/todos.go`, `/api/todos`)
- Weight tracking
- Body-fat percentage per weight entry (`weight_entries.body_fat`, opt-in via `users.body_fat_enabled`) — drives lean/fat mass and a Katch-McArdle BMR in the planner (`service/bodycomp.go`)
- Daily notes per date (enableable per user)
- Welcome tour — a five-step first-login explainer, dismissible and replayable from Settings (`handler/onboarding.go`, `components/Onboarding/`, `POST /api/onboarding/complete`)
- Account data export / import (`handler/entries_export.go`, `POST /settings/export`)
- Account linking to share data with other users
- Timezone-aware entry timestamps
- Real-time updates via Server-Sent Events (SSE)
- Invite-only registration mode (configurable via env var or admin panel)
- MCP endpoint for AI assistants at `/api/mcp` — a stateless adapter whose tools call `/api/v1` in-process with the caller's bearer token (`handler/mcp.go`, `docs/mcp.md`)

## Project Structure

```
schautrack/
├── client/                # React 19 SPA (Vite + TypeScript)
│   ├── src/
│   │   ├── api/           # API client layer (fetch wrappers)
│   │   ├── components/    # Shared components (Layout, ui)
│   │   ├── pages/         # Page components (Dashboard, Settings, etc.)
│   │   ├── hooks/         # Custom hooks (useAuth, useSSE)
│   │   ├── stores/        # Zustand stores (auth, dashboard)
│   │   ├── types/         # TypeScript types
│   │   ├── lib/           # Shared utilities (macros, mathParser)
│   │   ├── styles/        # CSS variables and global styles
│   │   ├── App.tsx
│   │   ├── router.tsx
│   │   └── main.tsx
│   ├── package.json
│   ├── vite.config.ts
│   └── tsconfig.json
├── cmd/server/            # Go entry point
│   └── main.go            # Server startup, routing, graceful shutdown
├── internal/              # Go backend (JSON API only)
│   ├── config/            # Environment variable parsing
│   ├── database/          # Pool, migrations, settings cache
│   ├── model/             # Data models (User, Entry, etc.)
│   ├── session/           # PostgreSQL session store, CSRF, step-up TTL
│   ├── middleware/         # Auth, rate limiting, security headers, timezone, step-up
│   ├── clientip/          # Client IP extraction (proxy-aware)
│   ├── handler/           # HTTP handlers (auth, entries, settings, etc.)
│   ├── service/           # Business logic (macros, math parser, AI, email, etc.)
│   └── sse/               # Server-Sent Events broker
├── app/                   # Kotlin Multiplatform app (Android + iOS); its Gradle root (see app/CLAUDE.md)
├── e2e/                   # Playwright end-to-end specs (run via root package.json)
├── helm/schautrack/       # Helm chart (Kubernetes deployment)
├── docs/                  # Manual test checklist + screenshots
├── scripts/               # Build helpers (next-version.sh, generate-changelog.sh)
├── public/                # Static assets (logo, favicons)
├── db/
│   └── init.sql           # Intentionally empty — schema comes from Go migrations
├── Dockerfile             # 3-stage build (client, Go binary, Alpine)
├── compose.yml            # Production Docker Compose
├── compose.dev.yml        # Local development setup
├── compose.test.yml       # E2E test harness (app + DB, CAPTCHA_BYPASS enabled)
├── package.json           # Root — Playwright test:e2e scripts only
├── go.mod
└── go.sum
```

## Technology Stack

### Frontend
- **Framework:** React 19 + TypeScript
- **Build:** Vite 6
- **Routing:** React Router v7
- **Data Fetching:** TanStack Query v5
- **State:** Zustand v5
- **Styling:** Tailwind v4 + shadcn/ui (`client/components.json`); tokens in `client/src/styles/global.css`

### Backend
- **Language:** Go 1.27
- **Router:** go-chi/chi v5 (stdlib-compatible)
- **Database:** PostgreSQL 18 via jackc/pgx v5
- **Session Store:** Custom PostgreSQL store (internal/session)
- **Authentication:** alexedwards/argon2id + golang.org/x/crypto/bcrypt + pquerna/otp (TOTP) + go-webauthn/webauthn (passkeys) + coreos/go-oidc (OIDC SSO)
- **Real-time:** Server-Sent Events (SSE) via internal/sse broker
- **API:** JSON-only (no server-side rendering)
- **Docker image:** ~21MB (Alpine + static Go binary)

## Design Decisions

### Theme (light + dark)
- **Tokens only.** Colours come from the CSS variables in `client/src/styles/global.css`
  (shadcn names `background`, `foreground`, `card`, `muted`, `border`, `primary`, `accent`,
  `destructive`, `ring`, `chart-1..5`, plus `success`, `warning`, `brand`, `macro-*`). No hex,
  `rgb()` or Tailwind palette colour (`bg-white`, `text-green-400`) outside `components/ui/`
  and `styles/`. Full palette and contrast table: `docs/design/theme.md`.
- **Two themes.** Light is near-black on white with a sky-blue primary. Dark is grey, never
  black: every dark surface is mixed from one variable, `--dark-base` (default `#1a1a1a`).
  `.dark` on `<html>` switches them; the default follows the OS, with a Light/Dark/System
  toggle in Settings (`lib/theme.ts`, pre-painted by `public/theme-init.js`).
- **Colour carries meaning, never alone.** Status is green/amber/red (`success`, `warning`,
  `destructive`) from `lib/status.ts`, always with a `data-status` attribute and an icon or
  text cue (the near ring is also dashed). Each macro has its own `macro-*` colour (swatch,
  goal-less ring); a status colour wins over the macro colour.
- **Touch targets** are at least 44x44 CSS px below `lg`: use the `Button`/`Input` sizes
  from `components/ui/`, never an ad-hoc `h-8`.
- **Overlays:** `components/app/ResponsiveDialog` (drawer below 768px, dialog above; phone
  Back closes it), `AlertDialog` instead of `confirm()`, toasts via `toastStore` (sonner).
- **Never use a native `<select>`** (see Styling Guidelines).
- **Guards:** `internal/ui` `TestClientUsesThemeTokens` (allowlist with reasons in the test) and
  `TestClientHasNoLegacyImports` fail the Go test run on a colour literal or a revived
  `components/legacy`.

### Timezone Handling
- Each user has their own timezone stored in the database
- Your own entry timestamps display in your timezone
- Timezone is auto-detected from client and persisted to DB
- When viewing linked user's entries, entry times show in the CREATOR's timezone (so you see when they actually ate, not what time it was for you)

### Docker Optimization
- 3-stage build: Node (client), Go (binary), Alpine (final ~21MB)
- Go handles signals natively (no dumb-init needed)
- CGO_ENABLED=0 for fully static binary
- Runs as non-root `appuser`

### Kubernetes / Health Checks
- **Liveness endpoint:** `GET /api/livez` - shallow, unconditional 200 whenever the HTTP server can serve; never touches the database or any other dependency (`handler.Livez`)
- **Health endpoint:** `GET /api/health` - checks database connectivity, returns 200 with app info or 503 on failure
- **Liveness probe:** Use HTTP GET to `/api/livez` - restarts container if the process itself is wedged
- **Readiness probe:** Use HTTP GET to `/api/health` - removes pod from service if DB connection fails
- **Why the split matters:** liveness must never depend on an external service. If liveness pinged the database like readiness does, a single Postgres blip would fail the check on every replica at once and kubelet would restart them all simultaneously — a recoverable dependency outage becoming a cluster-wide crashloop that slows recovery instead of helping it. Readiness pulling a pod out of the Service on the same failure is the correct, non-destructive response.
- **Deployment strategy:** RollingUpdate with `maxUnavailable: 0` ensures zero-downtime deployments (old pod stays until new pod is ready)
- **Helm chart:** Includes probes and strategy by default

## CI/CD Pipeline

### GitHub Actions
- **Workflow:** `.github/workflows/build.yml`
- **Registry:** GitHub Container Registry (ghcr.io)
- **Architectures:** linux/amd64 everywhere; linux/arm64 **only for releases** (a dispatched release run or a `v*` tag), built natively on GitHub's `ubuntu-24.04-arm` runner (the self-hosted pool has no binfmt_misc for QEMU). PRs and main pushes build amd64 only. Released images are still multi-arch.

### Automatic Versioning (Conventional Commits)
The CI automatically computes semantic versions based on commit message prefixes:
- `breaking:` or `major:`, a `!` before the colon (`feat!:`), or a `BREAKING CHANGE:` footer in the body → **Major** bump (X.0.0)
- `feat:` or `feature:` or `minor:` → **Minor** bump (x.Y.0)
- `fix:` or `patch:` or `chore:` or `docs:` or `refactor:` → **Patch** bump (x.y.Z)
- No recognized prefix → defaults to **Patch** bump

**Important:** Release tags are created by CI, but only when someone runs the *Build and Push* workflow by hand on `main` (workflow_dispatch). A merge to `main` never tags or releases. Do NOT create version tags manually.

### Branch Behavior
Single trunk since 2026-12-06: `main` is the only integration branch; the `staging` branch is retired.
- push to `main`: builds `ghcr.io/schaurian/schautrack:sha-<8>` (+ moving `main` tag) and publishes the chart `oci://ghcr.io/schaurian/charts/schautrack` as `0.0.<run>` (appVersion `sha-<8>`). ArgoCD `schautrack-staging` tracks `>=0.0.1 <1.0.0`, so https://staging.schautrack.com rolls to it by itself (registry poll, ~3 min). Docs-only pushes outside build.yml's `paths:` filter build nothing.
- *Run workflow* on `main` (workflow_dispatch) = the release: next semver from the commits, multi-arch image + `latest`, chart `<version>`, git tag `vX.Y.Z`, GitHub Release. Production is pinned in the k8s repo and bumped by hand.
- `v*` tag push: rebuilds that version's image and chart (no new tag or release); `latest` moves only if that version is the newest release (`scripts/latest-tag-guard.sh`)
- Re-running a release whose tag already exists re-derives the same version (`next-version.sh` returns the tag on HEAD), skips the tag push and updates the existing release; it never cuts a second release of the same commit
- PRs: build and test with the commit SHA only, push nothing
- Never put `[skip ci]` on a merge to `main`: it skips the staging deploy.

### Jobs
1. `test`: Runs `go test ./...` (gates the pipeline)
2. `compute-version`: Analyzes commits and calculates next version
3. `create-tag`: Creates the git tag (release runs only)
4. `build-and-push`: Builds multi-arch container images
5. `create-manifest`: Creates multi-arch manifest
6. `create-release`: Creates GitHub Release with changelog
7. `publish-helm`: Publishes the Helm chart to oci://ghcr.io/schaurian/charts (0.0.<run> on main pushes, the release version on releases)

## The app (Android and iOS)

The app is Kotlin Multiplatform with Compose Multiplatform in `app/`, its Gradle
root: `app/shared` (data layer and every screen, commonMain plus androidMain /
iosMain seams), `app/androidApp` (the APK) and `app/iosApp` (the XcodeGen Swift
host). Until the move it was `android/`, imported from the separate
`schaurian/schautrack-android` repository with `git filter-repo`, so
`git log --follow` reaches its old commits. App-specific guidance is in
[app/CLAUDE.md](app/CLAUDE.md).

- CI: `.github/workflows/app-ci.yml`, filtered to `app/**`: an `android` job and
  an `ios` job on the self-hosted macOS runner `w7`. `build.yml`, `scans.yml`
  and `chart-lint.yml` use path allowlists without `app/**`, so an app-only
  change runs none of them.
- Release: `.github/workflows/android-release.yml`, manual dispatch only.
- iOS release: `.github/workflows/ios-release.yml`, manual dispatch on `main`
  (`gh workflow run ios-release.yml --ref main`), on w7. Uploads to TestFlight
  with an App Store Connect API key (secrets `ASC_KEY_ID`, `ASC_ISSUER_ID`,
  `ASC_KEY_P8_B64`; cloud-managed signing, no certificate on the runner) via
  `app/fastlane` (`fastlane ios beta`), then tags `ios-vX.Y.Z`. Details:
  [app/CLAUDE.md](app/CLAUDE.md#ios-release-testflight).
- Staging app: `.github/workflows/android-staging.yml`, manual dispatch on `main`
  (`gh workflow run android-staging.yml --ref main`). Publishes the `staging`
  flavor (`to.schauer.schautrack.staging`, server staging.schautrack.com) to
  that package's Play `alpha` track; `contents: read`, never tags.
- **Tags:** Android releases are tagged `android-vX.Y.Z`, iOS releases
  `ios-vX.Y.Z` (each platform versions on its own). Plain `v*` tags are the
  backend's: `scripts/next-version.sh`, `cliff.toml` and `build.yml`'s changelog
  step only read `v[0-9]*`, and a `v*` tag push starts the container/Helm
  release. Never give an app release a `v*` tag.

## Database Schema Notes

**Schema migrations are handled in code** via `ensureXxxSchema()` functions in `internal/database/migrations.go` - no separate migration scripts or Kubernetes Jobs needed.

### Key Tables
- `users`: User accounts with timezone, daily_goal, weight_unit, TOTP settings
- `calorie_entries`: Date-based entries with amounts and optional names
- `weight_entries`: Date-based weight tracking (unique per user per date), with an optional `body_fat` percentage
- `account_links`: Links between users for data sharing (status: `pending` or `accepted` only — declining **deletes** the row)
- `"session"`: PostgreSQL-backed session store. Table name is singular and quoted (reserved word)

### Account Linking
- Maximum 10 linked accounts per user (`handler.MaxLinks`, `internal/handler/settings.go`)
- Bidirectional: if A links to B, B links to A
- Links can have custom labels
- Shared data is read-only (no editing other users' entries)

### AI Providers
- **Unified configuration:** Single `ai_key` and `ai_endpoint` fields work for all providers
- **Supported providers:**
  - **OpenAI:** `https://api.openai.com/v1` (default endpoint)
  - **Claude:** `https://api.anthropic.com/v1`
  - **Gemini:** `https://generativelanguage.googleapis.com/v1beta`
  - **Ollama:** Local/self-hosted via `http://localhost:11434/v1` (API key optional; any OpenAI-compatible server works)
- **No default model in code:** `AI_MODEL` (or the admin panel's model, or the user's own) must name one for OpenAI, Claude and Gemini; `resolveAIConfig` passes it through unchanged.
- **Requests** (`service.CallAIProvider`): a JSON-schema structured output and low reasoning effort where the model takes it (`output_config.effort` on Claude, `reasoning_effort` on OpenAI reasoning models, `thinkingLevel` on Gemini 3+), a 16k output ceiling because thinking tokens count against it, and OpenAI images at `detail: "high"`. A 400 is retried once without the schema and effort, so older models and proxies keep working. Only answer text is parsed (thinking blocks / thought parts skipped); a truncated or refused answer is an error. The calorie total is the model's own when it lies within ±20 % (±2 kcal per g fiber) of 4/4/9/7 (alcohol) of its macros, else the macro sum (`service.ReconcileCalories`).
- **Barcode lookups** are cached in `off_products` (30 days, unknown codes 1 day, stale rows served while OpenFoodFacts fails) so an instance stays under OpenFoodFacts' shared 15 reads/minute. That table holds ODbL data: keep it separate from any other food data.
- **Key precedence** (`resolveAIConfig` in `internal/handler/ai.go`) — the **global key takes precedence over the user's personal key**, not the other way around:
  1. **Global admin key** — used whenever it is set, and it also pins the endpoint and model to the global config. Source order: the `AI_KEY` environment variable overrides the admin-panel `ai_key` setting (`GetEffectiveSetting` in `internal/database/settings.go` treats env as the override and the DB setting as the fallback).
  2. **User personal API key** (encrypted in database) — only honored when **no global key** is configured; the personal key isn't even decrypted otherwise. In that case the global endpoint still applies and the model prefers the user's, falling back to the global one.
- **Custom endpoints:** Users can override default API endpoints for proxies or self-hosted deployments
- **Rate limiting:** Global API key usage can be capped per user per day (configurable via `AI_DAILY_LIMIT`; unlimited by default)

## Public API (`/api/v1`)

A versioned, bearer-token-authenticated REST API for scripts and third-party
integrations. Separate from the session-cookie surface the SPA uses — that one is
unversioned and changes freely; this one is a contract.

### Invariants — do not break these

1. **`/api/v1` accepts bearer tokens ONLY.** A session cookie must never authenticate
   a v1 request. This is what lets the whole surface skip CSRF protection: no ambient
   credential means no forgeable request. `TestV1CookiesAreNotAccepted` asserts it.
2. **The route table and the OpenAPI document must agree.** `handler.MountAPIV1` is the
   only place v1 routes are declared; `internal/openapi.Build()` is the only place they
   are described. `TestV1RoutesMatchSpec` walks the real chi router and fails if either
   side has an endpoint the other lacks. Adding a route means adding a spec entry.
3. **Errors are RFC 9457 problem details** (`application/problem+json`), built via
   `internal/apierr`. Never `ErrorJSON` on a v1 route — that is the legacy
   `{"ok": false}` shape and belongs to the SPA surface only.
4. **Regenerate the docs after any API change:** `go run ./cmd/apidocs`. It writes
   `api/openapi.json` and `docs/api-v1.md`, both committed. `go test ./...` fails when
   they are stale, so CI catches a forgotten regeneration.
5. **Tokens cannot mint tokens.** Token management (`/api/tokens`) lives on the
   session surface and is step-up gated. If a token could create another token, one
   leaked read-only token would escalate to a permanent full-scope one.
6. **Non-idempotent creates must honour `Idempotency-Key`.** Every v1 `POST` is
   wrapped in `withIdempotency` — `POST /entries`, `/entries/copy`, `/entries/{id}/save-as-food`,
   `/todos`, `/saved-foods`, `/saved-foods/{id}/track`, `/link-requests`,
   `/link-requests/{id}/accept`, `/plan/goal/apply-budget`, and `/ai/estimate`
   (via `withIdempotencyLimit`, which buffers up to 10 MB for the photo). If you add another endpoint that creates something, wrap it
   too — a client whose request times out otherwise has to choose between
   double-logging and losing data. The key is claimed with
   `INSERT ... ON CONFLICT DO NOTHING` *before* the handler runs, which is what makes
   concurrent retries safe; don't "simplify" that into a check-then-insert.
   **Every v1 `POST` must pick a side:** `withIdempotency` to honour the header, or
   `rejectIdempotencyKey` to answer 400. Leaving a POST unwrapped is the worst of the
   three — an unknown *header* is not rejected the way an unknown body field is, so
   the caller gets a 201 that looks like retry-safety it does not have.
   `TestEveryV1PostDecidesOnIdempotencyKey` fails the build if a new POST skips the
   choice, and the spec's parameter list is the client-visible half of the same fact.
   Since #852 no route rejects: `idempotencyRejectingPosts` in
   `v1_idempotency_test.go` is empty, and `POST /ai/estimate` honours the key too.
7. **PATCH bodies use `handler.Optional[T]`, never `**T`.** `encoding/json` unmarshals
   an explicit `null` into a pointer as nil — identical to an absent key — so `**T`
   silently turns "clear this field" into "change nothing". `Optional` implements
   `json.Unmarshaler`, which is called for explicit null and not called when absent.
   See `v1_optional_test.go`; this was a real shipped bug.
8. **The served spec's `servers` entry is this instance, never a hardcoded host.**
   `openapi.Build(version, baseURL)` emits exactly one server, `<BASE_URL>/api/v1`
   (relative `/api/v1` when `BASE_URL` is unset). Swagger UI's "Try it out" sends the
   caller's `stk_…` token to `servers[0]`, so a hardcoded host means a self-hoster's
   token goes to someone else's server. The built document is cached **per handler**
   (`V1Handler.spec`), not process-wide, so one instance's host cannot be served to
   another, and nothing request-derived may enter it. `cmd/apidocs` deliberately pins
   `openapi.CanonicalBaseURL` so the committed artifacts stay byte-stable.
   By contrast the `internal/apierr` `type` URIs (`https://schautrack.com/problems/…`)
   are **stable identifiers, not endpoints**: every instance emits the same ones on
   purpose, so clients can compare problem types across hosts. Do not "fix" those.

### Layout

```
internal/apierr/            RFC 9457 problem details (own package: middleware needs it too)
internal/openapi/           the OpenAPI 3.1 document, built as typed Go values; renders as
                            Markdown (docs/api-v1.md) and as the served GET /api/v1/docs
                            HTML page (zero-JS, CSP-clean)
internal/handler/v1_*.go    the v1 handlers; v1_router.go holds the whole route table
internal/handler/mcp.go     /api/mcp (MCP, go-sdk): every tool is an in-process v1 request with
                            the caller's own Authorization header; no token tools
internal/handler/api_tokens.go  session-authed token management
internal/middleware/apiauth.go  RequireAPIToken + RequireScope
internal/service/apitoken.go    scopes, minting, hashing, lookup
cmd/apidocs/                regenerates api/openapi.json + docs/api-v1.md
```

### Scopes

`resource:action` form; a `:write` scope implies the matching `:read`
(`service.ScopeSatisfies`). The grantable set is `service.ScopeDescriptions` — the
single source of truth for the spec, the generated docs, and the token UI's checkbox
list. Adding a scope there makes it appear in all three.

`links:write` (send, accept and remove links, and choose what you share) and
`plan:write` (body metrics and the weight goal) came with the app-parity contract.
A route that touches two resources requires both scopes, chained as two
`RequireScope` calls: `POST /entries/{id}/save-as-food` needs `foods:write` AND
`entries:read`, and `POST /plan/goal/apply-budget` needs `plan:write` AND
`settings:write` (it rewrites the calorie goal). The spec's `Operation.Scope` holds
the first; both are listed in its `security` entry.

Tokens are `stk_` + 32 random bytes base64url, stored as a bare SHA-256 digest.
**Not argon2id, deliberately:** the secret is 256 uniform random bits, so there is
nothing for a KDF to slow down, and argon2 would add ~50 ms of CPU to every request.

## Environment Variables

> Admin-panel settings: an env var always wins; otherwise the `admin_settings` row applies. *Hot* ones are read per request (`GetEffectiveSetting`); *restart* ones are exported into the env at startup by `handler.ApplyAdminSettingsToEnv` and then read by `config.Load` (`TestEveryRestartSettingReachesTheConfig` fails for a restart setting nothing reads). `AI_KEY_ENCRYPTION_SECRET` is deliberately env-only.
>
> Canonical, exhaustive table with all defaults lives in `README.md`. `internal/config/config.go` is the source of truth for what the process reads; a few knobs (`STEP_UP_TTL`, `CAPTCHA_BYPASS`) are read outside the config package and are noted below.

Required:
- `DATABASE_URL`: PostgreSQL connection string

Server / general:
- `PORT`: Port to listen on (default: `3000`)
- `ADMIN_EMAIL`: Email address granted access to the `/admin` page
- `BUILD_VERSION`: Injected during build, displayed in footer (default: `dev`)
- `DB_POOL_MAX_CONNS`: pgxpool size per replica (default: `20`); each replica also holds one LISTEN connection
- `PASSWORD_HASH_CONCURRENCY`: argon2id runs (64 MiB each) allowed at once, the rest queue (default: `GOMAXPROCS`)
- `PPROF_ADDR`: opt-in `net/http/pprof` on its own **loopback-only** listener (default: off; any non-loopback address is refused)

SEO:
- `ROBOTS_INDEX`: Set to `true` to allow search-engine indexing (default: noindex)
- `BASE_URL`: Base URL for SEO meta tags, the OIDC redirect fallback, and the `servers` entry of the served OpenAPI document (auto-detected from request if unset; the OpenAPI document falls back to the relative `/api/v1` instead, which clients resolve against this instance)

Support:
- `SUPPORT_EMAIL`: Contact address in the barcode lookup's User-Agent to OpenFoodFacts (`handler/barcode.go`; falls back to `BASE_URL`, then the project page); not shown to users

Update check / app links (details in README):
- `UPDATE_CHECK_ENABLED`, `UPDATE_PROVIDER`, `UPDATE_REPO`, `UPDATE_BASE_URL`: the footer's newer-release check and the forge it asks
- `ANDROID_PACKAGE_NAME`, `ANDROID_CERT_FINGERPRINTS`: `/.well-known/assetlinks.json` (disabled until a fingerprint is set)
- `IOS_APP_IDS`: `/.well-known/apple-app-site-association` (a malformed entry stops startup)

Features:
- `ENABLE_BARCODE`: Enable barcode scanning via OpenFoodFacts (default: `true`, set `false` to disable)

Registration:
- `ENABLE_REGISTRATION`: `open` (default, anyone can register), `invite` (invite code required) or `closed`/`false` (sign-up closed; invite codes do not work either; `0`/`no`/`off`/`disabled` also close it). Can also be set via admin panel.

Security / rate limiting:
- `TRUST_PROXY`: Trust `X-Forwarded-For`/`X-Real-Ip` headers for rate limiting (default: `true`, set `false` for direct-access deployments without a reverse proxy)
- `RATE_LIMIT_AUTH`: Max auth attempts per IP per **15-minute** window (default: `10`), a **separate** budget each for login (incl. `POST /api/auth/oidc/exchange`), register, and step-up (`loginLimiter`, `registerLimiter`, `stepUpLimiter` in `cmd/server/main.go`, pinned by `TestAuthLimitersAreSplit`), so exhausting one cannot lock an address out of the others
- Every per-IP limiter (and the login-failure captcha counter) buckets IPv6 by **/64** via `clientip.LimitKey`; audit logs keep the full address. A full limiter table evicts (expired, then oldest) instead of refusing new keys. Limits are per replica (in-memory).
- `RATE_LIMIT_STRICT`: Max attempts per IP per **5-minute** window on the strict limiter (forgot/reset password, 2FA reset, email-change request) (default: `5`). AI estimate has its own per-account limiter at the same rate.
- `RATE_LIMIT_API`: Max requests per IP per **minute** on `/api/v1` (default: `120`); also sizes `sessionStartLimiter` on the cookie-less session-creating routes (`/api/csrf`, `/auth/captcha`, passkey login), and `oidcStartLimiter` (own budget, plain-text 429) on `GET /auth/oidc/login`, `/auth/oidc/callback` and `/api/auth/oidc/login`. Rejections are problem+json, not the legacy JSON shape (`middleware.NewProblemRateLimiter`)
- `RATE_LIMIT_API_TOKEN`: Max requests per **token** per minute on `/api/v1` (default: `60`, `middleware.NewTokenRateLimiter`). Three limiters run: per-IP outside the sub-router (the only thing that can throttle unauthenticated traffic), per-token inside it below `RequireAPIToken`, and — on `POST /ai/estimate` and `GET /barcode/{code}` only — a per-**account** limiter sized to the operation (`middleware.NewUserRateLimiter`, `V1Handler.AILimiter`/`BarcodeLimiter`), because those two reuse the app's expensive handlers and would otherwise be reachable 60x faster through a token than through the UI. Per account, not per token: tokens are free to mint. All set `Retry-After` and reject with problem+json.
- `RATE_LIMIT_LINK_REQUEST`: Max link requests per **account** per **hour** (default: `10`). One `middleware.NewAccountRateLimiter` instance guards both `POST /settings/link/request` and `POST /api/v1/link-requests` (`V1Handler.LinkRequestLimiter`), so the two surfaces share a budget; it keys on the token's user or the session user and rejects in each surface's own shape. The distinct "no account for that email" answer is kept on purpose — the limit is the enumeration mitigation. `cmd/server/routes_link_ratelimit_test.go` pins the wiring.
- `RATE_LIMIT_BARCODE`: Max barcode lookups per minute, per IP in the app and per account on `GET /api/v1/barcode/{code}` (default: `30`)
- `LOGIN_CAPTCHA_GLOBAL_THRESHOLD`: Failed logins per account email or IP (15-minute window) before login demands a captcha (default: `3`; read in `handler/login_failures.go`)
- `STEP_UP_TTL`: Grace window after fresh primary auth during which sensitive auth-method changes are accepted without re-prompting. Any `time.ParseDuration` value (default: `30m`; read in `internal/session/store.go`)
- `CAPTCHA_BYPASS`: **Test-only** — when `true`, any non-empty captcha answer passes. Set only in the E2E harness (`compose.test.yml`); never in production.

SMTP (transactional email — powers password reset, email verification, email change, and 2FA reset):
- `SMTP_HOST`: SMTP server hostname (SMTP is considered configured when `SMTP_HOST` and `SMTP_FROM` are both set)
- `SMTP_PORT`: SMTP port (default: `587`)
- `SMTP_USER`: SMTP username
- `SMTP_PASS`: SMTP password
- `SMTP_FROM`: From address for emails (required alongside `SMTP_HOST` to enable SMTP; used verbatim by `service/email.go`)
- `SMTP_SECURE`: Set to `true` for implicit SSL/TLS (default: `false` / STARTTLS)

OIDC / SSO (single provider — enabled when `OIDC_ISSUER`, `OIDC_CLIENT_ID`, and `OIDC_CLIENT_SECRET` are all set):
- `OIDC_ISSUER`: OIDC issuer URL (e.g. `https://accounts.google.com`)
- `OIDC_CLIENT_ID`: OAuth2 client ID
- `OIDC_CLIENT_SECRET`: OAuth2 client secret
- `OIDC_LABEL`: Login button label (default: capitalized brand derived from the issuer host, else `SSO`)
- `OIDC_REQUIRE_INVITE`: Require an invite code for OIDC registration (default: `false` — OIDC bypasses invite-only mode)
- `OIDC_REDIRECT_URL`: OAuth2 callback URL (auto-built as `<BASE_URL>/auth/oidc/callback` when unset)

Passkeys / WebAuthn (enabled when `PASSKEYS_RP_ID` is set):
- `PASSKEYS_RP_ID`: Relying Party ID — your domain (e.g. `schautrack.com`)
- `PASSKEYS_RP_NAME`: Display name shown in passkey dialogs (default: `Schautrack`)
- `PASSKEYS_RP_ORIGINS`: Comma-separated allowed origins for multi-domain setups

AI Configuration (Global Fallbacks):
- `AI_PROVIDER`: Default AI provider (`openai`, `claude`, `gemini`, or `ollama`)
- `AI_KEY`: Global API key; when set it takes precedence over every user's personal key
- `AI_KEY_ENCRYPTION_SECRET`: 64 hex characters (`openssl rand -hex 32`) that encrypt personal API keys. Without a valid one `POST /settings/ai` refuses a key (never stores plaintext) and `/api/settings` reports `aiKeyStorageAvailable: false`; plaintext keys from older versions are encrypted at startup once it is set (`service.EncryptPlaintextAIKeys`)
- `AI_ENDPOINT`: Optional custom endpoint override (leave blank to use provider defaults)
- `AI_MODEL`: Optional model override (e.g., `gpt-4o`, `claude-haiku-5-5`, `gemma3:12b`)
- `AI_DAILY_LIMIT`: Daily AI request limit per user when using global key (default: unlimited; the Helm chart sets it to 10)

## Development Workflow

### Branch Strategy
**IMPORTANT:** Never commit directly to `main`. Work on a feature branch off `main` and open a PR against `main`. The `staging` branch is retired (2026-12-06); do not base work on it.

### Local Development
```bash
docker compose -f compose.dev.yml up -d --build
```
- Web app: http://localhost:3000
- PostgreSQL: localhost:5432
- Database schema is created by the app's startup migrations (`db/init.sql` is intentionally a no-op)
- Go build: `go build ./cmd/server/`
- Tests: `go test ./...`

### Deployment
1. Merge a PR to `main`: CI builds `sha-<8>` and staging.schautrack.com deploys it by itself
2. Verify on staging
3. Release: run *Build and Push* by hand on `main` (creates `vX.Y.Z`, the image, the chart and the GitHub Release)
4. Production: bump `schautrack-prod` in the k8s repo by hand
5. **Every release (web or Android): regenerate and publish the pictures everywhere** — `docs/screenshots` + README, schautrack.com (`gh-pages`), and the Google Play listing. Dark mode only, real captures of the seeded demo account, never a personal or production account. Run it on w0 with its emulator ([docs/screenshots/README.md](docs/screenshots/README.md#regenerate-on-w0) has the full script):
   ```bash
   # on w0, in a clone at the released sha: stack on :3001 + seed + web captures (Playwright image)
   COMPOSE_PROJECT_NAME=schautrack-pics docker compose -f compose.test.yml -f <override dropping mailpit's host port> up -d --build --wait
   docker run --rm --network host --user 1000:1000 --group-add <docker gid> -e HOME=/tmp -e COMPOSE_PROJECT_NAME=schautrack-pics \
     -v /var/run/docker.sock:/var/run/docker.sock -v /usr/bin/docker:/usr/bin/docker:ro -v "$PWD":/work -w /work \
     mcr.microsoft.com/playwright:v<@playwright/test version>-noble sh -c 'npm ci --ignore-scripts && npx tsx scripts/demo-seed.ts && npx tsx scripts/screenshots.ts'
   # Android: staging debug + test APK, then the capture flow on the w0 emulator (never bare adb on w0)
   (cd app && ./gradlew :androidApp:assembleStagingDebug :androidApp:assembleStagingDebugAndroidTest)
   ~/bin/schautrack-emu up && ANDROID_SERIAL=emulator-5584 PATH=$HOME/Android/Sdk/platform-tools:$PATH sh scripts/android-shots.sh ../droid http://10.0.2.2:3001
   # Play frames + feature graphic (same Playwright image), then the website set into a gh-pages clone
   npx tsx scripts/store-frames.ts ../droid && sh scripts/site-shots.sh ../site ../droid
   ```
   Then: a `docs:` PR with the images, a PR against `gh-pages` (update `width`/`height` and alt texts that no longer match), and upload `app/fastlane/metadata/android/en-US/images/phoneScreenshots/1..6.png` + `featureGraphic.png` in Play Console (Store presence > Main store listing; delete the old ones first). Look at every image before committing.

**IMPORTANT:** Never push directly to main, and never cut a release or touch production without the user's go-ahead.

## Code Patterns

### Timezone Usage
```go
// Get viewer's timezone (for your own entries)
tz := getUserTimezone(r, user) // checks user.Timezone, then X-Timezone header/cookie

// Format timestamps in viewer's timezone (own entries)
timeStr := service.FormatTimeInTz(entry.CreatedAt, tz)

// For linked users, entry times show in the CREATOR's timezone
displayTz := targetUser.Timezone // or "UTC" if nil
```

### SSE for Real-time Updates
- Endpoint: `/events/entries`
- Broker in `internal/sse/broker.go` holds per-user channels **per instance**, and
  fans events out across instances via Postgres `LISTEN`/`NOTIFY` (channel
  `schautrack_events`) — a user's stream and the write that should update it
  routinely land on different replicas. Local-only delivery is the fallback when
  Postgres is unreachable or the payload exceeds the 8000-byte NOTIFY limit
- Sends updates when entries are added/modified/deleted
- Client reconnects automatically on disconnect
- Concurrent streams are capped per account **per instance**: 20 on `/events/entries`
  (`sse.MaxWebStreamsPerAccount`), 10 on `/api/v1/events` (`handler.MaxV1EventStreams`,
  problem type `too-many-streams`), each surface its own budget. The count is derived
  from the broker's subscriber map, so a disconnect frees the slot
- Used for keeping linked user views in sync
- See [docs/architecture.md](docs/architecture.md#realtime-updates) for the full flow

## Common Tasks

### Adding a New Feature
1. Schema changes go in `internal/database/migrations.go` only (`db/init.sql` is intentionally empty — migrations are the single source of truth)
2. Add migration in `internal/database/migrations.go`
3. Add service logic in `internal/service/`
4. Add HTTP handler in `internal/handler/`
5. Wire route in `cmd/server/main.go`
6. Create/update React components in `client/src/`
7. **Write tests** for any new or changed logic (see Testing below)
8. Test locally with `docker compose up -d --build`
9. Open a PR against `main`; once merged, check it on staging.schautrack.com
10. Releases are cut by hand (see Deployment)

### Testing
**Always write tests** when adding or changing functionality. Tests use Go's standard `testing` package and run with `go test ./...`.

- **Pure functions** (utils, parsers, validators): Table-driven unit tests in `*_test.go` files alongside the code
- **Session/CSRF**: Test with `httptest.NewRequest` and mock sessions
- **Handlers**: Use `httptest.NewRecorder` + chi router
- **Run tests before committing** — `go test ./...`
- **CI runs tests too** — the `test` job in GitHub Actions gates the build pipeline

### Styling Guidelines
- Build from the shadcn/ui primitives in `components/ui/` and the app patterns in
  `components/app/` (`PageHeader`, `EmptyState`, `ErrorState`, `PageSkeleton`,
  `LoadingButton`). Copies of class strings drift; compose the primitives instead.
- Mobile first; the shell switches from bottom nav to sidebar at `lg`.
- **Never use a native `<select>`.** Use the Radix `Select` in `components/ui/select.tsx`
  — a native `<select>` renders an OS popup that ignores the theme. Pair it with a
  sibling `<label>`, never a wrapping one: Radix renders a button, and a `<label>`
  around a button associates with nothing and can double-fire the click. The trigger
  and items carry `data-value`, which `e2e/fixtures/select.ts` drives. Enforced by
  `TestClientUsesTheSharedSelect` in `internal/ui/client_controls_test.go`, which fails
  the build on a raw `<select>` outside `components/ui/`.

## Performance Considerations

- Database queries use parameterized statements via pgx (SQL injection prevention)
- Session store in PostgreSQL with in-memory prune loop
- Settings cache with 1-minute TTL (`internal/database/settings.go`); an admin write is announced on `schautrack_events` so every replica drops its cache at once (`SettingsCache.SetPublisher` / `Broker.SetSettingsInvalidator`), and a listener reconnect flushes it. The TTL is only the fallback when an announcement is missed
- Load test and capacity figures: [docs/load-testing.md](docs/load-testing.md) (`scripts/loadtest/run.sh`, not in CI). Every argon2id hash/verify goes through `service.WithPasswordHashSlot`, and an activity broadcast is one `NOTIFY` for all recipients
- Static assets served with Go's `http.FileServer`
- Efficient SQL indexes on foreign keys and lookup columns
- 3-stage Docker build: ~21MB final image (vs 171MB with Node)

## Security Notes

- TOTP 2FA implementation using `pquerna/otp`. Each code is single-use: the accepted 30-second step is stored in `users.totp_last_step` and only a newer step is accepted (`service.ConsumeTOTP`)
- Passkeys require user verification (PIN/biometric) on registration, login and step-up; a presence-only assertion is refused. That is what lets passkey login skip the TOTP step
- Account recovery (password reset, 2FA reset) revokes every API token of the account along with its sessions; a password change from Settings revokes them when `revoke_api_tokens` is true (the web form's default, unticked by the user to keep scripts). Absent means false so an app changing the password with its own token does not sign itself out
- The captcha is drawn as distorted stroke paths (no text nodes) and is a speed bump only; the per-IP limiters and login-failure counters are the real bound on automated attempts
- Passwords hashed with argon2id (legacy bcrypt supported for migration)
- Session cookies: httpOnly, secure (auto from X-Forwarded-Proto), sameSite: lax
- CSRF protection via session-stored token + constant-time comparison
- Input validation on all user-submitted data
- Runs as non-root user in container
- Security headers via custom middleware (CSP, HSTS, etc.)

## Things to Remember

1. **Own entries:** use the viewer's timezone for timestamps. **Linked user entries:** use the creator's timezone (shows when they actually ate)
2. **Never** commit `.env` files or secrets
3. **Always** test Docker builds after structural changes
4. **Use** Kaniko for CI builds (not Docker-in-Docker)
5. **Keep** backend code in `cmd/` and `internal/` directories
6. **Keep** every colour on the theme tokens, with a light and a dark value; never pure black in dark
7. **Never** push directly to main or cut a release - user handles releases and production
8. **Never** commit directly to main - always a feature branch and a PR against main
9. **Footer quote:** "One day at a time"
10. **Always** write tests for new or changed logic
11. **Never** change the calorie input `inputmode` — it must stay `inputmode="tel"` to show the numeric keypad on mobile
12. **Never** use `eval()` or `Function()` in client-side code — CSP blocks `unsafe-eval`. Use safe parsers instead
13. **Run** `go test ./...` before committing Go changes
14. **Session cookie** is `schautrack.sid`
