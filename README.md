# Schautrack

[![Build Status](https://github.com/schaurian/schautrack/actions/workflows/build.yml/badge.svg)](https://github.com/schaurian/schautrack/actions)
[![GitHub Release](https://img.shields.io/github/v/release/schaurian/schautrack)](https://github.com/schaurian/schautrack/releases)
[![License](https://img.shields.io/github/license/schaurian/schautrack)](LICENSE)
[![Docker Pulls](https://img.shields.io/badge/docker-ghcr.io-blue)](https://github.com/schaurian/schautrack/pkgs/container/schautrack)

Schautrack is a self-hostable, open-source nutrition tracker — log calories, macros, and weight, set goals, and share progress with friends.

![Schautrack in dark mode on a desktop and two phones: the Today screen with the calorie ring, macro bars, todos and this week's rings, and the Add food sheet](docs/screenshots/hero.png)

## Goals

Tracking nutrition is tedious. But it helps you reach your goals.

Schautrack is built to stay out of your way. Log calories and macros, set goals, and let AI estimate from photos. Simple as that.

## Features

- Log calories and macros (protein, carbs, fat, fiber, sugar)
- Saved foods for one-tap quick-add of frequent meals
- Daily goals with color-coded progress tracking
- AI-powered nutrition estimation from food photos or a meal described in words, typed or dictated (OpenAI, Claude, Gemini, or Ollama)
- Barcode scanning via OpenFoodFacts
- Weight tracking with unit preference (kg/lbs)
- Optional body-fat percentage per weigh-in — lean/fat mass, category bands, and a Katch-McArdle calorie budget that beats the height/age estimate
- Weight-loss planner: set a goal weight, get a personalized calorie budget (BMR/TDEE), timeline projection, and progress tracking
- Daily notes and recurring todos with streak tracking
- Account linking to share data with friends — granular, opt-in, read-only per category (nutrition, weight, todos, daily notes)
- Two-factor authentication (TOTP) with backup codes
- Brute-force protection with CAPTCHA challenges on login, registration, and verification-email resend
- Invite-only registration mode
- Welcome tour on first login, replayable any time from Settings
- Real-time updates via Server-Sent Events (SSE)
- Public REST API with scoped personal access tokens ([docs](docs/api-v1.md))
- MCP endpoint for AI assistants such as Claude, on the same tokens ([setup](docs/mcp.md))
- Docker and Kubernetes ready (~21MB image)
- Android app on Google Play

## Android App

<a href="https://play.google.com/store/apps/details?id=to.schauer.schautrack"><img src="https://play.google.com/intl/en_us/badges/static/images/badges/en_badge_web_generic.png" alt="Get it on Google Play" height="80"></a>

The app's source lives in this repository under [`app/`](app/), Kotlin
Multiplatform for Android and iOS (it was previously the separate
`schautrack-android` repository; its full history was imported). See
[app/README.md](app/README.md) for building it:

```bash
cd app
./gradlew :androidApp:assembleProdDebug   # Android
app/iosApp/build.sh --simulator            # iOS (macOS, from the repo root)
```

### Android App Links

The server serves a [Digital Asset Links](https://developers.google.com/digital-asset-links/v1/getting-started)
file at `/.well-known/assetlinks.json` so that `https://` links to your domain
open directly in the app (App Links verification; also used for TWA validation).

The endpoint stays disabled (404) until you provide your app's SHA-256
signing-certificate fingerprint(s), which are **specific to your build** and must
not be copied from elsewhere:

- `ANDROID_CERT_FINGERPRINTS` — comma-separated fingerprint(s) in `AA:BB:...:FF`
  form. Find them in the Play Console under **Test and release → App integrity →
  App signing**, or from your keystore with
  `keytool -list -v -keystore <keystore> -alias <alias>`.
- `ANDROID_PACKAGE_NAME` — defaults to `to.schauer.schautrack`; override for a
  fork with a different published package.

## Quickstart (Docker)

```bash
mkdir schautrack && cd schautrack
curl -O https://raw.githubusercontent.com/schaurian/schautrack/main/compose.yml
curl -O https://raw.githubusercontent.com/schaurian/schautrack/main/.env.example
mv .env.example .env
# Random database password (it goes into both POSTGRES_PASSWORD and
# DATABASE_URL, which must match) and the secret that encrypts users' personal
# AI keys. The guards stop here if openssl printed nothing.
DB_PASSWORD=$(openssl rand -hex 24); : "${DB_PASSWORD:?openssl failed}"
AI_SECRET=$(openssl rand -hex 32); : "${AI_SECRET:?openssl failed}"
sed -i -e "s|schautrack:schautrack@db|schautrack:${DB_PASSWORD}@db|" \
  -e "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=${DB_PASSWORD}/" \
  -e "s/^AI_KEY_ENCRYPTION_SECRET=.*/AI_KEY_ENCRYPTION_SECRET=${AI_SECRET}/" .env
docker compose up -d
```

App is available at http://localhost:8080.

Next steps — the first admin account (`ADMIN_EMAIL`), HTTPS behind Caddy, nginx
or Traefik, email, SSO, passkeys, backups, upgrades and troubleshooting — are in
**[docs/self-hosting.md](docs/self-hosting.md)**. After editing `.env`, apply it
with `docker compose up -d`; `docker compose restart` keeps the old values.

> **Upgrading from an earlier `compose.yml`?** The database volume now mounts at
> `/var/lib/postgresql` instead of `/var/lib/postgresql/data` (required for the
> PostgreSQL 18 image to persist data). If your `db` container is still running
> with data, back it up **before** pulling the new `compose.yml`, and restore it
> into the new stack before the app starts:
>
> ```bash
> docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom' > schautrack-backup.dump
> # update compose.yml, then:
> docker compose up -d --wait db
> docker compose exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner --exit-on-error' < schautrack-backup.dump
> docker compose up -d
> ```
>
> The single quotes matter: the variables are set inside the container, not in
> your shell. See [Backups](docs/self-hosting.md#backups).

## Kubernetes (Helm)

A Helm chart is available for Kubernetes deployments with bundled PostgreSQL.
It is published to GHCR as an OCI artifact (there is no `helm repo add`; the old
helm.schautrack.com repository is gone):

```bash
helm install schautrack oci://ghcr.io/schaurian/charts/schautrack \
  --version <release> \
  --set postgresql.auth.password="$(openssl rand -base64 16)"
```

Always pass `--version` with a release number (see
[Releases](https://github.com/schaurian/schautrack/releases)). The same package
also carries `0.0.<n>` charts built from every commit on `main` for the staging
instance; those are development builds, and without `--version` Helm may pick
one. Releases are published there from the first release after 2.9.1; for 2.9.1
and older, install from a source checkout at the release tag (see the chart
documentation).

See [Helm Chart Documentation](helm/schautrack/README.md) for Ingress, TLS, external databases, AI configuration, and all parameters.

### Development Setup

To build from source instead of using pre-built images:

```bash
git clone https://github.com/schaurian/schautrack.git
cd schautrack
cp .env.example .env
docker compose -f compose.dev.yml up --build
```

## Environment Variables

Integer settings (`AI_DAILY_LIMIT`, `SMTP_PORT`, the `RATE_LIMIT_*` limits) must be whole numbers; a value such as `ten` stops startup with an error naming the variable instead of silently falling back to the default.

Settings follow a strict priority hierarchy: **environment variables** > **admin panel** (`/admin`) > **user preferences**. When a higher-priority source sets a value, lower-priority sources are ignored and their UI controls are disabled. Admin-panel settings marked *restart* (SMTP, OIDC, passkeys, `TRUST_PROXY`, `STEP_UP_TTL`, `RATE_LIMIT_AUTH`, `BASE_URL`, `ROBOTS_INDEX`, `SUPPORT_EMAIL`) are read at startup, so a change takes effect after the next restart; the others apply at once on every replica (within a minute at worst, if a replica misses the change notification). `AI_KEY_ENCRYPTION_SECRET` is environment-only.

### Required

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | *(empty)* | PostgreSQL connection string (e.g. `postgresql://user:pass@host:5432/db`) |

### General

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `3000` | Port to listen on |
| `ADMIN_EMAIL` | *(empty)* | Email that gets access to `/admin` page. Register that account first; there is no built-in admin user. |
| `SUPPORT_EMAIL` | *(empty)* | Contact address sent in the User-Agent of barcode lookups to OpenFoodFacts, as their API terms ask (falls back to `BASE_URL`, then the project page). Not shown to users. |
| `BASE_URL` | *(auto-detect)* | Public URL of the instance (e.g., `https://schautrack.example.com`), for SEO meta tags, the API docs and the OIDC callback. Auto-detects from the request for SEO if not set, but **OIDC needs it** (or `OIDC_REDIRECT_URL`). |
| `DB_POOL_MAX_CONNS` | `20` | Database connections per replica. Each replica also holds one more for the realtime `LISTEN`, so keep `(replicas + 1) × (DB_POOL_MAX_CONNS + 1)` (the `+ 1` replica is the one a rolling update adds) below the server's `max_connections`, minus its reserved slots. See [docs/load-testing.md](docs/load-testing.md). |
| `PASSWORD_HASH_CONCURRENCY` | *(CPU limit)* | How many password hashes or checks (argon2id, 64 MiB each) may run at once; the rest queue. Defaults to `GOMAXPROCS`, which follows the container's CPU limit. Peak memory for logins is about this × 64 MiB. |
| `PPROF_ADDR` | *(off)* | Serve Go's `net/http/pprof` on its own listener at this **loopback** address (e.g. `127.0.0.1:6060`); any other address is refused. Reach it with `kubectl port-forward` or `docker exec`. For load tests; leave unset in production. |

### AI Features

Nutrition estimation from a photo, or from a meal described in words ("two eggs, a slice of rye bread with butter, black coffee"; the phone keyboard's dictation works for speaking it), with support for OpenAI, Claude, Gemini, and Ollama. A description comes back as foods with grams you can correct before logging, and counts as one estimate against the same daily limit as a photo.

> **Configuration priority:** Environment variables > admin panel settings > user settings. When a global AI key is set (`AI_KEY` or the admin panel), it is used for everyone and personal keys are ignored; the global endpoint and model apply too. Users can bring their own API key only when no global key exists, and only when `AI_KEY_ENCRYPTION_SECRET` is set: without it the server refuses to store personal keys, and Settings says so.

| Variable | Default | Description |
|----------|---------|-------------|
| `AI_PROVIDER` | *(empty)* | AI provider to use: `openai`, `claude`, `gemini`, or `ollama`. Required to enable AI features. |
| `AI_KEY` | *(empty)* | Global API key (used by all users; overrides personal keys) |
| `AI_KEY_ENCRYPTION_SECRET` | *(empty)* | 64 hex characters (`openssl rand -hex 32`) that encrypt users' personal API keys. Without it personal keys cannot be saved. Keys an older version stored in plaintext are encrypted on the first start with it set. Changing it orphans every saved personal key. |
| `AI_ENDPOINT` | *(empty)* | Custom endpoint override (e.g., `http://your-ollama-host:11434/v1`). Leave blank to use provider defaults. |
| `AI_MODEL` | *(empty)* | Specify AI model to use (e.g., `gpt-4o`, `claude-haiku-5-5`, `gemini-3.6-flash`, `gemma3:12b`). Required for OpenAI, Claude, and Gemini. |
| `AI_DAILY_LIMIT` | *(unset → unlimited)* | Daily limit for AI requests per user when using global key (`0` or unset = unlimited). The app applies **no** limit unless this is set via env or the admin panel. Note: the Helm chart sets this to `10` by default. |

**Note:** Ollama models must be downloaded before use. The docker-compose setup automatically pulls the model specified in `AI_MODEL`. Models specified only in API requests will fail if not pre-downloaded.

### SMTP (Transactional Email)

Configuring SMTP enables all transactional email flows: password reset, registration email verification, email-change verification, and 2FA reset. Without SMTP configured, none of these flows can deliver their codes.

| Variable | Default | Description |
|----------|---------|-------------|
| `SMTP_HOST` | *(empty)* | SMTP server hostname |
| `SMTP_PORT` | `587` | SMTP port |
| `SMTP_USER` | *(empty)* | SMTP username |
| `SMTP_PASS` | *(empty)* | SMTP password |
| `SMTP_FROM` | *(empty)* | From address for emails, as a bare address (`noreply@example.com`, not `Name <noreply@example.com>`; that form stops startup). **Required**: SMTP stays disabled unless both `SMTP_HOST` and `SMTP_FROM` are set. |
| `SMTP_SECURE` | `false` | Set to `true` for SSL/TLS |

### Features

| Variable | Default | Description |
|----------|---------|-------------|
| `ENABLE_BARCODE` | `true` | Enable barcode scanning via OpenFoodFacts. Set `false` (or `0` / `no` / `off`, any case) to disable. |
| `ENABLE_REGISTRATION` | `open` | `open` (anyone can register), `invite` (an invite code is required) or `closed` / `false` (sign-up closed; invite codes do not work either). Also configurable via `/admin`. |
| `UPDATE_CHECK_ENABLED` | `true` | Check GitHub (`api.github.com`) for a newer release so the footer can flag an outdated instance. Set `false` to opt out of the outbound request — recommended for privacy-sensitive or air-gapped self-hosts. |
| `UPDATE_PROVIDER` | `github` | Which forge hosts the release feed the check reads. `github` or `gitlab`. |
| `UPDATE_REPO` | `schaurian/schautrack` | The `owner/name` the check asks about. Point it at your own fork to track your releases rather than upstream's. |
| `UPDATE_BASE_URL` | _(empty)_ | API base for a self-hosted forge, e.g. `https://gitlab.example.com/api/v4`. Empty means the provider's public API. |

### OIDC (Single Sign-On)

Generic OpenID Connect — works with Google, Microsoft, GitHub, GitLab, Apple, Keycloak, Authentik, Authelia, Zitadel, or any OIDC-compliant provider. Users are auto-created on first login and auto-linked by email to existing accounts.

| Variable | Default | Description |
|----------|---------|-------------|
| `OIDC_ISSUER` | *(empty)* | OIDC issuer URL (e.g., `https://accounts.google.com`). **Enables OIDC when set.** |
| `OIDC_CLIENT_ID` | *(empty)* | OAuth2 client ID |
| `OIDC_CLIENT_SECRET` | *(empty)* | OAuth2 client secret |
| `OIDC_LABEL` | *(derived)* | Button label. Defaults to a capitalized brand name inferred from the issuer host. |
| `OIDC_REQUIRE_INVITE` | `false` | Require invite code for OIDC registration (default: OIDC bypasses invite-only) |
| `OIDC_REDIRECT_URL` | *(auto)* | Callback URL. Auto-built as `<BASE_URL>/auth/oidc/callback` when unset; with neither set, the provider rejects the sign-in. |

A logo is auto-selected from a small bundled set (Google, Microsoft, GitHub, GitLab, Apple, Keycloak, Authentik, Authelia, Zitadel) when the issuer URL contains the brand name. Otherwise the button shows text only.

**Example (Google):**
```env
OIDC_ISSUER=https://accounts.google.com
OIDC_CLIENT_ID=123456.apps.googleusercontent.com
OIDC_CLIENT_SECRET=GOCSPX-...
```

Add `https://<your-domain>/auth/oidc/callback` as an authorized redirect URI in your provider's OAuth client.

### Passkeys

WebAuthn-based passwordless login with biometric verification. Users can register up to 10 passkeys and use them as their primary login method. Passkeys skip 2FA since they are inherently multi-factor.

| Variable | Default | Description |
|----------|---------|-------------|
| `PASSKEYS_RP_ID` | *(empty)* | Relying Party ID — your domain only (e.g., `schautrack.example.com`; a scheme, port or path stops startup). Needs HTTPS. **Enables passkeys when set.** |
| `PASSKEYS_RP_NAME` | `Schautrack` | Display name shown in passkey dialogs |
| `PASSKEYS_RP_ORIGINS` | `https://<RP_ID>` | Allowed origins (comma-separated, for multi-domain setups) |

### Security

| Variable | Default | Description |
|----------|---------|-------------|
| `TRUST_PROXY` | `true` | Trust `X-Forwarded-For` / `X-Real-Ip` headers for rate limiting. Set `false` for direct-access deployments without a reverse proxy. |
| `RATE_LIMIT_AUTH` | `10` | Max authentication attempts per 15 minutes per IP, counted **separately** for login (including the SSO app exchange), registration, and step-up re-authentication, so using up one does not lock out the others. Every per-IP limit buckets IPv6 by /64, and every limit is per replica (in-memory). |
| `RATE_LIMIT_STRICT` | `5` | Max requests per 5-minute window per IP on sensitive endpoints (password-reset request/confirm, 2FA reset, email-change request), and per **account** on AI estimate (a separate budget). Also caps `POST /api/v1/ai/estimate`, there per **account** — otherwise a token would be a 60x cheaper route to the same paid provider than a browser. |
| `RATE_LIMIT_API` | `120` | Max requests per minute per **IP** on the public API (`/api/v1`), and on the unauthenticated routes that start a session (`/api/csrf`, `/auth/captcha`, passkey login), and, as a separate budget, on the SSO redirects (`/auth/oidc/login`, `/auth/oidc/callback`, `/api/auth/oidc/login`). The outer guard: it is the only limit that can throttle an unauthenticated flood. Set well above the auth limiters — a script syncing a day of entries makes dozens of calls in a burst. |
| `RATE_LIMIT_API_TOKEN` | `60` | Max requests per minute per **token** on `/api/v1`. The limit that matters for a legitimate client: per-IP alone means everyone behind one CGNAT shares a bucket. Both limits return `429` with `Retry-After`. The two endpoints that cost real resources — `POST /ai/estimate` and `GET /barcode/{code}` — are additionally capped per **account** at the app's own rates (`RATE_LIMIT_STRICT` and `RATE_LIMIT_BARCODE`); minting more tokens does not raise those. |
| `RATE_LIMIT_LINK_REQUEST` | `10` | Max link requests per **hour** per **account**, one budget shared by the app's link form and `POST /api/v1/link-requests`. A link request says whether an email has an account, so this is what keeps it from being an address-enumeration oracle. Rejections return `429` with `Retry-After`. |
| `RATE_LIMIT_BARCODE` | `30` | Max barcode lookups per minute, applied per IP on the app's own route and per **account** on `GET /api/v1/barcode/{code}`. One value for both so the public API cannot become the cheaper path to the same third-party database. Raise it if your users hit `429` while scanning. |
| `LOGIN_CAPTCHA_GLOBAL_THRESHOLD` | `3` | Failed-login count per account email or client IP (cross-session, 15-minute window) at which login demands a captcha. The per-session threshold stays fixed at 3. Raise only in test harnesses where all clients share one IP (read in `internal/handler/login_failures.go`, outside the config package). |
| `STEP_UP_TTL` | `30m` | Grace window after fresh primary auth during which sensitive auth-method changes (delete passkey, disable 2FA, change password/email, etc.) are accepted without re-prompting. Any `time.ParseDuration` value. |

**CAPTCHA:** A self-generated SVG CAPTCHA guards against brute-force and abuse. It is always required to complete registration and to resend a verification email, and is triggered on login after 3 failed attempts (counted per session, per account, and per client IP). No third-party CAPTCHA service or key is needed — it works out of the box.

> **`CAPTCHA_BYPASS`** (default: unset) — a **test-only** escape hatch. When set to `true`, `VerifyCaptcha` accepts *any* non-empty answer, disabling CAPTCHA protection entirely. It exists so the end-to-end test suite (`compose.test.yml`) can drive auth flows headlessly. **Never set this in production** — doing so removes all brute-force protection from login and registration.

**Sessions:** there is no session signing or encryption key, and none is needed. Sessions are server-side — the cookie carries only a session ID of 32 bytes from `crypto/rand`, and all session data lives in the `session` table. Authenticity is "this row exists", so there is nothing to sign and no key to rotate. (A signed-cookie design needs one because the cookie carries the session data itself; this one does not.) The cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` whenever the request arrives over TLS or with `X-Forwarded-Proto: https`.

Consequently, **restarting the app or changing configuration does not log anyone out.** Sessions are invalidated by deleting their rows, which the app does automatically on every credential change — password reset and change, disabling or resetting 2FA, email change, and account deletion. A login additionally issues a fresh session ID and deletes the old row, so a session fixed before login cannot survive it. To end every session for an account out of band, delete its rows directly:

```sql
DELETE FROM "session" WHERE (sess::jsonb->>'userId')::int = <user_id>;
```

Earlier releases required a `SESSION_SECRET` environment variable. It was a leftover from the Node backend, where `express-session` used it to HMAC-sign the session cookie; the Go rewrite never read it. It has been removed, and setting it now has no effect. The Helm chart still accepts `config.sessionSecret` so existing values files keep validating, but ignores it.

### Removed: legal pages

Earlier releases could serve `/imprint`, `/privacy` and `/terms` pages and ask for terms and health-data consent at registration, configured through `ENABLE_LEGAL`, `IMPRINT_URL`, `IMPRINT_ADDRESS` and `IMPRINT_EMAIL`. The pages, the consent step and these variables have been removed; setting them now has no effect. The Helm chart still accepts `config.enableLegal`, `config.imprintUrl`, `config.imprintAddress` and `config.imprintEmail` so existing values files keep validating, but ignores them.

### SEO / Deployment

| Variable | Default | Description |
|----------|---------|-------------|
| `ROBOTS_INDEX` | `false` | Set to `true` to allow search engine indexing (default: noindex for self-hosters) |
| `ANDROID_PACKAGE_NAME` | `to.schauer.schautrack` | Package name published in `/.well-known/assetlinks.json` for Android App Links. |
| `ANDROID_CERT_FINGERPRINTS` | *(empty)* | Comma-separated SHA-256 signing-cert fingerprint(s) (UPPER:CO:LON form) for App Links. **Deployment-specific** — see [Android App Links](#android-app-links). Empty disables `/.well-known/assetlinks.json`. |
| `IOS_APP_IDS` | *(empty)* | Comma-separated iOS App IDs (`TEAMID.bundle.id`) for `/.well-known/apple-app-site-association` (passkeys and invite links in the iOS app). **Deployment-specific**; empty disables the endpoint, a malformed entry stops startup. |

## Public API

Schautrack has a versioned public API at `/api/v1` for scripts and integrations —
logging a meal from a shortcut, pushing readings from a smart scale, pulling your
data into a dashboard.

- **Reference:** `GET /api/v1/docs` — rendered by every instance from its own
  spec, no token needed. Also generated as [`docs/api-v1.md`](docs/api-v1.md).
- **Machine-readable:** `GET /api/v1/openapi.json` (OpenAPI 3.1, no token needed) —
  point Scalar, Bruno, Insomnia, or `openapi-generator` at it. Also committed at
  [`api/openapi.json`](api/openapi.json).

Create a token under **Settings → Account → API tokens**. Tokens are scoped, can
be given an expiry, and can be revoked at any time. The secret is shown once.

The examples below use `schautrack.example.com`; replace it with your own instance's host.
A running server puts *its* URL in the OpenAPI document's `servers` entry (from
`BASE_URL`), so tools that read the served spec — Swagger UI's "Try it out"
included — send your token to your instance and nowhere else. The
`https://schautrack.com/problems/…` URIs in error responses are the exception:
they are stable identifiers, not endpoints, and are the same on every instance
on purpose so clients can branch on them.

```bash
curl -H "Authorization: Bearer stk_…" https://schautrack.example.com/api/v1/me

curl -X POST https://schautrack.example.com/api/v1/entries \
  -H "Authorization: Bearer stk_…" \
  -H "Content-Type: application/json" \
  -d '{"calories": 450, "name": "Porridge", "protein_g": 12}'
```

Errors are [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem details.
Session cookies are not accepted on `/api/v1`, which is why it needs no CSRF token.

Retrying a `POST` is safe if you send an `Idempotency-Key` — a string you generate
once per logical operation and reuse on retry. The first request executes and its
response is stored; retries replay it instead of logging the meal twice:

```bash
curl -X POST https://schautrack.example.com/api/v1/entries \
  -H "Authorization: Bearer stk_…" \
  -H "Idempotency-Key: breakfast-2026-08-05" \
  -H "Content-Type: application/json" \
  -d '{"calories": 450, "name": "Porridge"}'
```

Both artifacts are generated from `internal/openapi` by `go run ./cmd/apidocs`, and
`go test ./...` fails if they drift from the code — including if a route exists that
the spec does not document, or vice versa.

## Architecture

Schautrack runs as a single static Go binary that serves both the JSON API and the
compiled React bundle, with PostgreSQL as its only required dependency.

See **[docs/architecture.md](docs/architecture.md)** for diagrams of the system
context, the request pipeline, how authorization guards compose, how realtime
updates fan out across replicas, and the data model.

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## Support

Schautrack is free and self-hostable, and it stays that way. If it's useful to you, you can support its development via [GitHub Sponsors](https://github.com/sponsors/schaurian) or [PayPal](https://paypal.me/schautrack).

## License

This project is licensed under the [GNU Affero General Public License v3.0](LICENSE).
