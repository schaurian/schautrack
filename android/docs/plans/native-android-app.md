# Native Android app

> **Status (2026-12-06): done.** The app is fully native and the WebView fallback is deleted.
> The parity work that finished it (every web feature, the redesign's look, configurable dark
> grey) is planned in `docs/plans/schautrack-app-parity.md` (branch `app-parity-plan`) and
> landed through the `parity-app` integration branch. The "Known API gaps" below are all
> closed by the v1 parity endpoints (server 2.9.2). This file is kept as the MVP record.

Replace the WebView wrapper with native Kotlin + Jetpack Compose screens that talk to the
Schautrack backend directly.

## Contract

All data goes through the versioned public API, `/api/v1` (`api/openapi.json` in the
schautrack repo), authenticated by a bearer token (`stk_…`). The unversioned session surface
the web SPA uses is touched only to sign in and to mint/revoke that token:

1. `GET /api/csrf` — session cookie + CSRF token.
2. `POST /api/auth/login` `{email, password, captcha?}` — answers one of:
   `ok`, `requireCaptcha` (+ plain-text `captchaQuestion`, answered as digits or a word),
   `requireToken` (TOTP or backup code, sent back as `{token}`), `requireVerification`
   (emailed code to `POST /api/auth/verify-email` `{code}`, which also signs in), or `lockout`.
   Login sets the session's step-up timestamp, so the next call is allowed.
3. `POST /api/tokens` `{name, scopes, expires_in_days: 365}` with `X-CSRF-Token` — returns the raw
   token once. Scopes are the ones the app uses, intersected with the server's catalogue
   (`GET /api/tokens`), so an older server without some scope still works. 409 = the 20-token cap.
4. `GET /api/v1/me` — account, token id, server `today`, enabled features.

The session cookie is persisted next to the token, only so sign-out can call
`POST /api/tokens/{id}/delete` (not step-up gated) and then `POST /api/auth/logout`. If the
session has expired, sign-out wipes local state and tells the user to revoke the token on the web.
A 404 on `/api/tokens` or `/api/v1/me` means a server too old for the native app: offer its web UI in a Custom Tab.

## Screens (MVP order)

1. Server URL + login (captcha, 2FA, email verification). HTTPS only in release builds (
   `ServerUrl.normalizeServerUrlInput` + `NetworkSecurityPolicy` check); debug keeps cleartext for
   LAN testing. Default server `https://production.schautrack.com` (staging flavour:
   `https://staging.schautrack.com`); schautrack.com is now only the website, so a stored
   `schautrack.com` URL maps to the default. Any other stored `server_url` in `schautrack_prefs`
   (self-hosted) is honoured, so upgraded installs keep their server.
2. Day view: entries with calories and macros, totals against the daily goal, previous/next day,
   "today" from `server.today` (account time zone), all pages of `GET /entries?date=`.
3. Add / edit / delete entries (`POST` with `Idempotency-Key`, `PATCH` with only the changed fields,
   explicit `null` to clear, no `calories` when `auto_calc_calories`), plus the AI photo flow
   (camera or gallery → downscaled JPEG data URI → `POST /ai/estimate`) when
   `server.features.ai_estimate` is true; the estimate pre-fills the entry form.
4. Weight: log today's (or any day's) weight via `PUT /weight/{date}`, history list + simple line chart.
5. Settings: daily calorie goal, weight unit, time zone (`PATCH /me`), sign out.
6. Friends: `GET /links`, then a read-only day view of a friend's entries / weight via `?user=`.

## Known API gaps (reported, not patched)

- v1 `GET /me` reported the legacy `users.daily_goal` column and `PATCH /me` wrote it, but the web
  app reads `macro_goals.calories` (the goal migration moved it there), so app and web disagreed.
  Fixed server-side in a separate small PR on schaurian/schautrack (`v1-me-calorie-goal`).
- Which individual macros are enabled is not in v1: all five are shown when `features.macros` is on.
- Macro goals are not in v1 (`Me` has only `daily_goal`): macros are shown as totals without targets.
- No v1 self-revoke: sign-out needs the session cookie (see above).
- Deferred: nothing. Todos, notes, saved foods, plan, passkeys/OIDC login, account management and
  admin are native (parity plan, lanes L1–L7).

## Structure

- `data/` — OkHttp + kotlinx.serialization client (`ApiClient`, `AuthClient`), models, RFC 9457
  problem parsing, `SessionStore` (private SharedPreferences, backups disabled).
- `ui/` — Compose screens + ViewModels (StateFlow), one theme file pair (`Color.kt`, `Theme.kt`):
  strictly monochrome, black on white / white on black following the system, gray for surfaces and
  secondary text, red only for errors and destructive actions, macro series told apart by gray shade.
- `MainActivity` stays the launcher activity name (pinned shortcuts survive the upgrade) and hosts
  Compose; the old WebView activity (`WebAppActivity`) is deleted.
- applicationId, flavours and signing config are unchanged.
- This repo is being folded into the schaurian/schautrack monorepo; the branch is pushed here without
  a PR and moves with the fold-in.

## Tests

- JVM unit tests: API client and auth flow against MockWebServer with recorded responses; ViewModels
  against a fake API; key ones proven by mutation.
- e2e on w0: backend from schautrack's `compose.yml`, app on w0's emulator: login → add entry →
  see it in the day view → log weight, with screenshots (light and dark).
