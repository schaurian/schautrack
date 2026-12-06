# Schautrack Native App Parity (web features + matching design) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: use superpowers:subagent-driven-development or superpowers:executing-plans to carry this plan out task by task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Everything a user can do in the web UI can be done in the native Android app (`android/`): real Compose screens calling the REST API, no WebView. The app uses the same design as the web redesign: the same tokens, components, navigation and wording. Dark mode is dark grey by default, and each device can configure it (owner, 2026-12-06: "I want rather a dark grey design than full black. But you should be able to configure that." and "everything that you can do in the webui in the app as well. Ideally they should also match in the design."). The WebView fallback is deleted at the end.

**Architecture:** The work runs in three tiers.
1. **Server tier**, PRs into `staging`:
   - B1 is the v1 contract: DTOs, scopes and spec, with every new route answering 501, and the regenerated `api/openapi.json` and `docs/api-v1.md`.
   - After B1, B2 and B3 fill in the handlers in parallel.
   - B4 runs in parallel with B2/B3, after B1 merges. It covers native-auth plumbing on the session surface: passkey origins, assetlinks and an OIDC app handoff.
2. **App foundation**, sequential PRs into the integration branch `native-android-monorepo` (PR #722):
   - A1 (design system and generated strings) and A2 (data contract) run in parallel.
   - A3 (shell) follows. It stubs every destination, so the feature lanes own disjoint files.
3. **Seven feature lanes** (L1–L7) run in parallel after A3. At most three run at a time. Then comes **F**, which deletes the WebView and runs the whole gate.

The app talks to `/api/v1` with its bearer token for data. It talks to the session surface (cookie + CSRF + step-up) only for what must never be reachable with a token: credentials, tokens, export/import, account deletion, admin, the AI key, and pre-auth flows.

**Tech Stack:**
- Server: Go, chi, pgx, the `internal/openapi` typed spec.
- App, existing: Kotlin, Compose BOM 2026.12.00, Material3, OkHttp 5.5.1, kotlinx.serialization 1.13, coroutines 1.11, Robolectric 4.17.
- App, new (A2 only; all AndroidX or pure Java, because the F-Droid/IzzyOnDroid listing forbids GMS, see `android/docs/fdroid-izzyondroid.md`):
  - `com.squareup.okhttp3:okhttp-sse`
  - `androidx.credentials:credentials`, without `-play-services-auth`
  - `androidx.browser:browser` (Custom Tabs)
  - `androidx.camera:camera-{camera2,lifecycle,view}`
  - `com.google.zxing:core`
- Font: Noto Sans, bundled in `res/font` (OFL).
- Icons: Lucide paths copied into `ImageVector`s (ISC). No icon dependency.

**Spec:** this document. Its inputs are four read-only audits made 2026-12-06 at `origin/main` `6f65c38f`: web feature inventory, API coverage, app state at `176e2188`, and design system. The design and wording source is the sibling plan `docs/plans/schautrack-redesign.md` on `schautrack-redesign` at `f42fff51`, from here on "the redesign plan". This plan maps onto that plan's **Design system** section, **Wording table** and **Decided questions 3–6, 10–16**, and does not restate them, with one exception: the dark ramp (Decided question 3 below) replaces the redesign's true-black dark values for both clients.

## Coordinator rulings

## Global Constraints

**Preconditions (the coordinator checks each before the tier that needs it starts)**
- P1, before A1/A2: commits `919155a8` (CSRF refetch and retry) and `d8d8baaa` (dark grey `DarkBase`) are on `native-android-monorepo`. Today they sit only on `fix-native-csrf-gate`, and `native-android-monorepo` is still at `176e2188`. App lanes branch from `native-android-monorepo` after that. Check with `git merge-base --is-ancestor d8d8baaa origin/native-android-monorepo`.
- P2, before B1: PR #719 (`v1-me-calorie-goal`, `/me daily_goal` = `macro_goals.calories`) is merged into `staging`.
- P3, before any app lane's e2e: B2 and B3 are merged into `staging` AND deployed to `staging.schautrack.com`. `/api/health` reports a version above `2.9.1` and `GET /api/v1/openapi.json` lists `/days`. The repo's CLAUDE.md says the owner deploys, and #714 dropped the automatic staging deploy, so this is a coordinator or owner action. Until P3 holds, lanes run e2e against the w0 compose stack (Gate recipe E-local).
- P4, before L6/L7 passkey and OIDC e2e: B4 is merged and deployed, with `ANDROID_PACKAGE_NAME` / `ANDROID_CERT_FINGERPRINTS` set on staging. `ANDROID_PACKAGE_NAME` becomes a comma list (B4) and must include the package E installs, `to.schauer.schautrack.staging.debug`, with the w0 debug keystore's fingerprint next to the release one.
- P5, before the screenshot comparison (S): the redesign's Foundation has merged into `schautrack-redesign`, and W1 (the dark-base token on the web) has been applied there. Until then lanes compare light mode only and record dark as "pending P5".

**Branches and merging**
- Server lanes: branch `parity/<slug>` from `origin/staging`, PR into `staging`. Never `main`: CLAUDE.md, "Branch Strategy".
- App lanes: branch `parity/<slug>` from `native-android-monorepo` (after P1 and after A3 for L1–L7), PR into `native-android-monorepo`. Only one lane writes a given branch, and nobody else pushes to a lane's branch while its agent is live.
- The coordinator merges, after two checks:
  1. `gh pr diff <n> --name-only` lists only paths the File map gives that lane.
  2. The lane's gate output ends in `EXIT=0`.
  Agents never merge, and nothing is merged to `main` by an agent.
- Stage by explicit path. Never `git add -A`, `git add .` or `git commit -a`.
- Conventional titles (`feat(api):`, `feat(android):`, `test(android):`). Every commit ends `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Contract first: B1 merges before B2/B3 start, and A2 (the app's copy of the contract) is written against B1's `api/openapi.json`. Client lanes do not wait for B2/B3 to be deployed except for e2e (P3).

**Machines**
- One clone per branch on w5 under `/home/schaurian/Sync/code/schautrack-parity-<slug>`. Never touch `/home/schaurian/Sync/code/schautrack`.
- Nothing builds, tests, formats, screenshots or runs an emulator on w5. `w0-build` and `w0-fmt` are taldro-only; use the recipes below. Waits are foreground and bounded (`timeout`). Never pipe a gate through `tail`/`head`; end with `; echo "EXIT=$?"`.
- At most three lanes run at once (token budget). The emulator job is exclusive across all lanes: one emulator run on w0 at a time, inside `flock /mnt/build/scratch/schautrack-emulator.lock`. That lock does not exclude another project's e2e on the same w0 emulator. The coordinator names the shared emulator lock under Coordinator rulings; until then, run E only after `pgrep -fa qemu-system` shows no other job's emulator session in use.

**Gate recipes** (`<slug>` lane slug, `<ref>` pushed branch, `<P>` port digit: B1=0 … B4=3, A*=4, L1..L7=5..9 reusing 5 for F)
```
# clone once
ssh w0 'git clone -q https://github.com/schaurian/schautrack.git /mnt/build/scratch/schautrack-parity-<slug>/repo; echo "EXIT=$?"'
# GO — server gate (with Postgres, as build.yml does; a skipped DB test is not a pass)
ssh w0 'cd /mnt/build/scratch/schautrack-parity-<slug>/repo && git fetch -q origin && git checkout -q --detach origin/<ref> && git log --oneline -1 && docker rm -f pg-parity-<slug> >/dev/null 2>&1; docker run -d --name pg-parity-<slug> -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:546<P>:5432 postgres:18 >/dev/null && sleep 5 && timeout 2400 docker run --rm --network host --user "$(id -u):$(id -g)" -e GOCACHE=/tmp/gc -e GOPATH=/tmp/gp -e TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:546<P>/postgres?sslmode=disable -v "$PWD":/w -w /w golang:1.27.4-alpine sh -c "go vet ./... && go run ./cmd/apidocs && git diff --exit-code api docs/api-v1.md && go test -race ./..."; echo "EXIT=$?"; docker rm -f pg-parity-<slug> >/dev/null'
# AND — app gate (what android-ci.yml runs, plus the strings check)
ssh w0 'cd /mnt/build/scratch/schautrack-parity-<slug>/repo && git fetch -q origin && git checkout -q --detach origin/<ref> && git log --oneline -1 && python3 android/scripts/gen_strings.py --check && cd android && timeout 2400 ./gradlew --no-daemon assembleProdDebug lintProdDebug testProdDebugUnitTest; echo "EXIT=$?"'
# FMT — Go only (the app has no formatter configured; lintProdDebug is its style gate). Prints a patch to git apply on w5
ssh w0 'cd /mnt/build/scratch/schautrack-parity-<slug>/repo && docker run --rm --user "$(id -u):$(id -g)" -v "$PWD":/w -w /w golang:1.27.4-alpine gofmt -w internal cmd && git diff; git checkout -q -- .'
# E — emulator e2e (exclusive). Server = staging.schautrack.com once P3 holds, else E-local below.
ssh w0 'flock /mnt/build/scratch/schautrack-emulator.lock sh -c "cd /mnt/build/scratch/schautrack-parity-<slug>/repo/android && adb -s emulator-5554 shell wm size 1170x2532 && adb -s emulator-5554 shell wm density 480 && timeout 3600 ./gradlew --no-daemon connectedStagingDebugAndroidTest -Pandroid.testInstrumentationRunnerArguments.class=<FlowClass> -Pandroid.testInstrumentationRunnerArguments.server=<server> -Pandroid.testInstrumentationRunnerArguments.email=\$E2E_EMAIL -Pandroid.testInstrumentationRunnerArguments.password=\$E2E_PASSWORD; echo EXIT=\$?; adb -s emulator-5554 shell wm size reset; adb -s emulator-5554 shell wm density reset"'
# E-local — backend from the lane's server ref on w0, reachable from the emulator via adb reverse
ssh w0 'cd /mnt/build/scratch/schautrack-parity-<slug>/repo && COMPOSE_PROJECT_NAME=stp-<slug> timeout 1200 docker compose -f compose.test.yml up -d --build --wait && adb -s emulator-5554 reverse tcp:3000 tcp:3000; echo "EXIT=$?"'   # server=http://localhost:3000
# S — screenshots: the instrumented flow writes {light|dark}-<screen>.png (390x844 dp) to /sdcard/Download/parity/;
#     pull them, then capture the web at 390x844 DSF3 with the redesign's capture script (redesign plan, Gate recipe S)
#     against the redesign build, and join each pair:  magick web.png app.png +append side-<screen>-<mode>.png
```
The emulator is 390×844 dp during E (1170×2532 px at density 480), the same viewport as the web's 390px captures. Screenshots stay on w0 under `/mnt/build/scratch/schautrack-parity-<slug>/shots/` and are not committed. The PR body lists the side-by-side file names and a sentence per pair on any visible difference.

**E2E account (once, coordinator):**
1. Mint an invite with SQL on the staging database: `INSERT INTO invite_codes (code, email, expires_at) VALUES ('<32 random b64url>', 'parity-e2e@schauer.to', NOW() + interval '14 days');`
2. Register through L6's flow, or the web if L6 is not merged yet.
3. Run `UPDATE users SET email_verified = TRUE WHERE email = 'parity-e2e@schauer.to';`
4. Store the credentials in Bitwarden: org "Lobster", collection "AI Access", item "schautrack staging parity-e2e". Never put them in the repo.

A second account `parity-e2e-friend@schauer.to` is made the same way for the sharing flows. On w0, export `E2E_EMAIL`/`E2E_PASSWORD` from `bw get` inside the E command, never written to a file.

**Design rules (app)**
- Every colour comes from `LocalStColors` / `MaterialTheme.colorScheme`. No `Color(0x` outside `ui/theme/`; `NoRawColorTest` enforces this. Red appears only as `destructive`. In dark, destructive *text* is `foreground` and a destructive border carries the cue (redesign commit `31234aa7`).
- Use only `ui/design` components. A lane needing a new primitive stops and asks; the coordinator adds it on `native-android-monorepo`.
- Status is shown without hue, per the redesign plan's Decided question 6: one `Status` enum `success|warning|danger|none`. Macros are told apart by their label only; `LocalMacroShades` goes.
- Touch targets are at least 44dp (`LocalMinimumInteractiveComponentSize`). Bottom nav items are at least 56dp; the FAB is 56dp.
- "Today" always comes from `me.server.today`, never the device clock. A feature shows only when `me.features` / `me.server.features` and the token's scopes allow it.

**Wording**
- One wording table: the web's locale JSON (`client/src/i18n/locales/<lang>/*.json`, all 8 locales).
- A1's generator turns it into `android/app/src/main/res/values{,-de,-es,-fr,-it,-nl,-pl,-pt}/strings_web.xml`. Lanes NEVER edit those files and never hand-write a string the web already has.
- App-only strings, the ones the web lacks (theme base presets, "Sign in again to enable new features", the Custom Tab labels), go in `res/values/strings_app.xml`, English only. They are listed in A1. A lane needing a new one stops and asks the coordinator.
- No English value of a web key may change for the app's sake.

**v1 rules (server)**: the invariants in CLAUDE.md "Public API" hold, numbers 1–8. Every new POST picks `withIdempotency` or `rejectIdempotencyKey`. PATCH bodies use `Optional[T]`. Errors are problem+json via `apierr`. After any spec change, run `go run ./cmd/apidocs`.

**Mutations**
- Every rule names one mutation. **MUST-RUN** ones guard money, data, privacy or a security boundary. A lane applies all of its MUST-RUNs, runs the named tests in ONE w0 call, reverts them, and pastes the red output in its PR body. The rest are listed as "not run".
- A MUST-RUN is only valid if the named assertion fails because of the mutation itself. A mutation that only breaks compilation, or that a fallback still satisfies, does not count. Each MUST-RUN below says why nothing else keeps its assertion true.

**E2E**: one emulator run per PR, for the lane's own flows (one `@Test` class per lane). The nightly-style full suite runs only in F.

## Decided questions

1. **Delivery.** The plan lives at `docs/plans/schautrack-app-parity.md` on branch `app-parity-plan`, pushed without a PR, as the brief asked. That departs from the planner default, `docs/superpowers/plans/<date>-<name>.md` via a merged docs PR. It sits in the same folder as the redesign plan.
2. **Server PR base is `staging`**, not `main`. The brief said "against main", but CLAUDE.md forbids work on main, #719 targets staging, and main is staging plus 3 docs commits. The coordinator may overrule this under Coordinator rulings.
3. **Dark ramp: one table for both clients, derived from one base `B`.**
   - The default is `B = #1A1A1A`. Presets: Black `#000000`, Dark grey `#1A1A1A`, Graphite `#242424`. `B` is clamped to `#000000..#2A2A2A`.
   - The steps are card B+7, popover B+10, muted/secondary/accent B+16, border B+25, input B+45 per RGB channel; the full table is `darkStColors` in A1. They replace the landed `DarkPalette` steps (5/12/20/28/32/112), so web and app share one derivation.
   - `DarkBase` stays the one constant: it is the default the presets and picker start from.
   - The web gets the same derivation in W1.
4. **Theme storage.** It is per device and never on the server, as in the redesign plan's Decided question 5.
   - App: `SharedPreferences` `schautrack_prefs`, keys `schautrack.theme` (`light|dark|system`, default `system`) and `schautrack.darkBase` (`#RRGGBB`, default `#1A1A1A`).
   - Web (W1): the same two `localStorage` keys.
   - No DataStore dependency: the app already persists through `PrefsSessionStore`.
5. **Navigation** matches the redesign plan's Decided question 10.
   - Four bottom tabs: Today, Plan, Settings, Account. Admin is a row in Account.
   - The Weight and Friends tabs go. Weight logging becomes the weight row on Today. Weight history (the app's existing 120-reading list) moves into Plan as a "History" sheet, so no app capability is lost. Friends become the Today view switcher plus Settings → Sharing.
   - No Navigation-Compose. A3 adds a small typed back stack in `ui/shell/Nav.kt`: per-tab `Route` stacks, plus overlays (sheets) as state. System Back closes the top overlay first, then pops the route, then goes to Today.
6. **Overlays.** `StSheet` is the ResponsiveDialog: a ModalBottomSheet below 600dp width, a centred Dialog from 600dp. AlertDialog replaces confirms. Add-food views replace the sheet body and never stack (redesign Decided question 3).
7. **Strings are generated from the web's locale JSON**, so the wording table really is one table and all 8 languages come with it.
   - The source is the web catalogue at a pinned ref: `schautrack-redesign` after its Foundation, which seeds the redesign wording.
   - F regenerates the strings from `main` once the redesign has merged.
8. **The data path is decided per capability by the server's own boundary.**
   - Anything a token may do goes over v1.
   - Credentials go over the session surface: password, 2FA, passkeys, email, OIDC, tokens, export/import, delete, the AI key. So do admin and the pre-auth flows.
   - `main.go`'s rule "a token must never mint a token" extends to credential changes. No `admin:*` or `account:*` scope is added.
9. **Scope upgrade for existing installs.**
   - `APP_SCOPES` grows to all data scopes: `entries:write weight:write todos:write foods:write notes:write plan:write links:write settings:write ai:estimate`.
   - On start, A3 compares `me.token.scopes` with `APP_SCOPES ∩ server catalogue`. When a scope is missing it shows a one-time "Sign in again to enable new features" screen, which runs the normal login.
   - After login the app revokes the old token by id (`POST /api/tokens/{id}/delete`) BEFORE minting the new one, because `MaxTokensPerUser` answers 409.
   - No silent re-mint: minting is step-up gated.
10. **Session expiry.** The persisted session cookie rolls for 30 days. On 401 or `SessionExpired`, the session client sends the user to the login screen in re-auth mode (email prefilled), and the user comes back to the same route afterwards. v1 data access is unaffected.
11. **Step-up natively, all three methods.**
    - Password (with TOTP when `totpRequired`) goes through `POST /api/auth/step-up`.
    - Passkey goes through Credential Manager and `/api/auth/step-up/passkey/{begin,finish}`. It needs Android 14 (API 34) or later, because there is no play-services provider. Below 34 the passkey method is hidden.
    - OIDC goes through the B4 handoff with `purpose=step-up`.
    - Nothing falls back to "use the web".
12. **OIDC on Android uses a private-use scheme with PKCE** (RFC 8252 §7.1): `<applicationId>:/oidc-done`. It does not use an App Link, because Custom Tabs do not reliably hand a server *redirect* to a verified App Link. PKCE makes an intercepted code useless. The same handoff serves `login`, `step-up` and `link` (SSO linking from Account), because a Custom Tab carries no app session.
13. **Admin is native** (L7): Users, Invites, Settings. Admin settings render generically from `GET /api/admin`: key, value, source, type.
14. **Documents open in a Custom Tab, not in-app.** These are the legal pages (privacy, terms, imprint), the API docs (`/api/v1/docs`) and "Report issue" (a GitHub URL). A Custom Tab is the browser, not a WebView, and the web opens them as plain pages too. The landing page has no app counterpart.
15. **Saved foods of friends** (`scope=all`) are built from `GET /saved-foods` plus one `?user=` call per link sharing `savedfoods`, run concurrently. No new endpoint; links are capped by `max_links`.
16. **Realtime** uses `GET /api/v1/events` (B2) over okhttp-sse while the app is in the foreground. It reconnects with backoff of 1, 2, 5 and 10 s, then 30 s. Events trigger refetches; their payloads are never trusted as data.
17. **Barcode** uses CameraX + ZXing core (`EAN_13`, `EAN_8`, `UPC_A`, `UPC_E`), not ML Kit (no GMS). It is shown only when `me.server.features.barcode`.
18. **Charts** are drawn on Canvas, with no chart library. They follow the redesign plan's chart line spec (actual chart-1 solid, plan chart-2 dashed 6/4, target chart-3 dashed 2/4).
19. **Length.** The plan runs to about 1,150 lines against the ~1,000 target, because the parity matrix and the full contracts are the decisions. Code is written out in full only for the v1 DTOs, the theme derivation, the app API contract and the OIDC handoff rules.
20. **Old servers.** Self-hosted servers older than the B2/B3 release lack `/days`, `/events`, the `/me` goals and the link and plan writes, and no scope reveals that. A3 keeps a `MIN_SERVER_VERSION` constant, set by F to the first server release that contains B1–B4 (the coordinator fills it in when that tag exists). Below it, the app shows the existing "server too old" screen with the version found, the version needed, and "Open in browser" (Custom Tab). It does not fall back to a WebView. The check uses `me.server.version`.

## Parity matrix

Legend: Native now = Y (native today), P (partial), N (WebView only). The API column gives the surface: v1 = exists, v1+ = added in B1–B3, S = session surface, S+ = session with step-up, B4 = new native-auth plumbing.

| # | Web capability | Native now | Target (app) | API | Lane |
|---|---|---|---|---|---|
| 1 | Login: email+password, captcha, TOTP/backup code | Y | Login | S | L6 |
| 2 | Login: passkey | N | Login | S + B4 | L6 |
| 3 | Login: OIDC | N | Login, Custom Tab | B4 | L6 |
| 4 | Lost 2FA flow (email → password → code) | N | Login → Lost 2FA | S | L6 |
| 5 | Register (invite, legal, health consent, timezone, captcha), OIDC signup | N | Register | S, B4 | L6 |
| 6 | Verify email + resend with cooldown | P (code only) | Verify email | S | L6 |
| 7 | Forgot / reset password | N | Forgot, Reset | S | L6 |
| 8 | Legal pages, imprint, about links | N | Settings → Help & about, Custom Tab | static | L5 |
| 9 | Logout | Y | Account → Log out | S | L7 |
| 10 | Day view, date control, day rollover | P | Today | v1 | L1 |
| 11 | Calorie ring, goal delta, macro pills vs goals/modes | P (no goals) | Today → TodayPanel | v1+ `/me` | L1 |
| 12 | Timeline: range presets 7/14/30/60/120, custom range, day dots, share cards | N | Today → Timeline | v1+ `/days` | L1 |
| 13 | Friend view: switcher, read-only, "Not shared" | P (Friends tab) | Today switcher | v1, v1+ `/days?user` | L1 |
| 14 | Live updates (SSE) | N | Today and others | v1+ `/events` | A3 (client), L1 (wiring) |
| 15 | Welcome tour, first run | N | Today overlay | v1+ `PATCH /me onboarding_completed` | L1 |
| 16 | Plan card, goal prompt card on Today | N | Today (composables from L4) | v1 `/plan` | L4 |
| 17 | Add entry: amount expression, name, time, date, macros | Y (no expression) | Add food → Manual | v1 | L2 |
| 18 | Inline edit, delete + undo | P (no undo) | Today entry list | v1 | L1 |
| 19 | Save entry as food | N | Entry actions | v1+ `save-as-food` | L2 (action), L1 (menu slot) |
| 20 | AI photo estimate + usage used/limit | P (no usage) | Add food → Photo | v1, v1+ `/me ai` | L2 |
| 21 | Barcode scan | N | Add food → Scan | v1 | L2 |
| 22 | Saved foods: quick-add chips, modal, friends' shared foods, track | N | Add food → Saved, chips row | v1 | L2 |
| 23 | Weight row (weight + body fat three-state) | P (no body fat) | Today → weight row | v1 | L1 |
| 24 | Weight history list and chart | Y | Plan → History | v1 | L4 |
| 25 | Note editor with autosave | N | Today → note card | v1 | L3 |
| 26 | Todo list: toggle, streak, missed_since | N | Today → todos card | v1 | L3 |
| 27 | Plan: metrics set/clear | N | Plan → Metrics sheet | v1+ plan write | L4 |
| 28 | Plan: weight goal (rate or date), abandon | N | Plan → Goal sheet | v1+ | L4 |
| 29 | Plan: apply suggested budget | N | Plan | v1+ | L4 |
| 30 | Plan chart (curve vs actual, body fat) | N | Plan | v1 | L4 |
| 31 | Calorie goal | Y | Settings → Goals & tracking | v1 | L4 |
| 32 | Macro toggles, goals, modes, threshold, auto-calc | N | Settings → Goals & tracking | v1+ `PATCH /me` | L4 |
| 33 | Todos / notes / body fat on-off | N | Settings → Goals & tracking | v1+ `PATCH /me features` | L3 (todos, notes), L4 (body fat) |
| 34 | Todo definitions CRUD (schedule, time of day, sort) | N | Settings → Todos | v1 | L3 |
| 35 | Preferences: weight unit, timezone, language | P (no language) | Settings → Preferences | v1 | L4 |
| 36 | Theme light/dark/system + dark base | N (system only) | Settings → Preferences | local | A3 (store), L4 (picker) |
| 37 | Saved foods CRUD (name, emoji, amount, macros) | N | Settings → Saved foods | v1 | L2 |
| 38 | AI settings (provider, key last4/clear, model, daily limit, global-key state) | N | Settings → AI | S | L5 |
| 39 | Sharing: request, accept/decline, cancel, unlink, label, per-link shares, slots | P (list only) | Settings → Sharing | v1+ links write | L5 |
| 40 | Replay the tour | N | Settings → Help & about | local | L5 |
| 41 | Report issue (prefilled GitHub issue) | N | Help & about, Custom Tab | none | L5 |
| 42 | Email change (request S+, verify, cancel) | N | Account → Profile | S/S+ | L7 |
| 43 | Password change | N | Account → Security | S+ | L7 |
| 44 | 2FA setup (QR/secret), enable, disable, backup codes | N | Account → Security | S/S+ | L7 |
| 45 | Passkeys list, add, rename, delete | N | Account → Security | S/S+ + B4 | L7 |
| 46 | SSO link / unlink | N | Account → Security | B4, S+ | L7 |
| 47 | API tokens list, create (shown once), revoke, docs link | N | Account → Developer | S/S+ | L7 |
| 48 | Export (download) and import (multipart, dry run, skipped rows) | N | Account → Your data (SAF) | S+ | L7 |
| 49 | Delete account | N | Account → Danger zone | S+ | L7 |
| 50 | Step-up dialog (password/TOTP, passkey, OIDC) | N | `StepUpSheet` | S + B4 | L7 (UI), A2 (protocol) |
| 51 | Admin users (sort, paging, delete) | N | Account → Administration | S | L7 |
| 52 | Admin invites (create, copy link, delete) | N | Administration | S | L7 |
| 53 | Admin settings (sections, env/db source, unset) | N | Administration | S | L7 |
| 54 | NotFound, error and empty states, skeletons | P | `ui/design` patterns | none | A1 |
| 55 | Version display (`/api/health`) | N | Help & about | public | L5 |

## File map

Paths are relative to the repo root. `APP` = `android/app/src/main/java/to/schauer/schautrack`, and `TEST` = the same path under `src/test`. No path is owned by two tasks that can run at the same time. Where two sequential tasks share a path (B1→B2 on `v1_misc.go` / `v1_capabilities.go`, A2→A3 on `TEST/ui/Fakes.kt`, A3→F on the manifest), the later one starts after the earlier one merged. Deletions happen only in the task that owns the file.

| Task | Owns |
|---|---|
| B1 | `internal/openapi/spec.go`, `internal/service/apitoken.go`, `internal/handler/v1_router.go`, `internal/handler/v1_misc.go` (`v1Me` fields), `internal/handler/v1_capabilities.go` (`v1MePatch` fields only), `cmd/server/main.go` (the `LinkRequestLimiter` line only), `internal/handler/v1_parity_types.go` (new), stubs in `internal/handler/v1_{me_goals,days,save_as_food,events,links_write,plan_write}.go` (new), `internal/handler/v1_parity_spec_test.go` (new), `api/openapi.json`, `docs/api-v1.md`, `CLAUDE.md` (Scopes paragraph) |
| B2 | `internal/handler/v1_{me_goals,days,save_as_food,events}.go`, `internal/handler/v1_capabilities.go`, `internal/handler/v1_misc.go`, `internal/handler/entries.go` (AI-usage helper), `internal/handler/entries_helpers.go` (`COUNT(*)`), `internal/handler/saved_foods.go` (extract the save-from-entry service call), `internal/sse/broker.go`, tests `internal/handler/v1_{me_goals,days,save_as_food,events}_test.go`, `internal/sse/broker_filter_test.go` |
| B3 | `internal/handler/v1_{links_write,plan_write}.go`, `internal/handler/v1_links.go`, `internal/service/links_write.go` (new, extracted), the link handlers in `internal/handler/settings.go`, `internal/handler/plan.go`, tests `internal/handler/v1_{links_write,plan_write}_test.go` |
| B4 | `internal/handler/legal.go`, `internal/handler/oidc.go`, `internal/handler/oidc_app.go` (new), `internal/handler/passkeys.go`, `internal/handler/admin_settings.go` (`validOriginList`), `internal/service/oidc_app_codes.go` (new), `internal/database/migrations.go`, `cmd/server/main.go`, tests `internal/handler/{oidc_app,legal,passkeys_origin}_test.go`, `internal/service/oidc_app_codes_test.go` |
| W1 | on `schautrack-redesign`: `client/src/styles/global.css`, `client/public/theme-init.js`, `client/index.html` (theme-color), `client/public/manifest*.json`, the Preferences theme control file the redesign's L3 owns, `e2e/redesign-shell.spec.ts` |
| A1 | `APP/ui/theme/**`, `APP/ui/design/**` (new), `android/app/src/main/strings-source/**` (vendored web catalogue + `SOURCE_REF`), `android/app/src/debug/**` (gallery activity), `android/app/src/main/res/font/**`, `res/values{,-night}/{colors,themes}.xml`, `res/values*/strings_web.xml` (generated), `res/values/strings_app.xml`, `android/scripts/gen_strings.py`, `.github/workflows/android-ci.yml`, `TEST/ui/theme/**`, `TEST/ui/design/**`, `TEST/NoRawColorTest.kt`, `android/scripts/test_gen_strings.py` |
| A2 | `APP/data/**`, `android/app/build.gradle` (all new deps, incl. androidTest: `androidx.test:runner`, `androidx.test.ext:junit`, `androidx.compose.ui:ui-test-junit4`, `androidx.test.uiautomator:uiautomator`), `android/gradle/libs.versions.toml` if present, `TEST/data/**`, `TEST/fakes/**` (new), `TEST/ui/Fakes.kt` (keep the legacy fake compiling), `android/app/proguard-rules.pro` |
| A3 | `APP/MainActivity.kt`, `APP/ui/shell/**` (new), `android/app/src/main/AndroidManifest.xml`, the stub entry files listed in A3 (each later owned by its lane), `APP/ui/settings/SettingsScreen.kt`, `APP/ui/settings/HomeViewModel.kt`, legacy screens deleted or moved: `APP/ui/day/**` (DayScreen, DayViewModel deleted; EntryEditorSheet, ImageEncoder moved to `APP/ui/addfood/`), `APP/ui/friends/**` and `APP/ui/weight/{WeightScreen,WeightViewModel}.kt` (deleted), with `TEST/ui/{DayViewModelTest,WeightAndHomeViewModelTest}.kt` (deleted; their cases move to the lanes), `TEST/ui/shell/**`, `TEST/ui/Fakes.kt`, `android/app/src/androidTest/**/e2e/E2eBase.kt` (new) |
| L1 | `APP/ui/today/**`, `TEST/ui/today/**`, `androidTest/**/e2e/TodayFlow.kt` |
| L2 | `APP/ui/addfood/**`, `APP/ui/settings/sections/SavedFoodsSection.kt`, `TEST/ui/addfood/**`, `androidTest/**/e2e/AddFoodFlow.kt` |
| L3 | `APP/ui/todos/**`, `APP/ui/notes/**`, `APP/ui/settings/sections/TodosNotesSection.kt`, `TEST/ui/{todos,notes}/**`, `androidTest/**/e2e/TodosNotesFlow.kt` |
| L4 | `APP/ui/plan/**`, `APP/ui/weight/**`, `APP/ui/settings/sections/{GoalsSection,PreferencesSection}.kt`, `TEST/ui/{plan,weight}/**`, `TEST/ui/settings/{Goals,Preferences}*`, `androidTest/**/e2e/PlanGoalsFlow.kt` |
| L5 | `APP/ui/sharing/**`, `APP/ui/settings/sections/{SharingSection,AiSection,HelpSection}.kt`, `TEST/ui/sharing/**`, `TEST/ui/settings/{Ai,Help}*`, `androidTest/**/e2e/SharingFlow.kt` |
| L6 | `APP/ui/login/**`, `APP/ui/auth/**`, `TEST/ui/LoginViewModelTest.kt`, `TEST/ui/auth/**`, `androidTest/**/e2e/AuthFlow.kt` |
| L7 | `APP/ui/account/**`, `APP/ui/admin/**`, `TEST/ui/{account,admin}/**`, `androidTest/**/e2e/AccountAdminFlow.kt` |
| F | `APP/WebAppActivity.kt`, `APP/SchautrackApp.kt`, `APP/UrlPolicy.kt`, `APP/ui/common/**`, `APP/data/ApiClient.kt` (legacy `SchautrackApi` removal only), `TEST/{SchautrackAppTest,UrlPolicyTest}.kt`, `res/layout/activity_main.xml`, `res/xml/file_paths.xml`, `android/CLAUDE.md`, `android/README.md`, `android/docs/plans/native-android-app.md`, regenerated `strings_web.xml` |

---

## Server tier

### Task B1: v1 parity contract (spec, scopes, DTOs, 501 stubs)

**Files:** see File map, row B1.

**Interfaces.** These DTOs are the contract and are written out in full. They go in `internal/handler/v1_parity_types.go`.
```go
// GET /me additions — embedded into v1Me.User (v1_misc.go keeps the struct; B1 adds these fields to it)
type v1MacroSet[T any] struct {
	Calories T `json:"calories"`
	Protein  T `json:"protein"`
	Carbs    T `json:"carbs"`
	Fat      T `json:"fat"`
	Fiber    T `json:"fiber"`
	Sugar    T `json:"sugar"`
}
type v1AIUsage struct {
	UsedToday  int  `json:"used_today"`
	DailyLimit *int `json:"daily_limit"` // nil = unlimited
	Remaining  *int `json:"remaining"`   // nil = unlimited
}
// v1Me.User gains:
//   Goals               v1MacroSet[*int]   `json:"goals"`          // calories kcal, macros grams; null = no goal
//   GoalModes           v1MacroSet[string] `json:"goal_modes"`     // "limit" | "target", defaults per service.MacroGoalModes
//   Enabled             v1MacroSet[bool]   `json:"enabled"`        // calories true unless explicitly false
//   GoalThreshold       int                `json:"goal_threshold"` // 0..99, percent
//   OnboardingCompleted bool               `json:"onboarding_completed"`
//   AI                  v1AIUsage          `json:"ai"`
// daily_goal stays (== goals.calories) for older clients.

// PATCH /me additions (v1MePatch gains these; every leaf is Optional so null is distinguishable)
type v1MacroPatch[T any] struct {
	Calories Optional[T] `json:"calories"`
	Protein  Optional[T] `json:"protein"`
	Carbs    Optional[T] `json:"carbs"`
	Fat      Optional[T] `json:"fat"`
	Fiber    Optional[T] `json:"fiber"`
	Sugar    Optional[T] `json:"sugar"`
}
type v1FeaturesPatch struct {
	Todos   *bool `json:"todos"`
	Notes   *bool `json:"notes"`
	BodyFat *bool `json:"body_fat"`
}
//   Goals               *v1MacroPatch[int]    `json:"goals"`               // null leaf clears that goal; 1..MaxEntryCalories
//   GoalModes           *v1MacroPatch[string] `json:"goal_modes"`          // null leaf → 422 (modes cannot be unset)
//   Enabled             *v1MacroPatch[bool]   `json:"enabled"`             // null leaf → 422
//   GoalThreshold       *int                  `json:"goal_threshold"`      // 0..99 else 422 (v1 rejects, does not clamp)
//   AutoCalcCalories    *bool                 `json:"auto_calc_calories"`  // true needs protein,carbs,fat enabled AFTER the patch → 422 auto-calc-requires-macros
//   Features            *v1FeaturesPatch      `json:"features"`
//   OnboardingCompleted *bool                 `json:"onboarding_completed"` // only true accepted; false → 422

type v1DayStat struct {
	Date       string         `json:"date"`
	Calories   int            `json:"calories"`
	Macros     map[string]int `json:"macros"`      // protein,carbs,fat,fiber,sugar grams
	EntryCount int            `json:"entry_count"`
	Status     string         `json:"status"`      // none|zero|under|over|over_threshold (buildDailyStats vocabulary)
	Reason     *v1DotReason   `json:"reason"`      // set only for over / over_threshold
}
type v1DotReason struct {
	Metric string `json:"metric"` // calories|protein|carbs|fat|fiber|sugar
	Total  int    `json:"total"`
	Goal   int    `json:"goal"`
	Mode   string `json:"mode"`
}
type v1Days struct {
	Data      []v1DayStat `json:"data"` // ascending by date, one row per day in [from, to]
	Goal      *int        `json:"goal"` // the TARGET user's calorie goal
	Threshold int         `json:"threshold"`
}

type v1LinkRequest struct {
	ID        int       `json:"id"`
	Email     string    `json:"email"`
	CreatedAt time.Time `json:"created_at"`
}
// GET /links response gains, next to `data`:
//   Pending struct{ Incoming, Outgoing []v1LinkRequest } `json:"pending"`
//   MaxLinks       int `json:"max_links"`
//   AvailableSlots int `json:"available_slots"`
type v1LinkRequestCreate struct{ Email string `json:"email"` }
type v1LinkPatch struct {
	Label        Optional[string] `json:"label"`          // null clears; ≤ the session handler's label limit
	SharesToThem *struct {
		Nutrition  *bool `json:"nutrition"`
		Weight     *bool `json:"weight"`
		Todos      *bool `json:"todos"`
		Notes      *bool `json:"notes"`
		SavedFoods *bool `json:"savedfoods"` // the service.ShareCategories key
	} `json:"shares_to_them"`
}

type v1PlanMetrics struct { // PUT replaces all four; absent == null == cleared
	HeightCm      *float64 `json:"height_cm"`
	BirthYear     *int     `json:"birth_year"`
	Sex           *string  `json:"sex"`
	ActivityLevel *string  `json:"activity_level"`
}
type v1PlanGoal struct { // same fields and units as the session PUT /api/plan/goal the web sends
	TargetWeight float64  `json:"target_weight"`
	PaceMode     string   `json:"pace_mode"` // rate|date
	RatePerWeek  *float64 `json:"rate_per_week"`
	TargetDate   *string  `json:"target_date"`
}
```

**Routes.** These are added in `MountAPIV1`. Each points at a named handler method that B1 creates in the stub file, and each stub answers `apierr.New(501, "not-implemented", ...)`.

| Method, path | Scope | Idempotency | Stub file → owner |
|---|---|---|---|
| GET `/days` | entries:read | n/a | v1_days.go → B2 |
| POST `/entries/{id}/save-as-food` | foods:write AND entries:read | `withIdempotency` | v1_save_as_food.go → B2 |
| GET `/events` | any token | n/a | v1_events.go → B2 |
| POST `/link-requests` | links:write + `LinkRequestLimiter` | `withIdempotency` | v1_links_write.go → B3 |
| POST `/link-requests/{id}/accept` | links:write | `withIdempotency` | B3 |
| DELETE `/link-requests/{id}` (decline incoming / cancel outgoing) | links:write | n/a | B3 |
| PATCH `/links/{user_id}` | links:write | n/a | B3 |
| DELETE `/links/{user_id}` | links:write | n/a | B3 |
| PUT, DELETE `/plan/metrics` | plan:write | n/a | v1_plan_write.go → B3 |
| PUT, DELETE `/plan/goal` | plan:write | n/a | B3 |
| POST `/plan/goal/apply-budget` | plan:write AND settings:write | `withIdempotency` | B3 |

`GET /me` and `PATCH /me` keep their routes; B1 changes only their spec schemas.

- `ScopeLinksWrite = "links:write"` is described as "Send, accept and remove links, and choose what you share."
- `ScopePlanWrite = "plan:write"` is described as "Set body metrics and the weight goal."
- `ScopeSatisfies` already derives the `:read` implication.
- `V1Handler` gains `LinkRequestLimiter *middleware.RateLimiter`, per account. B1 wires it in `main.go` as `LinkRequestLimiter: middleware.NewUserRateLimiter(10, time.Hour)` next to `AILimiter`. That is B1's only `main.go` line; B4 branches after B1 merges, so the two never edit `main.go` at once.

**Behaviour:** spec entries exist for every route and schema above. The problem types `auto-calc-requires-macros`, `no-current-weight`, `no-budget`, `link-limit`, `already-linked`, `no-such-account` and `self-link` are listed in the spec's error table. Regenerate with `go run ./cmd/apidocs`.

**Tests** (`v1_parity_spec_test.go`):
- (a) Every new route is answered with 501 problem+json through the real `MountAPIV1`, using the stub `Auth`.
- (b) A token with only `links:read` gets 403 on `POST /link-requests`; `links:write` reaches the stub (501). The same holds for `plan:read`/`plan:write` on `PUT /plan/goal`.
- (c) `POST /plan/goal/apply-budget` with `plan:write` only gets 403; with both scopes, 501.
- (d) `TestV1RoutesMatchSpec` and `TestEveryV1PostDecidesOnIdempotencyKey` pass unchanged.

**Mutations:**
- MUST-RUN M-B1-1: drop `RequireScope(ScopeSettingsWrite)` from apply-budget. (c) fails, because the plan:write-only token now gets 501 instead of 403, and no other middleware on that route checks settings:write.
- Not run M-B1-2: delete the `/days` spec entry; `TestV1RoutesMatchSpec` fails.

**Commit:** `feat(api): v1 parity contract — goals, days, links and plan writes, events (501 stubs)`. Stage the B1 paths in the File map explicitly.

### Task B2: `/me` goals, `PATCH /me`, `/days`, save-as-food, `/events`

**Files:** see File map, row B2.

**Behaviour:**
- `buildMe` fills the new fields from `service.ParseMacroUser`:
  - `goals` uses `GetMacroGoals` plus `GetCalorieGoal`. A macro goal is reported even when that macro is disabled, so the settings form round-trips. Its value is read from the raw `macro_goals` map, not from the enabled-only `GetMacroGoals`.
  - `goal_modes` = `GetMacroModes`.
  - `enabled`: `calories` is `macros_enabled.calories != false`; each macro is `== true`.
  - `goal_threshold` comes from the column.
  - `ai` is computed with `service.GetAIUsageToday(ctx, pool, user.ID, aiUsageDay(r, user))` and the user's effective limit, exactly as `/api/dashboard`'s `aiUsage` does (`entries.go`). Factor that into one helper that both call.
- `UpdateMeV1` **merges**. It loads `macros_enabled`/`macro_goals`, applies only the present leaves, and writes both JSON columns with `goal_threshold` in the same `UPDATE` as the existing fields. Then:
  - Recompute `auto_calc_calories` = requested-or-current AND calories≠false AND P, C and F are enabled after the patch. When a patch disables P, C or F while auto-calc is on, auto-calc turns off silently, which matches the session handler. An explicit `auto_calc_calories: true` that cannot hold is a 422.
  - `features.todos|notes|body_fat` write the same columns the three session toggle endpoints write.
  - `onboarding_completed: true` writes what `POST /api/onboarding/complete` writes.
  - Broadcast `BroadcastSettingsChange` with the same payload shape as `SettingsHandler.Macros`.
  - Answer 200 with the full `v1Me`.
- `GET /days`:
  - `from`, `to` are required `YYYY-MM-DD`, with `from ≤ to` and a span of at most 400 days; otherwise 422 with `invalid_params`.
  - `?user` goes through `resolveTarget(r, service.ShareNutrition)`.
  - It uses the same totals query and `buildDailyStats` as `/api/dashboard`, with the TARGET's goal, modes, enabled macros and threshold, in the target's timezone. `entry_count` comes from the same grouped query (add `COUNT(*)`).
- `POST /entries/{id}/save-as-food`:
  - It reuses the service behind `SavedFoodsHandler.SaveFromEntry`.
  - Own entries only: someone else's id is 404, never 403.
  - It answers 201 with the v1 SavedFood shape.
- `GET /events`:
  - `broker.ServeFiltered(w, r, userID int, allow func(event string, sourceUserID int) bool)` is added. `ServeHTTP` becomes `ServeFiltered` with allow-all.
  - The v1 handler allows the following:
    - `entry-change`: `entries:read` or `weight:read`.
    - `todo-change`: `todos:read`.
    - `note-change`: `notes:read`.
    - `saved-food-change`: `foods:read`.
    - `settings-change`, `ready` and `ping`: always.
    - `link-*`: `links:read`.
  - ANY event whose `sourceUserId` ≠ the token's user also needs `links:read`.
  - The event name and `sourceUserId` are parsed from the pre-serialised message (`event:` line, `data` JSON). A message that cannot be parsed is dropped, never passed through.

**Tests:**
1. A user with `macro_goals = {"calories":2000,"protein":150,"calories_mode":"target","protein_mode":"limit"}`, threshold 15 and protein enabled reads back `goals.calories=2000`, `goals.protein=150`, `goal_modes.calories="target"`, `goal_modes.protein="limit"`, `goal_threshold=15`. These are non-default values, so a default fallback cannot satisfy the test.
2. PATCH `{"goals":{"fat":70}}` on that user leaves calories 2000, protein 150, both modes and the threshold unchanged. That is the merge.
3. PATCH `{"goals":{"protein":null}}` clears protein only.
4. PATCH `{"enabled":{"carbs":false}}` while auto-calc is on turns auto-calc off; `{"auto_calc_calories":true}` with fat disabled → 422 `auto-calc-requires-macros`.
5. Threshold 100 → 422; mode `"max"` → 422; `{"onboarding_completed":false}` → 422.
6. `/days?from=2026-11-01&to=2026-11-03` with 2100 kcal on 11-02, a 2000 limit and threshold 10 gives `[none… , over, …]`. With 2300 kcal it gives `over_threshold` and `reason.metric="calories"`. With no entries and a goal it gives `zero`. With no goal it gives `none`.
7. `/days?user=<friend>` with nutrition not shared → 403. When shared, it uses the FRIEND's goal: the friend's 1500 limit with 1600 eaten gives `over`, while the caller's own 2000 goal would say `under`.
8. A 401-day span → 422.
9. save-as-food of another user's entry → 404; a replay with the same Idempotency-Key → the same 201 body, one row.
10. `/events` with an `entries:read`-only token receives its own `entry-change`, does not receive `todo-change`, and does not receive a friend's `entry-change`. With `links:read` added, it receives the friend's.

**Mutations:**
- MUST-RUN M-B2-1 (data): replace the merge with "write only the patched keys into a fresh map". Test 2 fails, because protein 150 and `calories_mode` vanish. Their defaults are `target` for protein and `limit` for calories, and the test asserts `limit`/`target` the other way round, so the fallback cannot keep it true.
- MUST-RUN M-B2-2 (privacy): in `/days`, compute status with the CALLER's goal. Test 7 fails (`under` instead of `over`).
- MUST-RUN M-B2-3 (privacy): drop the `sourceUserId ≠ self → links:read` clause. In test 10 the friend's event arrives at the entries-only token. Nothing else filters it, because the broker fans out to linked users by design.
- MUST-RUN M-B2-4 (privacy): save-as-food without the owner check. Test 9 gets 201 instead of 404.
- Not run M-B2-5: allow a span of 401 days; test 8 fails.

**Commit:** `feat(api): v1 macro goals and toggles on /me, /days, save-as-food, scoped /events`.

### Task B3: links write and plan write

**Files:** see File map, row B3.

**Behaviour:**
- Extract the bodies of `LinkRequest`, `LinkRespond`, `LinkRemove`, `LinkLabel` and `SetShares` into `service/links_write.go`: `RequestLink`, `RespondLink`, `RemoveLink`, `SetLinkLabel`, `SetLinkShares`. They return typed errors (`ErrNoSuchAccount`, `ErrSelfLink`, `ErrAlreadyLinked`, `ErrLinkLimit`, `ErrNotFound`). The session handlers call them and keep their JSON byte-for-byte; existing `links_test.go` must stay green. Broadcasts and `InvalidateLinks` stay where they are today.
- v1 maps the typed errors:
  - `ErrNoSuchAccount` → 404 `no-such-account`. This keeps the session surface's existing behaviour; the per-account limiter bounds enumeration.
  - `ErrSelfLink` → 422.
  - `ErrAlreadyLinked` and a pending request → 409 `already-linked`.
  - `ErrLinkLimit` → 409 `link-limit`.
- `POST /link-requests/{id}/accept` succeeds only when the caller is the request's **target**; the requester gets 404. It answers 200 with the new `v1Link`.
- `DELETE /link-requests/{id}` works for the target (decline) and the requester (cancel). Anyone else gets 404.
- `PATCH /links/{user_id}` changes only the caller's own `shares_to_them` and label. `DELETE /links/{user_id}` unlinks.
- `GET /links` adds `pending`, `max_links` and `available_slots`, computed as `/api/settings` computes them.
- Plan writes call the existing `PlanHandler` logic, factored into methods that take `(ctx, user)` and return `(result, error)`. Validation is shared: `validateHeightCm` and the rest.
  - `PUT /plan/goal` with no weight logged → 409 `no-current-weight`; invalid → 422.
  - `POST apply-budget` with no budget → 409 `no-budget`.
  - Success answers 200 with the `GetPlanV1` payload; the DELETEs answer 204.
  - Units: the goal is stored in the user's own weight unit exactly as sent; the session `UpsertGoal` does no conversion, and `buildPlanInputs` converts a kg copy for the maths only. v1 does the same: no conversion on write. The test below pins the round-trip.

**Tests:**
1. A requests B: A's `pending.outgoing` and B's `pending.incoming` each have one entry. A calling accept → 404. B calling accept → 200, and both `GET /links` show each other.
2. Over the slot limit → 409 `link-limit`. Self → 422. Unknown email → 404.
3. B: `PATCH /links/A {"shares_to_them":{"weight":true}}`. A's `shares_with_me.weight` becomes true, and B's view of A's `shares_to_them` is unchanged.
4. `{"label":null}` clears the label.
5. A user with `weight_unit=lb`: `PUT /plan/goal {"target_weight":165,"pace_mode":"rate","rate_per_week":1}` then `GET /plan` → `goal.target_weight == 165` and `rate_per_week == 1`.
6. The same request for a kg user with 75/0.5 round-trips as 75/0.5.
7. `DELETE /plan/goal` → `GET /plan` has no goal.
8. `apply-budget` writes `macro_goals.calories`, and `GET /me` `goals.calories` equals the plan's suggested budget.
9. The session `POST /settings/link/request` response bodies are unchanged; that is the existing tests.

**Mutations:**
- MUST-RUN M-B3-1 (security): let the requester accept their own request (drop the target check). Test 1 gets 200 for A instead of 404.
- MUST-RUN M-B3-2 (privacy): have PATCH write the PARTNER's direction row. In test 3 A's `shares_with_me.weight` stays false, because the write went to the other row. Nothing else writes that row.
- MUST-RUN M-B3-3 (data): convert `target_weight`/`rate_per_week` to kg before storing. Test 5 reads back 74.8 instead of 165, because `GET /plan` returns the stored goal in display unit as is. Test 6 (kg) still passes, which is why test 5 exists.
- Not run M-B3-4: drop `max_links` from the response; the app's slot hint test (L5) fails.

**Commit:** `feat(api): v1 link requests, link shares/labels and plan writes`.

### Task B4: native auth plumbing (passkeys on Android, OIDC app handoff)

**Files:** see File map, row B4.

**Behaviour.** These are security rules and are written out in full.
0. `ANDROID_PACKAGE_NAME` accepts a comma-separated list (e.g. `to.schauer.schautrack.staging,to.schauer.schautrack.staging.debug`); assetlinks emits one statement per package with all fingerprints.
1. `AssetLinks`: the statement's `relation` becomes `["delegate_permission/common.handle_all_urls", "delegate_permission/common.get_login_creds"]`. Nothing else changes; it is still a 404 when the env is unset.
2. Android passkey origins. For each `ANDROID_CERT_FINGERPRINTS` entry, a colon-separated hex SHA-256, derive `android:apk-key-hash:` + base64url-no-padding of the 32 raw bytes, and append them to the WebAuthn `RPOrigins` in `main.go`.
   - `validOriginList` (admin `passkeys_rp_origins`) also accepts `android:apk-key-hash:` followed by exactly 43 base64url characters. Everything else non-http(s) is still rejected.
3. OIDC app handoff:
   - `GET /api/auth/oidc/login` accepts `client=android`, `code_challenge` (43 base64url chars, S256), `redirect_uri`, `purpose=login|step-up|link`.
   - `redirect_uri` MUST equal `<pkg>:/oidc-done` for one of the `ANDROID_PACKAGE_NAME` packages; anything else → 400. These three values are stored in the OIDC state alongside the existing state/nonce.
   - On callback for an android state, the server does NOT establish a browser session. Instead it:
     - creates 32 random bytes as `code`;
     - stores `sha256(code)` in `oidc_app_codes (code_hash BYTEA PRIMARY KEY, user_id INT REFERENCES users ON DELETE CASCADE, identity JSONB, challenge TEXT NOT NULL, purpose TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL, used_at TIMESTAMPTZ)`, with an expiry of 60 s. For `login`/`step-up` `user_id` is the resolved account; for `link` `user_id` is NULL and `identity` holds the verified issuer, subject and email the browser link flow would have linked;
     - redirects 302 to `<redirect_uri>?code=<b64url>`.
     Linking and signup follow today's callback rules: invite requirement, `oidc_require_invite`, unlinked accounts.
   - `POST /api/auth/oidc/exchange {code, code_verifier}`:
     - It is CSRF-protected like login and uses the login rate limiter.
     - In one statement: `UPDATE oidc_app_codes SET used_at = NOW() WHERE code_hash = $1 AND used_at IS NULL AND expires_at > NOW() RETURNING user_id, challenge, purpose`.
     - Then it checks `base64url(sha256(code_verifier)) == challenge` in constant time.
     - On `purpose=login` it establishes the session exactly as a successful password login does: session id regeneration, `last_login`, failure counters reset. It returns `{ok:true}`.
     - On `purpose=step-up` it requires an existing session whose user equals `user_id` and then marks step-up done (`sess.MarkStepUp()`).
     - On `purpose=link` it requires an existing session and links `identity` to the session's user with exactly the rules of today's browser link (`oidc_intent=link`), including "already linked to another account" → 400 with the web's error key.
     - Any failure returns 400 `{ok:false, error:"invalid_code"}`. The response is identical for unknown, used, expired, wrong-verifier and wrong-user codes.
   - A migration adds the table and an index on `expires_at`. A cleanup deletes rows past `expires_at + 1 day` on the existing cleanup tick.

**Tests:**
1. assetlinks JSON contains both relations.
2. Fingerprint `AB:CD:…` (a fixed 32-byte vector) derives to the expected `android:apk-key-hash:` string.
3. `validOriginList` accepts that string and rejects `android:apk-key-hash:short` and `ftp://x`.
4. `redirect_uri=evil:/oidc-done` → 400.
5. Exchange with the right verifier → 200 and an authenticated session cookie, so `/api/me` then answers 200.
6. The same code a second time → 400.
7. A code older than 60 s → 400.
8. A wrong verifier → 400, and the code is now consumed: a retry with the right verifier also gets 400.
9. A step-up code minted for user A, exchanged on B's session → 400, and B has no step-up.
9b. A link code exchanged without a session → 400; with A's session → A gains the OIDC account; an identity already linked to B → 400 and nothing changes.
10. The exchange is rate-limited after N failures.

**Mutations:**
- MUST-RUN M-B4-1: drop `used_at IS NULL`. Test 6 gets 200; nothing else prevents the reuse.
- MUST-RUN M-B4-2: skip the verifier comparison. Test 8 gets 200 on the wrong verifier.
- MUST-RUN M-B4-3: drop `expires_at > NOW()`. Test 7 gets 200.
- MUST-RUN M-B4-4: skip the session-user check on step-up. Test 9 marks B as stepped up.
- Not run M-B4-5: allow any `redirect_uri`; test 4 gets 302.

An **adversary pass is required** before B4 is deployed to production: one reviewer agent attacks the handoff, as owner memory "Adversary before release" requires.

**Commit:** `feat(auth): Android passkey origins, get_login_creds, OIDC app handoff with PKCE`.

### Task W1 (web, routed by the coordinator to `schautrack-redesign`): dark base on the web

The redesign's dark tokens are true black and hard-coded in four places. Replace them with the table in A1 (Decided question 3):
- `.dark { --dark-base: #1a1a1a; --background: var(--dark-base); … }`, with the derived steps computed in `theme-init.js`, which sets them as inline custom properties on `<html>` from `localStorage["schautrack.darkBase"]` before first paint;
- `theme-color` meta and the manifest colours become `#1a1a1a`;
- a "Dark background" ToggleGroup (Black / Dark grey / Graphite) in Settings → Preferences, with new web keys `settings:preferences.darkBackground`, `…darkBase.black|darkGrey|graphite` added by W1 in all 8 locales with the same English values as the app's `strings_app.xml` entries;
- `e2e/redesign-shell.spec.ts` asserts `rgb(26, 26, 26)`.

Test: choosing Graphite sets `--background` to `#242424` before React mounts, with a spec that reloads and reads the computed style. MUST-RUN M-W1-1: none, because this is not a money, data, privacy or security rule. Not run: remove the `theme-init.js` base application; the reload spec reads `#1a1a1a`.

**Commit:** `feat(web): configurable dark-grey base shared with the Android app`.

---

## App foundation (sequential: A1 ‖ A2, then A3)

### Task A1: design system and generated strings

**Files:** see File map, row A1.

**Interfaces (`ui/theme/`).** The token derivation is the decision and is written out in full:
```kotlin
@Immutable data class StColors(
    val background: Color, val foreground: Color, val card: Color, val cardFg: Color,
    val popover: Color, val popoverFg: Color, val primary: Color, val primaryFg: Color,
    val secondary: Color, val secondaryFg: Color, val muted: Color, val mutedFg: Color,
    val accent: Color, val accentFg: Color, val destructive: Color, val destructiveFg: Color,
    val destructiveText: Color, val border: Color, val input: Color, val ring: Color,
    val chart: List<Color>, val isDark: Boolean,
)
val DarkBase = Color(0xFF1A1A1A)                       // THE one dark constant (default)
val DarkBasePresets = listOf(Color(0xFF000000), DarkBase, Color(0xFF242424)) // Black, Dark grey, Graphite
fun clampDarkBase(c: Color): Color                       // neutralise to grey (mean of channels), clamp 0x00..0x2A
fun lightStColors() = StColors(
    background = White, foreground = Black, card = White, cardFg = Black, popover = White, popoverFg = Black,
    primary = Black, primaryFg = White, secondary = Color(0xFFF5F5F5), secondaryFg = Black,
    muted = Color(0xFFF5F5F5), mutedFg = Color(0xFF737373), accent = Color(0xFFF5F5F5), accentFg = Black,
    destructive = Color(0xFFDC2626), destructiveFg = White, destructiveText = Color(0xFFDC2626),
    border = Color(0xFFE5E5E5), input = Color(0xFFD4D4D4), ring = Black,
    chart = listOf(Black, Color(0xFF525252), Color(0xFFA3A3A3), Color(0xFFD4D4D4), Color(0xFF737373)), isDark = false)
fun darkStColors(base: Color = DarkBase): StColors { val b = clampDarkBase(base); return StColors(
    background = b, foreground = White, card = b.lighter(7), cardFg = White, popover = b.lighter(10), popoverFg = White,
    primary = White, primaryFg = b, secondary = b.lighter(16), secondaryFg = White,
    muted = b.lighter(16), mutedFg = Color(0xFFA3A3A3), accent = b.lighter(16), accentFg = White,
    destructive = Color(0xFFDC2626), destructiveFg = White, destructiveText = White,
    border = b.lighter(25), input = b.lighter(45), ring = White,
    chart = listOf(White, Color(0xFFD4D4D4), Color(0xFF8A8A8A), Color(0xFF525252), Color(0xFFA3A3A3)), isDark = true) }
enum class ThemePref { Light, Dark, System }
@Composable fun SchautrackTheme(pref: ThemePref = ThemePref.System, darkBase: Color = DarkBase, content: @Composable () -> Unit)
val LocalStColors: ProvidableCompositionLocal<StColors>
object StRadius { val sm = 6.dp; val md = 8.dp; val lg = 10.dp; val xl = 14.dp; val fab = 16.dp }
object StSize { val control = 44.dp; val controlLg = 48.dp; val navItem = 56.dp; val fab = 56.dp }
```
`StColors.toColorScheme()`: primary/onPrimary = primary/primaryFg, and secondary and tertiary the same; primaryContainer = secondaryContainer = tertiaryContainer = accent, each `on…` = foreground; background = surface = background, onBackground = onSurface = foreground; surfaceVariant = muted, onSurfaceVariant = mutedFg; surfaceContainerLowest = background, Low = Container = card, High = popover, Highest = muted, surfaceBright = popover, surfaceDim = background; outline = input, outlineVariant = border; error = destructive, onError = destructiveFg, errorContainer = background, onErrorContainer = destructiveText; inverseSurface = foreground, inverseOnSurface = background, inversePrimary = background; surfaceTint = Transparent; scrim = Black. No dynamic colour, tonal elevation 0. Typography is Noto Sans per the redesign plan's Decided question 16, with these slots: displaySmall 36/40 W600 with `tnum`, headlineSmall 24/32 W600 -0.6sp, titleMedium 16/24 W600, bodyLarge 16/24, bodyMedium 14/20, bodySmall and labelSmall 12/16, labelLarge 14/20 W500. Shapes are 6/8/10/14. `values-night/colors.xml` and the splash use `#1A1A1A`, so the first frame does not flash black. Delete `MacroShades*`, `LocalMacroShades`, `ErrorRed*` and `DarkPalette`, and remove their uses in `ui/day`, `ui/weight` and `ui/common` with mechanical replacements (`colorScheme.onSurfaceVariant`, `colorScheme.error`). Those are the only edits A1 makes outside its rows; list them in the PR body.

**Components (`ui/design/`):**
- One file per group: `StButton` (default, outline, secondary, ghost, link, destructive, destructiveOutline; sizes default, sm, lg, icon; `loading`), `StTextField` / `StTextArea` / `StSelect` / `QuantityStepper`, `StCard` / `StAlert`, `StSheet` (ResponsiveDialog; header with a Back slot, sticky footer), `StAlertDialog`, `StTabs` / `StToggleGroup`, `StSwitch` / `StCheckbox`, `StToastHost` (an undo action that does not dismiss an open sheet), `StBadge` / `StProgress` / `StSkeleton` / `StSeparator`, `StatusRing` / `MacroBar` (with `Modifier.hatch()`) / `DayDot`, `LineChart` (series with dash spec), `PageHeader`, `EmptyState`, `ErrorState`, `PageSkeleton`, `Logo`, `LucideIcons`.
- The visual specs are the redesign plan's "Design system" section (f42fff51), translated 1px = 1dp: controls 44dp tall (lg 48) with md radius, 1dp `input` border and a `ring` focus border; cards xl radius, 1dp `border`, `card` fill, padding 16; sheets lg top radius with a 100×8dp muted handle; toasts on `popover` with a 1dp border; the selected ToggleGroup item is a solid fill. Status encodings follow the redesign plan's Decided question 6: ring stroke success = foreground solid, warning = foreground dashed 6/4, danger = destructive, none = mutedFg; bars use `Modifier.hatch()` (135° stripes 3 on 4 off) for warning; day dots: under = foreground, over = hatch + 1dp border, over_threshold = destructive, zero = muted, none = dashed border, selected = 2dp ring at 2dp offset, today = 2dp underline.

**Strings:**
- The source is a vendored snapshot, `android/app/src/main/strings-source/<lang>/*.json`, copied from `schautrack-redesign`'s `client/src/i18n/locales` after its Foundation (the sha goes in `strings-source/SOURCE_REF`). It is not the in-tree `client/`, which on `native-android-monorepo` still holds the pre-redesign wording. F refreshes the snapshot from `main`. Lanes never edit it.
- `android/scripts/gen_strings.py [--check]` reads the snapshot and writes `res/values{-xx}/strings_web.xml`.
- The name is `<ns>__<key path, '.'→'_'>`, lowercased; non `[a-z0-9_]` becomes `_`.
- i18next `{{x}}` becomes positional `%1$s`, `%2$s`, … in order of first appearance. The same variable reused gets the same index.
- `_one` / `_other` (and the `_few` / `_many` the pl locale has) become `<plurals>`.
- It escapes `'`, `"`, `@`, `?` at the start of a value, `<` and `&`. It emits keys sorted.
- `--check` exits 1 if the committed files differ from the output.
- `android-ci.yml` gains `python3 android/scripts/gen_strings.py --check`.
- `strings_app.xml` holds: `theme_base_black` "Black", `theme_base_dark_grey` "Dark grey", `theme_base_graphite` "Graphite", `theme_dark_background` "Dark background", `rescope_title` "Sign in again to enable new features", `rescope_body` "This version of the app can do more. Sign in once more so it can ask the server for access.", `open_in_browser` "Opens in your browser", `passkey_needs_android14` "Passkeys need Android 14 or later on this device.".

**Tests:**
1. `darkStColors()` gives background `#1A1A1A`, card `#212121`, popover `#242424`, muted `#2A2A2A`, border `#333333`, input `#474747`.
2. `darkStColors(Color(0xFF242424))` gives card `#2B2B2B`.
3. `clampDarkBase(#404040) == #2A2A2A`; `clampDarkBase(#102030)` is grey.
4. `mutedFg` has a contrast of at least 4.5:1 against `card` for every preset and for the clamp maximum.
5. `destructiveText` is `foreground` in dark and `#DC2626` in light.
6. `NoRawColorTest` scans `APP/ui/**` except `ui/theme/**` for `Color(0x` and finds none.
7. `test_gen_strings.py` (pure Python, `python3 -m unittest`):
   - `"{{n}} left of {{goal}}"` → `%1$s left of %2$s`;
   - `{"x_one":"1 day","x_other":"{{count}} days"}` → plurals;
   - an apostrophe is escaped;
   - `--check` fails on a stale file.
8. Robolectric: `StButton(destructiveOutline)` text colour is `foreground` under dark.

**Mutations:**
- Not run M-A1-1: card step 7→5; test 1 fails.
- Not run M-A1-2: drop the apostrophe escape; test 7 fails.
- None is MUST-RUN, because this is visual and tooling code with no money, data, privacy or security rule.

**Verification:** the `DesignGallery` debug composable (a `@Preview` plus a debug-only activity `DesignGalleryActivity`, registered in `src/debug/AndroidManifest.xml`) renders every component in light, dark, Black and Graphite. Screenshot it with recipe S against the redesign's component screenshots once P5 holds.

**Commit:** `feat(android): shadcn-matching design system, configurable dark-grey base, strings generated from the web catalogue`.

### Task A2: app data contract (v1 domains, session client, step-up, events)

**Files:** see File map, row A2. The legacy `SchautrackApi`, `ApiClient` and `AuthClient` stay and compile, so today's screens keep working until their lanes replace them. F removes `SchautrackApi`.

**Interfaces.** This is the contract every lane codes against, written out in full. The DTOs live in `data/model/*.kt` as `@Serializable` classes mirroring the server JSON one to one, with `@SerialName` for snake_case. The v1 DTOs follow B1 above; the session DTOs follow the handler JSON. `Optional<T>` is a small sealed type with `Absent` and `Value(v: T?)`, serialised so that Absent keys are omitted and `Value(null)` is sent as `null`.
```kotlin
// data/http/V1Http.kt — bearer, problem+json → ApiException(status, type, detail, invalidParams), 401 → onUnauthorized
// data/http/SessionHttp.kt — persisted cookie, X-CSRF-Token from GET /api/csrf (refetch once on 403 "Invalid CSRF token"),
//   403 {requireStepUp:true, methods, totpRequired} → throw StepUpRequired(methods: Set<StepUpMethod>, totpRequired)
//   401 or redirect to /login → throw SessionExpired;  {ok:false,error} → ApiException(status, null, error)
enum class StepUpMethod { Password, Passkey, Oidc }
interface MeApi { suspend fun me(): Me; suspend fun patch(p: MePatch): Me }
interface DaysApi { suspend fun days(from: LocalDate, to: LocalDate, user: Long? = null): Days }
interface EntriesApi {
    suspend fun list(date: LocalDate, user: Long? = null): List<Entry>
    suspend fun create(body: EntryCreate, idempotencyKey: String): Entry
    suspend fun update(id: Long, patch: EntryPatch): Entry
    suspend fun delete(id: Long)
    suspend fun saveAsFood(id: Long, idempotencyKey: String): SavedFood
}
interface WeightApi {
    suspend fun list(user: Long? = null, limit: Int = 120): List<Weight>
    suspend fun put(date: LocalDate, weight: Double, bodyFat: Optional<Double>): Weight
    suspend fun delete(date: LocalDate)
}
interface FoodsApi {
    suspend fun saved(user: Long? = null): List<SavedFood>
    suspend fun create(body: SavedFoodInput, idempotencyKey: String): SavedFood
    suspend fun update(id: Long, patch: SavedFoodPatch): SavedFood
    suspend fun delete(id: Long)
    suspend fun track(id: Long, date: LocalDate, idempotencyKey: String): Entry
    suspend fun barcode(code: String): BarcodeFood
    suspend fun estimate(imageDataUri: String, context: String?, idempotencyKey: String): Estimate
}
interface TodosApi {
    suspend fun list(): List<Todo>
    suspend fun create(body: TodoInput, idempotencyKey: String): Todo
    suspend fun update(id: Long, patch: TodoPatch): Todo
    suspend fun delete(id: Long)
    suspend fun day(date: LocalDate, user: Long? = null): List<TodoDayItem>
    suspend fun setCompletion(id: Long, date: LocalDate, done: Boolean)
}
interface NotesApi { suspend fun get(date: LocalDate, user: Long? = null): Note; suspend fun put(date: LocalDate, content: String): Note }
interface PlanApi {
    suspend fun plan(): Plan
    suspend fun putMetrics(m: PlanMetrics): Plan
    suspend fun clearMetrics()
    suspend fun putGoal(g: PlanGoalInput): Plan
    suspend fun abandonGoal()
    suspend fun applyBudget(idempotencyKey: String): Plan
}
interface LinksApi {
    suspend fun links(): Links                       // data + pending + max_links + available_slots
    suspend fun request(email: String, idempotencyKey: String): LinkRequest
    suspend fun accept(requestId: Long, idempotencyKey: String): Link
    suspend fun dismiss(requestId: Long)            // decline incoming or cancel outgoing
    suspend fun update(userId: Long, patch: LinkPatch): Link
    suspend fun remove(userId: Long)
}
interface EventsApi { fun events(): Flow<ServerEvent> }   // okhttp-sse; ServerEvent(name, sourceUserId: Long?)
interface AuthApi /* extends the existing one */ {
    // existing: login, submitTotp, verifyEmail, mintToken, sessionCookie
    suspend fun authInfo(): AuthInfo                 // GET /api/auth/info
    suspend fun registrationInfo(): RegistrationInfo
    suspend fun captcha(): Captcha
    suspend fun register(step: RegisterStep): RegisterResult
    suspend fun resendVerification(captcha: String?): ResendResult
    suspend fun forgotPassword(email: String, captcha: String?)
    suspend fun resetPassword(code: String, password: String?, confirm: String?): ResetResult
    suspend fun reset2fa(step: Reset2faStep): Reset2faResult
    suspend fun passkeyLoginBegin(): String          // requestJson for Credential Manager
    suspend fun passkeyLoginFinish(responseJson: String): LoginStep
    fun oidcStartUrl(challenge: String, purpose: OidcPurpose, redirectUri: String): HttpUrl
    suspend fun oidcExchange(code: String, verifier: String): LoginStep
    suspend fun revokeToken(id: Long)
}
interface StepUpApi {
    suspend fun password(password: String, totp: String?)
    suspend fun passkeyBegin(): String
    suspend fun passkeyFinish(responseJson: String)
    // OIDC step-up = AuthApi.oidcStartUrl(purpose = StepUp) + oidcExchange
}
interface AccountApi {   // session surface; S+ marked calls may throw StepUpRequired
    suspend fun settings(): AccountSettings         // GET /api/settings + GET /api/me merged
    suspend fun requestEmailChange(email: String)   // S+
    suspend fun verifyEmailChange(code: String); suspend fun cancelEmailChange()
    suspend fun changePassword(new: String, confirm: String) // S+
    suspend fun totpSetup(): TotpSetup; suspend fun totpCancel()
    suspend fun totpEnable(code: String): List<String>        // S+, backup codes
    suspend fun totpDisable(code: String)                     // S+
    suspend fun backupCodes(): List<String>                   // S+
    suspend fun passkeys(): List<Passkey>
    suspend fun passkeyRegisterBegin(): String                // S+, creationJson
    suspend fun passkeyRegisterFinish(name: String, responseJson: String)
    suspend fun passkeyRename(id: Long, name: String); suspend fun passkeyDelete(id: Long) // delete S+
    suspend fun oidcUnlink(accountId: Long)                   // S+
    suspend fun tokens(): TokenList; suspend fun createToken(name: String, scopes: List<String>, expiresInDays: Int?): MintedToken // S+
    suspend fun deleteToken(id: Long)
    suspend fun export(sink: OutputStream)                    // S+, streams the JSON
    suspend fun import(source: InputStream, dryRun: Boolean): ImportReport // S+
    suspend fun deleteAccount(password: String?)              // S+
    suspend fun aiSettings(body: AiSettingsInput)             // POST /settings/ai
    suspend fun logout()
}
interface AdminApi {
    suspend fun overview(sort: AdminSort, page: Int): AdminOverview   // users + settings(+source) + flags
    suspend fun deleteUser(id: Long)
    suspend fun saveSettings(values: Map<String, String?>)              // null → "__unset__"
    suspend fun invites(): List<Invite>; suspend fun createInvite(email: String?): Invite; suspend fun deleteInvite(id: Long)
}
class Apis(val me: MeApi, val days: DaysApi, val entries: EntriesApi, val weight: WeightApi, val foods: FoodsApi,
           val todos: TodosApi, val notes: NotesApi, val plan: PlanApi, val links: LinksApi, val events: EventsApi,
           val auth: AuthApi, val stepUp: StepUpApi, val account: AccountApi, val admin: AdminApi)
val APP_SCOPES = listOf("entries:write","weight:write","todos:write","foods:write","notes:write",
                        "plan:write","links:write","settings:write","ai:estimate")
```
- Each interface has an OkHttp implementation in `data/api/<Domain>Client.kt` and a fake in `TEST/fakes/Fake<Domain>Api.kt`. A fake records calls and returns canned data or a queued throwable, so lane tests need nothing new from A2.
- `SessionStore` gains `themePref`, `darkBase`, `lastScopes`. `MemoryCookieJar` is seeded from the persisted session cookie and writes rotated cookies back.

**Tests** (MockWebServer, `Fixtures.kt`):
1. `MePatch(goals = MacroPatch(protein = Optional.Value(null)))` serialises to exactly `{"goals":{"protein":null}}`, with absent leaves omitted.
2. `SessionHttp` on 403 `{"error":"Invalid CSRF token"}` refetches `/api/csrf` once and retries; a second 403 surfaces as `ApiException`.
3. 403 step-up body → `StepUpRequired({Password, Passkey}, totpRequired=true)`.
4. A 302 to `/login` → `SessionExpired`.
5. A rotated `Set-Cookie` is persisted.
6. `EventsApi` parses `event: entry-change` / `data: {"sourceUserId":7}` into `ServerEvent("entry-change", 7)` and ignores `ping`.
7. `FoodsApi.track` and `EntriesApi.create` send the `Idempotency-Key` header; a retry after a timeout reuses the same key.
8. `AdminApi.saveSettings(mapOf("smtp_host" to null))` sends `"__unset__"`.
9. The OIDC verifier is 43–128 chars from the unreserved set, and the challenge equals `b64url(sha256(verifier))` for RFC 7636 appendix B's vector.
10. `revokeToken` hits `POST /api/tokens/{id}/delete` with CSRF.

**Mutations:**
- MUST-RUN M-A2-1 (data): serialise `Optional.Value(null)` as an absent key. Test 1 fails, because the body becomes `{"goals":{}}`, which the server would read as "no change". No other encoder path exists.
- MUST-RUN M-A2-2 (security): do not refetch the CSRF token on a 403 (retry with the stale one). Test 2 fails on the second request's header value.
- MUST-RUN M-A2-3 (data): generate a new Idempotency-Key per retry. Test 7 sees two different keys.
- MUST-RUN M-A2-4 (security): compute the PKCE challenge as plain (verifier). Test 9's vector fails.
- Not run M-A2-5: drop `ping` filtering; test 6 emits an extra event.

**Commit:** `feat(android): typed v1 and session API contract, step-up, events, PKCE`.

### Task A3: shell, navigation, theme preference, re-scope, stubs

**Files:** see File map, row A3. Depends on A1 and A2 being merged.

**Interfaces:**
```kotlin
// ui/shell/Nav.kt
enum class Tab { Today, Plan, Settings, Account }
sealed interface Route { data object Root : Route; data class Admin(val section: AdminSection = AdminSection.Users) : Route
    data class Auth(val screen: AuthScreen) : Route }
class NavState { val tab: Tab; fun push(r: Route); fun back(): Boolean; fun open(o: Overlay); fun close() }
// ui/shell/AppShell.kt
@Composable fun AppShell(apis: Apis, me: Me, nav: NavState, events: SharedFlow<ServerEvent>, onSessionExpired: () -> Unit)
// ui/shell/ThemeController.kt — reads/writes SessionStore.themePref/darkBase; SchautrackTheme(pref, base) at the root
// ui/shell/TourController.kt — `val requested: StateFlow<Boolean>`; L5 calls request(), L1 shows the tour and calls done()
```
**Stub entry files.** A3 creates each with its final signature and a `PageSkeleton` body. Each is then owned by the lane in brackets:
- `ui/today/TodayScreen.kt` (L1)
- `ui/addfood/AddFoodSheet.kt` (L2)
- `ui/todos/TodosCard.kt` (L3)
- `ui/notes/NoteCard.kt` (L3)
- `ui/plan/PlanScreen.kt`, `ui/plan/PlanCards.kt` (`PlanCard`, `GoalPromptCard`) (L4)
- `ui/settings/sections/{GoalsSection,PreferencesSection,SavedFoodsSection,TodosNotesSection,SharingSection,AiSection,HelpSection}.kt` (as in the File map)
- `ui/account/AccountScreen.kt`, `ui/account/StepUpSheet.kt` (L7)
- `ui/admin/AdminScreen.kt` (L7)
- `ui/auth/AuthScreens.kt` (L6)

Each stub's signature takes `(apis: Apis, me: Me, nav: NavState, …)` with lane-specific callbacks, written in the stub. A lane may add parameters only with defaults.

**Behaviour:**
- `MainActivity` composes `SchautrackTheme(pref, base)` around `AppRoot`, and sets the status and nav bar icon tint from the resolved theme.
- The bottom nav is custom, per the redesign plan's Decided question 10: background at 95% with a 1dp top border and nav-bar inset, 12sp labels, Lucide CalendarDays, Target, Settings and User icons at 20dp, active item foreground semibold with a 2dp top bar, inactive mutedFg, and an 8dp dot on Settings when `links.pending.incoming` is not empty (refreshed on `link-change` events). It keeps the `tab-today|plan|settings|account` test tags.
- `SettingsScreen` is the grouped page: chip section nav plus the seven section stubs in order Goals & tracking, Saved foods, Todos & notes, Preferences, Sharing, AI, Help & about.
- Server version check (Decided question 20) runs first, then the re-scope check (Decided question 9), after `me` loads. The Login route has a re-auth mode (Decided question 10).
- `EventsApi` is collected while the app is resumed and exposed as a `SharedFlow`. Debouncing is the lanes' business.
- The manifest adds an `<activity-alias>`-free intent filter on `MainActivity` for scheme `${applicationId}`, path `/oidc-done`, `launchMode=singleTop`. `onNewIntent` forwards the code to a `OidcRedirectBus` in `ui/shell`.
- `E2eBase.kt` provides the server/email/password instrumentation args, a `login()` helper, `setTheme(Light|Dark)`, and `shot(name)`, which writes `{light|dark}-<name>.png` to `/sdcard/Download/parity/`.

**Tests:**
1. `NavState`: Back closes the overlay, then pops the route, then goes to Today, then returns false.
2. Re-scope:
   - with `me.token.scopes` missing `todos:write`, the state is `RescopeRequired`;
   - after login the fake records `revokeToken(oldId)` BEFORE `mintToken`;
   - scopes the server catalogue does not offer are not required.
3. `ThemeController` persists `Dark` and `#242424`, and a new instance reads them back.
3b. `me.server.version = "2.9.1"` with `MIN_SERVER_VERSION = "3.0.0"` → `ServerTooOld(found="2.9.1")`; `"3.0.0"` and `"3.1.0-rc1"` pass; an unparseable version passes and logs (a dev build must not be locked out).
4. The pending-badge state turns on for one incoming request and off after a `link-change` refetch shows none.
5. `OidcRedirectBus` ignores an intent whose scheme is not the applicationId.

**Mutations:**
- MUST-RUN M-A3-1 (data/security): mint before revoking. Test 2's call order assertion fails; with `MaxTokensPerUser` the real server would 409. The fake enforces nothing, so the order assertion is the decisive check.
- Not run M-A3-2: treat `system` as light; test 3 still passes. The resolution is covered by the gallery screenshot only.
- Not run M-A3-3: drop the overlay-first Back; test 1 fails.

**E (once for A1–A3 together, at the end of A3):** login → each tab renders its stub → set dark → `shot("shell")`, then S against the web shell.

**Commit:** `feat(android): app shell with four tabs, theme preference, re-scope, lane stubs`.

---

## Feature lanes (parallel after A3; at most three at once; suggested order L1, L2, L4 → L3, L5, L6 → L7)

Every lane:
- uses only `Apis`, `ui/design` and `strings_web` / `strings_app`;
- follows the existing pattern of one `XScreen.kt` plus one `XViewModel` with an immutable `XState` in a `StateFlow`, the ViewModel taking interfaces and callbacks;
- shows `ErrorState` / `EmptyState` / `PageSkeleton` as the redesign does for the same page;
- ends with gate AND, its MUST-RUN batch, E for its flow class, and S for its screens in light and dark.

### Task L1: Today (day view, timeline, friend view, weight row, realtime, tour)

**Files:** see File map, row L1.

**API:** `me`, `days.days`, `entries.list/update/delete`, `weight.list/put/delete`, `links.links`, `events`, `me.patch(onboardingCompleted)`.

**Behaviour:**
- PageHeader "Today" with the `‹ date ›` control; the date picker cannot pass `me.server.today`. Midnight rollover works off `server.today` plus the user's timezone.
- TodayPanel: a `StatusRing` with calorie total vs goal; goal delta text with a check or triangle icon ("x left" / "x over"); macro `MacroBar`s for each `me.user.enabled` macro, with status from goal and mode. When `goal_modes` is `target` the wording is the web's "remaining" / "Goal met".
- Entry list: inline edit (name, amount, macros, time), and delete with toast "Undo". Undo re-creates the entry with the same fields and a new idempotency key. The entry menu has a "Save as food" slot that calls L2's `saveEntryAsFood(entry)` (A3 stub signature).
- Timeline: a range ToggleGroup 7/14/30/60/120 plus Custom (start and end dates). Share cards for self plus each link with `shares_with_me.nutrition` show `DayDot`s from `days.days(range, user)`. Tapping a dot selects that day; tapping a card switches the view.
- Friend view: the PageHeader switcher, a "Read-only" badge, "Back to me", no FAB, no edit. Cards for unshared categories show "Not shared".
- The weight row edits weight and body fat. Body fat is three-state: leave it, set it, or clear it (`Optional.Value(null)`). The row shows only when `features.body_fat` is on.
- The slots for `TodosCard`, `NoteCard`, `PlanCard` and `GoalPromptCard` are called as A3 stubbed them.
- The FAB opens `AddFoodSheet`.
- Realtime: `entry-change`, `todo-change` and `note-change` events for the viewed user refetch within a 300 ms debounce.
- Welcome tour: shown when `!me.user.onboarding_completed` or `TourController.requested`. Four steps with the web's `onboarding` keys; finishing calls `me.patch(onboardingCompleted = true)`.

**Tests (ViewModel, fakes):**
1. The 2026-11-02 data from B2 test 6 gives a ring status of `warning` for `over` and `danger` for `over_threshold`.
2. Delete then Undo calls `create` with identical fields and a key different from the original.
3. In friend view every write action is absent: VM `canEdit=false`, and a Robolectric Compose test of `TodayScreen` in friend view asserts `onNodeWithTag("add-entry").assertDoesNotExist()` and no `edit-entry-*` / `delete-entry-*` nodes.
4. Body fat Absent vs `Value(null)`: "clear" sends null; "leave" sends no key.
5. An event for another user while viewing self causes no refetch; an event for self refetches once within the debounce.
6. Today comes from `me.server.today`: with the fake device clock a day ahead, the selected day is still the server's.

**Mutations:**
- MUST-RUN M-L1-1 (data): Undo reuses the original idempotency key. Test 2 fails on key equality. The server would replay the deleted entry's create and restore nothing, which is the data loss the test guards.
- MUST-RUN M-L1-2 (privacy/data): render the FAB regardless of `canEdit`. Test 3's `add-entry` node exists, so `assertDoesNotExist` fails; the assertion is on the composed tree, the layer the mutation changes. The server blocks writes to linked data, but the sheet would write to the CALLER's day while the user believes it is the friend's.
- Not run M-L1-3: use `LocalDate.now()`; test 6 fails.

**E:** `TodayFlow`:
1. Add an entry through the A3 stub (L2 may not be merged; seed via API in setUp instead).
2. Edit, delete, Undo.
3. Switch the range to 30, tap a dot.
4. Switch to the friend account's view (the friend shares nutrition, seeded in setUp).
5. Log weight with body fat.
6. Finish the tour.

Shots: `today`, `today-friend`, `timeline`, `tour`.

**Commit:** `feat(android): Today — panel, entries with undo, timeline, friend view, weight row, tour, realtime`.

### Task L2: Add food (manual, photo, barcode, saved foods) and saved-food settings

**Files:** see File map, row L2.

**API:** `entries.create/saveAsFood`, `foods.*`, `links.links` (friends sharing `savedfoods`), `me.user.ai`.

**Behaviour:**
- `AddFoodSheet` is one `StSheet` whose body switches between Manual, Scan, Photo and Saved. A view replaces the body and never stacks; Back returns to Manual first.
- Manual: amount accepts a math expression (`+ - * /`, parentheses, decimal comma or point). It is evaluated by `AmountExpression.kt`, a pure recursive-descent parser with no `eval`. The result is rounded half-up to an int. There are also name, time (default now in the user's timezone) and date (the viewed day), plus macros for the enabled ones. Under auto-calc, calories are never sent.
- Photo:
  - Camera or gallery, then `ImageEncoder` (moved) and `foods.estimate`.
  - It shows "used / limit" from `me.user.ai` and refreshes `me` after each estimate.
  - When `remaining == 0`, the button is disabled with the web's limit text.
  - It is shown only with `server.features.ai_estimate` and `ai:estimate` in the scopes.
- Scan: CameraX preview plus a ZXing analyser at most every 250 ms. The first stable code (the same value twice) calls `foods.barcode`, then prefills Manual. A 404 shows the web's "not found" copy. It needs `server.features.barcode`.
- Saved: the list is own foods plus friends' shared foods (Decided question 15), grouped by owner, with search. Track calls `foods.track(id, viewedDay, key)`. A chips row of the first 8 own foods sits above Manual.
- `saveEntryAsFood(entry)`, a top-level function in `ui/addfood`, is called by L1's entry menu. It shows a toast with "View".
- Settings → Saved foods section: a CRUD list with the emoji picker the web has (a free-text single emoji, validated as one grapheme), amount and macros.

**Tests:**
1. `AmountExpression`:
   - `"2*150+30"` → 330;
   - `"(100+50)/2"` → 75;
   - `"1,5*100"` → 150;
   - `"12.5"` → 13 (half-up);
   - `"10/0"`, `"2**3"`, `"abc"` and `""` → error;
   - a nesting depth over 32 → error, so it cannot overflow the stack.
2. Under auto-calc, the create body has no `calories` key.
3. Barcode debounce: codes A, B, B → one lookup, for B.
4. Saved-foods aggregation: own list plus friend 7 (shares savedfoods) plus friend 8 (does not share) → requests for self and 7 only.
5. Track uses the viewed day, not today.
6. Photo: `remaining=0` → the estimate action is disabled and the fake records no `estimate`.

**Mutations:**
- MUST-RUN M-L2-1 (money): ignore `remaining == 0`. Test 6 records an estimate call. The server's cap also rejects it, but the per-call cost and the limiter budget are spent first; that is the money rule.
- MUST-RUN M-L2-2 (privacy): request `?user=` for every link. Test 4 records a request for 8. The server would 403, but the request leaks intent and fails the whole aggregation.
- MUST-RUN M-L2-3 (data): send `calories` under auto-calc. Test 2 fails.
- Not run M-L2-4: drop the depth limit; test 1's depth case throws `StackOverflowError` instead of returning an error.

**E:** `AddFoodFlow`: manual with expression; Saved → Track; Photo from a gallery fixture (staging has AI configured: if `ai_estimate=false`, the step is skipped and the skip is reported); Scan using a test image injected through the CameraX test rule; save entry as food. Shots: `addfood-manual`, `addfood-saved`, `addfood-photo`, `settings-saved-foods`.

**Commit:** `feat(android): Add food sheet — expression amounts, AI photo with usage, barcode, saved foods`.

### Task L3: Todos and notes

**Files:** see File map, row L3.

**API:** `todos.*`, `notes.*`, `me.patch(features.todos|notes)`.

**Behaviour:**
- `TodosCard` (Today) lists the day's todos with a checkbox, line-through when done, a streak badge and "missed since". Toggling calls `setCompletion` optimistically and reverts with a toast on error. It is read-only in friend view, and shown only when `features.todos` (or, in friend view, when the friend shares todos).
- `NoteCard` autosaves 800 ms after the last keystroke and on leaving the screen. It shows "Saved" / "Saving…" from the web keys. In friend view it is read-only.
- The Settings section has toggles for todos and notes, and todo definitions CRUD: name, schedule daily or weekdays (a 7-chip ToggleGroup Mon–Sun), time of day (the time picker), and sort by drag handle or up/down buttons, sending `sort` via `update`.

**Tests:**
1. Notes autosave: typing "a", "ab", "abc" within 800 ms → one `put("abc")`. Leaving with unsaved text flushes immediately.
2. A failed `setCompletion` reverts the checkbox and shows a toast.
3. A weekdays schedule `[1,3,5]` serialises as the server expects (read `v1_todos.go`'s input struct).
4. Toggling notes off hides `NoteCard`.

**Mutations:**
- MUST-RUN M-L3-1 (data): drop the flush on leave. Test 1's leave case records no `put`, and the note text is lost. The debounce never fires after the ViewModel is cleared.
- Not run M-L3-2: no revert on failure; test 2 fails.

**E:** `TodosNotesFlow`: create a weekday todo, tick it on Today, write a note, leave, come back, and the text is there. Shots: `today-todos-notes`, `settings-todos`.

**Commit:** `feat(android): todos and notes — Today cards, autosave, definitions, toggles`.

### Task L4: Goals, preferences, plan and weight history

**Files:** see File map, row L4.

**API:** `me.patch` (goals, goal_modes, enabled, goal_threshold, auto_calc_calories, features.body_fat, weight_unit, timezone, language), `plan.*`, `weight.list`.

**Behaviour:**
- Goals & tracking: the calorie goal, on/off and mode; for each macro, on/off plus goal plus mode; a threshold slider 0–99; auto-calc, enabled only when P, C and F are on, with the web's helper line; a body-fat toggle. Saves send only changed leaves; a cleared field sends `Value(null)`.
- Preferences: weight unit, timezone (search list plus "use device time zone"), language (8 locales; the app applies it with `AppCompatDelegate.setApplicationLocales` and `me.patch(language)`), theme ToggleGroup Light/Dark/System, and "Dark background" ToggleGroup Black / Dark grey / Graphite. The last two go through `ThemeController` and apply live.
- Plan tab:
  - PageHeader "Plan".
  - Metrics card with a sheet: height, birth year, sex, activity; "Clear" calls `clearMetrics`.
  - Goal card with a sheet: target, pace rate or date. A 409 `no-current-weight` shows the web's "Log a weight entry before setting a goal".
  - Budget, BMI and healthy range.
  - "Apply as my calorie goal" calls `applyBudget`, then refreshes `me`.
  - "Abandon goal" opens a confirm AlertDialog.
  - `LineChart` with actual / plan / target / body fat / today line, per the redesign's chart spec.
  - A "History" sheet holds the moved 120-reading weight list with delete.
- `PlanCard` and `GoalPromptCard` for Today, as on the web: dismiss is stored locally, as the web does.

**Tests:**
1. Changing only protein's goal 150→160 sends `{"goals":{"protein":160}}` and nothing else.
2. Clearing the fiber goal sends `{"goals":{"fiber":null}}`.
3. The auto-calc toggle is disabled when fat is off, and turning fat off while auto-calc is on shows auto-calc off after the server echo.
4. A 409 `no-current-weight` maps to the web copy.
5. `applyBudget` refreshes `me`, and the Today ring goal updates (VM state).
6. Theme pick Graphite → `ThemeController.darkBase == #242424`.
7. In a lb account, the goal sheet prefills from `plan.goal` in lb, and the submit sends the same number.

**Mutations:**
- MUST-RUN M-L4-1 (data): send the whole goals object on every save. Test 1 fails on body equality. With an unchanged-but-stale form value this would overwrite a goal changed on the web meanwhile.
- MUST-RUN M-L4-2 (data): convert lb→kg in the app before `putGoal`. In test 7 the body has 74.8 instead of 165, so the server would convert twice.
- Not run M-L4-3: ignore 409 mapping; test 4 fails.

**E:** `PlanGoalsFlow`: set a macro goal with target mode, then see the Today pill change; set metrics and a goal, apply the budget, and see the Today goal change; switch to lb and back; pick Graphite. Shots: `settings-goals`, `settings-preferences`, `plan`, `plan-goal-sheet`, `weight-history`.

**Commit:** `feat(android): goals and preferences, plan tab with chart, weight history`.

### Task L5: Sharing, AI settings, Help & about

**Files:** see File map, row L5.

**API:** `links.*`, `account.settings/aiSettings`, `/api/health` (via `AuthApi.authInfo` or a tiny `get` in `ui/sharing`'s ViewModel through `Apis.account`).

**Behaviour:**
- Sharing:
  - Invite by email; the field is disabled when `available_slots == 0`, with the web's slot text.
  - Incoming requests: Accept / Decline. Outgoing: Cancel.
  - The linked list shows each friend with label rename (inline), per-category share switches (nutrition, weight, todos, notes, saved foods) for MY direction, "Shared with you" badges from `shares_with_me`, and Unlink (confirm).
  - Live refresh on `link-*` events.
- AI: the provider Select (the web's providers), the key field (shows `…last4`, Clear), model and daily limit. The global-key state text comes from the settings payload. Saving calls `account.aiSettings`, which goes over the session (Decided question 8). `SessionExpired` → re-auth.
- Help & about:
  - Replay tour calls `TourController.request()` and switches to Today.
  - Version from `/api/health` plus the app's `versionName`.
  - Privacy, Terms, Imprint (only when legal is enabled), the API docs link, GitHub and Report issue open in a Custom Tab.
  - The Report issue URL is the web's prefilled template with app version and Android version.

**Tests:**
1. `available_slots=0` disables invite; `max_links` is shown.
2. A share switch for weight sends `update(userId, LinkPatch(sharesToThem = {weight=true}))` only.
3. Accept uses `accept`; decline and cancel both use `dismiss`.
4. An empty AI key with an unchanged provider sends no key-clearing field (mirrors `shouldClearStoredAIKey`); Clear sends `clear_settings`.
5. The Report issue URL contains the app and OS version and no email address.

**Mutations:**
- MUST-RUN M-L5-1 (privacy): Report issue includes `me.user.email` in the body. Test 5 fails. Nothing else strips it, because the URL goes to a public GitHub issue form.
- MUST-RUN M-L5-2 (privacy): the share switch sends all five categories with current UI values. Test 2 fails on body equality. A stale UI would re-share a category the user just revoked on the web.
- Not run M-L5-3: invite always enabled; test 1 fails.

**E:** `SharingFlow` (two accounts): A invites B; B accepts on the same device (switch account via logout and login); A shares weight; B sees A's weight on Today; A unlinks. Also set the AI provider and open Report issue (assert a Custom Tab intent). Shots: `settings-sharing`, `settings-ai`, `settings-help`.

**Commit:** `feat(android): sharing management, AI settings, help and about`.

### Task L6: Auth (login methods, register, verify, forgot/reset, lost 2FA)

**Files:** see File map, row L6.

**API:** `AuthApi` (all), `StepUpApi` none, Credential Manager, Custom Tabs, `OidcRedirectBus`.

**Behaviour:**
- Login keeps today's stages (password, captcha, TOTP or backup code, email code, lockout).
- It adds:
  - "Sign in with a passkey" (API 34+, `authInfo.passkeys`): Credential Manager `GetPublicKeyCredentialOption(requestJson)`, then `passkeyLoginFinish`, then mint.
  - "Sign in with SSO" (`authInfo.oidc`):
    1. Generate verifier and challenge.
    2. Open the Custom Tab at `oidcStartUrl(…, Login, "<applicationId>:/oidc-done")`.
    3. Receive the code via `OidcRedirectBus`, then `oidcExchange`, then mint.
    4. The verifier lives in `SavedStateHandle` so process death does not lose it, and is discarded after one use.
  - The OIDC error redirects (`/login?error=*`) map to the web's copy. The Custom Tab shows them, and the app shows the "Sign-in was cancelled" state when the user returns without a code.
- Register is multi-step as on the web: invite code (prefilled from an `?invite=` deep link to `/register`, handled by A3's intent filter), email, password, timezone (device default), captcha, the legal and health-consent checkboxes when `legalEnabled`, and SSO signup.
- Verify email has a resend cooldown timer.
- Forgot: email plus captcha. Reset: code, then a new password.
- Lost 2FA uses the three steps.
- Re-auth mode (A3) prefills the email and returns to the previous route.

**Tests:**
1. The PKCE verifier survives `SavedStateHandle` recreation, and after one exchange a second redirect with any code is ignored (no second `oidcExchange`).
2. A returned code with the wrong `state` scheme is rejected (bus test from A3 reused).
3. The passkey button is hidden below API 34 (Robolectric `@Config(sdk=[33])`) and shown at 34.
4. Register: `legalEnabled=false` hides consent; `inviteRequired=true` without a code blocks Continue with the web's helper line.
5. Resend cooldown counts down from the server's value.
6. Lost 2FA step order.

**Mutations:**
- MUST-RUN M-L6-1 (security): keep the verifier after exchange (reusable). Test 1 records a second exchange. The server would reject it (B4), but the app must not hold a credential longer than one use.
- Not run M-L6-2: show passkey on API 33; test 3 fails.

**E:** `AuthFlow`: register the friend account with an invite (when coordinator-minted); forgot and reset password with the code read from the staging mail (if staging has no readable mailbox, run this step on E-local with mailpit and note it); TOTP login; passkey login on the emulator's API 34+ image (P4); SSO login if staging has an OIDC provider configured (else skip with a note). Shots: `login`, `register`, `verify-email`, `forgot`.

**Commit:** `feat(android): native sign-in with passkeys and SSO, register, verify, password reset, lost 2FA`.

### Task L7: Account, security, developer, data, danger zone, admin

**Files:** see File map, row L7.

**API:** `AccountApi`, `StepUpApi`, `AdminApi`, Credential Manager, the SAF `CreateDocument` / `OpenDocument` contracts.

**Behaviour:**
- `StepUpSheet` is triggered by `StepUpRequired`. It offers the server's methods: password (plus TOTP when `totpRequired`), passkey (API 34+), and SSO via the B4 handoff with `purpose=step-up`. On success it retries the original call once.
- Account page is laid out as on the web: Profile, Security, Developer, Your data, Support, Administration (admins only), Danger zone, and Log out at full width. Each row opens a `StSheet`, as the redesign's Account does:
  - Email change: request (S+), the code sheet to verify, cancel.
  - Password: only when `authMethod` allows it.
  - 2FA:
    - Setup shows the QR rendered with ZXing `QRCodeWriter` from the otpauth URL, the secret with copy, and code entry. Enable shows the backup codes with copy and save to a file via SAF.
    - Disable and regenerate are also here.
  - Passkeys: the list, add (name, then Credential Manager create), rename, delete.
  - SSO: link runs the B4 handoff with `purpose=link` (Custom Tab, then `oidcExchange` on the app's session) and refetches; unlink (S+).
  - API tokens:
    - The list, plus create with name, scope checkboxes from the server catalogue and expiry.
    - The created token is shown once with copy, and "copied" clears the clipboard after 60 s.
    - Revoke. The docs link opens a Custom Tab.
    - The app's own token shows "This device" and cannot be revoked here.
  - Export: SAF `CreateDocument("application/json")` named `schautrack-export-<date>.json`, streamed.
  - Import: SAF `OpenDocument`, then a dry run with the report shown, then confirm, then the real import and the report.
  - Delete account: the web's confirmation phrase plus a password for local accounts. Afterwards the app clears the store and returns to Login.
  - Logout: `account.logout()`, revoke this device's token, clear the store.
- Admin (Route.Admin) has tabs Users / Invites / Settings:
  - Users: the sort Select (created, last login ↑↓), 25 per page with "Load more", search by email, delete with confirm.
  - Invites: create with an optional email, copy the link `<server>/register?invite=CODE`, delete.
  - Settings: grouped sections (general, ai, oidc, passkeys, features, smtp, security, legal, seo), typed controls (switch for the boolean keys, text otherwise), an env-sourced key shown read-only with "Set by environment", and "Reset" (unset).

**Tests:**
1. A `StepUpRequired({Password}, totpRequired=true)` on `changePassword` shows the password and TOTP fields; success retries `changePassword` exactly once. A second `StepUpRequired` after the retry surfaces an error and does not loop.
2. Created token text is cleared from state when the sheet closes.
3. Revoking the device's own token id is not offered.
4. Import runs `dryRun=true` first, and the real import only after confirm.
5. Delete account clears `SessionStore` (token, cookie, email) after a 200.
6. Admin settings: an env-sourced key is not editable; Reset sends `null` (→ `__unset__`).
7. Admin row hidden when `isAdmin=false`.
8. Logout revokes the token before clearing the store.

**Mutations:**
- MUST-RUN M-L7-1 (security): retry after step-up in a loop. In test 1 the fake records three or more calls. An unbounded loop against a step-up-gated credential endpoint is the boundary at stake.
- MUST-RUN M-L7-2 (data): import without the dry run. Test 4 records `dryRun=false` first. Import replaces all data.
- MUST-RUN M-L7-3 (security): keep the token string in state after close. Test 2 fails, and the secret would stay recoverable from saved state.
- MUST-RUN M-L7-4 (security): logout clears the store without revoking. Test 8 records no revoke, so a live `stk_` token would be left on the server.
- Not run M-L7-5: show the admin row to non-admins; test 7 fails. The server's RequireAdmin still blocks access.

**E:** `AccountAdminFlow`:
1. Change the password with step-up, then change it back.
2. Enable 2FA, reading the TOTP from the secret with a test TOTP helper; disable it.
3. Create a token, then revoke it.
4. Export to Downloads, then a dry-run import of that file.
5. Add a passkey on API 34+ (P4).
6. As the admin account (coordinator ruling: which staging account is admin), create an invite and delete it.

Shots: `account`, `account-security`, `account-tokens`, `admin-users`, `admin-settings`.

**Commit:** `feat(android): account, security, tokens, data, delete, admin — all native with step-up`.

---

## Task F: remove the WebView, regenerate strings, whole gate, PR

**Files:** see File map, row F.

**Steps:**
- [ ] 1. **Check parity.** Every row of the Parity matrix has a native screen and a passing E flow. Write the PR body table: row → flow class and test name.
- [ ] 2. **Delete the WebView and its leftovers:**
  - `WebAppActivity.kt`;
  - `SchautrackApp.kt` (the WebView crash guard), with its `android:name` in the manifest (A3's manifest is edited here by F, which owns the WebView removal; the coordinator records this one shared-file exception);
  - `UrlPolicy.kt` and its test; keep `normalizeServerUrlInput` by moving it to `data/ServerUrl.kt` with its tests;
  - every "Open web version" button: Login, Settings and the error screen;
  - `activity_main.xml` and `file_paths.xml` if unused;
  - the legacy `SchautrackApi`, `ApiClient` (the old one), `ui/common/**`, and `Fakes.kt`'s legacy part.
- [ ] 3. **Regenerate the strings** from `origin/main`'s `client/src/i18n/locales` (the redesign merged by then; if not, from `schautrack-redesign`, recorded in the PR) and commit the 8 `strings_web.xml`.
- [ ] 4. **Update the docs:** `android/CLAUDE.md` (architecture, design rules, strings generator), `android/README.md`, and `android/docs/plans/native-android-app.md` (deferred list emptied, pointing here).
- [ ] 5. **Whole gate:**
  - AND at the F ref;
  - GO at `staging`'s head (servers merged);
  - E for ALL flow classes in one emulator run (`TodayFlow AddFoodFlow TodosNotesFlow PlanGoalsFlow SharingFlow AuthFlow AccountAdminFlow`) against `staging.schautrack.com`;
  - S for every screen in light and dark, as one side-by-side contact sheet per tab (`magick montage`).
- [ ] 6. **Mutation recap.** Every MUST-RUN from all lanes is listed with its PR and red output link; none is re-run here.
- [ ] 7. **Adversary pass.** Confirm that B4 had its adversary pass and its findings were resolved. Run one more adversary on the app's session handling: cookie persistence, step-up retry and token lifecycle.
- [ ] 8. **PR** `native-android-monorepo` → PR #722 is updated (not merged by the agent). Checklist:
  - [ ] `gh pr diff 722 --name-only` contains only `android/**`, `.github/workflows/android-ci.yml` and `docs/plans/schautrack-app-parity.md` if the coordinator moved it there;
  - [ ] no `Color(0x` outside `ui/theme`;
  - [ ] `gen_strings.py --check` is clean;
  - [ ] `WebAppActivity` is absent;
  - [ ] the applicationIds, flavours and signing are unchanged;
  - [ ] `versionCode` is bumped via `android/scripts/bump-version.sh`;
  - [ ] the release notes in `android/app/src/main/play/release-notes/en-US/default.txt` describe "the whole web app, native".

**Mutations:** none new; F is the gate.

**Commit:** `feat(android)!: remove the WebView fallback — the app is fully native`, then `docs(android): native app architecture and design rules`.
