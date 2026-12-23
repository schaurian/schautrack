# Contributing to Schautrack

Thanks for your interest in contributing!

## Branch Workflow

`main` is the only integration branch:

1. Fork the repository (or, if you have push access, create a topic branch).
2. Create a feature branch from `main` (e.g. `fix-entry-validation`).
3. Make your changes and commit them.
4. Open a **pull request against `main`**.

Every merge to `main` builds a `sha-<commit>` container image and publishes the
Helm chart as `0.0.<run>`, which staging (https://staging.schautrack.com) picks
up on its own within minutes. Merging never cuts a release: a release is a
deliberate **Run workflow** of *Build and Push* on `main`, which computes the
next semver tag from the commit messages, publishes the multi-arch image and the
release chart, and creates the GitHub Release. Production is bumped by hand.

Use [Conventional Commits](https://www.conventionalcommits.org/) prefixes
(`feat:`, `fix:`, `docs:`, `chore:`, `refactor:`, …) — CI derives the release
version from them.

## Development Setup

Prerequisites: Docker + Docker Compose, Go (version pinned in `go.mod`), and
Node.js + npm (for the client build and the end-to-end suite).

Run the app locally with the dev compose stack (app + PostgreSQL):

```bash
docker compose -f compose.dev.yml up -d --build
```

The web app is then available at http://localhost:3000. Environment variables
are read from a local `.env` file — copy `.env.example` to `.env` and adjust as
needed.

The React client lives in `client/`. To iterate on the frontend with hot reload:

```bash
cd client
npm install
npm run dev      # Vite dev server
npm run build    # type-check (tsc -b) + production build
```

The app lives in `app/` (its Gradle root; Kotlin Multiplatform, Android and iOS). It needs a JDK (21 for the
Robolectric unit tests) and the Android SDK:

```bash
cd app
./gradlew :androidApp:assembleProdDebug
# iOS, on macOS with Xcode and xcodegen, from the repo root:
# app/iosApp/build.sh --simulator
```

## Running Tests

**Go backend** — unit/integration tests run with the standard toolchain (this is
the same `test` job that gates CI):

```bash
go test ./...
```

**Android app** — the same tasks `android-ci.yml` runs:

```bash
cd android
./gradlew assembleProdDebug lintProdDebug testProdDebugUnitTest
```

**End-to-end (Playwright)** — the root `package.json` is a thin test harness. Its
`test:e2e` script (a thin wrapper over `scripts/e2e.sh`) builds and starts the
full stack defined in `compose.test.yml` (app on port 3001, PostgreSQL, Mailpit,
and a mock OpenID Connect provider on port 8089),
seeds a test user, then runs the Playwright suite in `e2e/`:

```bash
npm ci                            # installs the root harness deps
npx playwright install chromium   # one-time: download the browser
npm run test:e2e
```

Docker, Node.js and a browser are the only prerequisites — everything else the
suite needs is a root `devDependency`, so `npm ci` is sufficient. (The seeds hash
legacy bcrypt passwords with `bcryptjs`, which is pure JavaScript and needs no
native build step and no Python.)

`test:e2e` **exits with Playwright's status** — a failing suite fails the
command, so `npm run test:e2e && git push` does the right thing. A failure to
bring the stack up or to seed the test user propagates too, and the stack is torn
down either way, including when you interrupt the run with Ctrl-C.

Arguments after `--` are forwarded to Playwright, so you can narrow a run without
bypassing the harness:

```bash
npm run test:e2e -- --grep "invite"
```

Related scripts:

- `npm run test:e2e:ui` — run the suite with the Playwright UI.
- `npm run test:e2e:setup` — bring the test stack up and seed the user, then
  leave it running (useful for iterating on individual specs). Fails if the
  stack does not come up or the seed fails; the leading `docker compose down -v`
  that clears a previous stack is best-effort and its status is ignored.
- `npm run test:e2e:down` — tear the test stack down and remove its volumes.

**SSO in the e2e stack.** `mock-oidc` is
[mock-oauth2-server](https://github.com/navikt/mock-oauth2-server) with
`interactiveLogin`: each sign-in shows a form where the spec types the subject
and a claims JSON, so a test can sign in as any identity, including one whose
`email_verified` is `false` (`e2e/fixtures/oidc.ts`, `oidc.spec.ts`,
`oidc-signup.spec.ts`). The app's `OIDC_ISSUER` is `http://mock-oidc:8089/default`,
and that one host:port has to work from both sides, because the mock puts the
request's host into the token's `iss` and the app rejects any other issuer:

- the app container reaches `mock-oidc` through compose's DNS;
- Chromium reaches it because `playwright.config.ts` launches it with
  `--host-resolver-rules=MAP mock-oidc 127.0.0.1`, which lands on the port
  compose publishes on the host. Nothing outside the test browser changes, and
  no `/etc/hosts` entry is needed. If the browser runs on another machine than
  the stack, set `E2E_OIDC_HOST` to the stack's address.

Port 8089 must be free on the host, just as 3001 and 8025 must be.

`e2e/` is for asserting specs only — everything in it runs in CI. Screenshot
capture and other ad-hoc browser automation belong in `scripts/`, run directly
with `npx tsx` (see `npm run screenshots` → `scripts/screenshots.ts`). As a
backstop, `playwright.config.ts` ignores the `*.helper.spec.ts` suffix in both
the top-level and the `chromium` `testIgnore`, so a throwaway spec that does land
in `e2e/` is never picked up — not even when passed on the command line.

Please add or update tests for any behavior you change, and run both `go test
./...` and the e2e suite before opening a pull request.

## Copyright Assignment

By submitting a contribution to this project, you agree to assign the copyright of your contribution to the project owner. This allows the project to be relicensed under different terms in the future if needed (including permissive or commercial licenses).

If you do not agree to these terms, please do not submit contributions.
