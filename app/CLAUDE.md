# Claude Code Guidelines: Android app

This directory is the Android app, and also its Gradle root. It was the separate
`schaurian/schautrack-android` repository until its history was imported into
this monorepo. The branch and workflow rules in the root [CLAUDE.md](../CLAUDE.md)
apply here too; this file adds only what is specific to the app.

## Version Requirements

- Always verify that SDK versions, dependencies, and API targets are current before making changes
- Search online for the latest stable versions of dependencies before updating
- Google Play requires new apps and updates to target a recent API level (Play raises this each year). This app currently uses `targetSdk = 36` and `compileSdk = 37` — check the current Play requirement before changing.

## Key Files (paths from the repository root)

- `app/gradle/libs.versions.toml`, `app/shared/build.gradle.kts`, `app/androidApp/build.gradle.kts` - versions, targets and dependencies
- `app/androidApp/src/main/kotlin/to/schauer/schautrack/MainActivity.kt` - launcher activity; hosts the Compose `AppRoot` with `AndroidPlatform`
- `app/iosApp/` - the iOS host (XcodeGen `project.yml`, SwiftUI shell, `build.sh`, `sim.sh`); `app/shared/src/iosMain/.../ui/MainViewController.kt` hosts `AppRoot` with `IosPlatform`
- `app/shared/src/commonMain/kotlin/to/schauer/schautrack/data/` - API contract (`api/Apis.kt`), v1 and session HTTP (`http/`), models (`model/`), `SessionStore`
- `app/shared/src/commonMain/kotlin/to/schauer/schautrack/platform/` - the platform seams (`Platform`, launchers, number/text helpers); Android actuals in `androidMain`, iOS in `iosMain`
- `app/shared/src/commonMain/kotlin/to/schauer/schautrack/ui/` - screens (`today`, `addfood`, `todos`, `notes`, `plan`, `weight`, `settings`, `sharing`, `account`, `admin`, `login`, `auth`), the shell (`shell/`), the design system (`design/`, `theme/`)
- `app/shared/strings-source/` - vendored web locale catalogue (`SOURCE_REF` names the commit); `app/scripts/gen_strings.py` turns it into `app/shared/src/commonMain/composeResources/values*/strings_web.xml` (`Res.string.*`)
- `app/fastlane/metadata/android/` - store / F-Droid listing metadata
- `app/scripts/` - `bump-version.sh` and `generate-changelog.sh`, used by the release workflow
- `.github/workflows/android-ci.yml`, `.github/workflows/android-release.yml` - Android CI/CD

## Architecture

- The app is native Kotlin + Jetpack Compose throughout. There is no WebView: anything web-only (an old server's UI, the API docs, Report issue) opens in a Custom Tab (`ui/shell/Browser.kt`). `NoWebViewTest` guards this.
- Data goes over `/api/v1` with the app's bearer token (`stk_…`). The session surface (cookie + CSRF + step-up) is used only for what a token must never reach: sign-in and pre-auth flows, credentials (password, 2FA, passkeys, email, SSO), API tokens, export/import, account deletion, the AI key, and admin. `StepUpRequired` from a session call opens `StepUpSheet` and retries once.
- Navigation is four bottom tabs (Today, Plan, Settings, Account) with a small typed back stack in `ui/shell/Nav.kt`; Admin is a route under Account. No Navigation-Compose.
- `MIN_SERVER_VERSION` (`data/ServerCompat.kt`) is the first server release with the v1 parity endpoints; older servers get the "server too old" screen.
- Live updates come from `GET /api/v1/events` (okhttp-sse) while the app is in the foreground; events only trigger refetches. Events sent while the stream is closed are lost, so every return to the foreground (and a reconnect) refetches `/me` and emits the app-local `ServerEvent.Resync` (`SessionScope.onForeground`/`relay`); every screen that listens for events must also reload on `isResync`.
- Passkeys use Credential Manager without Play services, so they need Android 14 (API 34) or later; SSO uses a Custom Tab and a PKCE handoff to `<applicationId>:/oidc-done`.

## Design rules

- Every colour comes from `LocalStColors` / `MaterialTheme.colorScheme`; no `Color(0x…)` outside `ui/theme/` (`NoRawColorTest`). Red only as `destructive`.
- Use the `ui/design` components (shadcn-matching: `StButton`, `StCard`, `StSheet`, `StTabs`, …).
- Colour parity with the web (docs/design/theme.md): `StColors` in `ui/theme/Color.kt` holds the web's token values for light and dark, and `toColorScheme()` maps them onto Material 3 so stock components land on them. Status is `success` / `warning` / `destructive` (`Status`, `statusStroke`, `statusTextColor` in `ui/design/StStatus.kt`), never colour alone: an icon or text goes with it, the warning ring is dashed. A macro's own colour comes from `LocalStColors.current.macro.of(key)` (`calories`/`kcal`, `protein`, `carbs`, `fat`, `fiber`, `sugar`); a status colour wins over it. Charts use `chart[0..4]`. Purple (`brand`) is the logo tile only, as on the web.
- Dark mode is dark grey by default (`DarkBase` `#1A1A1A`), configurable per device to Black or Graphite (Settings → Preferences); light/dark/system is per device too.
- Touch targets are at least 44dp; "today" always comes from `me.server.today`.

## Strings

- The web's locale JSON is the one wording table. Never edit `strings_web.xml` by hand: refresh `strings-source/` from the web's `client/src/i18n/locales` (record the commit in `SOURCE_REF`) and run `python3 app/scripts/gen_strings.py`. CI runs it with `--check`.
- App-only wording (no web counterpart) goes in `res/values/strings_app.xml`, English only. Never change a web key's English value for the app's sake.

## CI/CD

- `app-ci.yml` runs `gen_strings.py --check`, then `:androidApp:assembleProdDebug lintProdDebug testProdDebugUnitTest` and `:shared:testAndroidHostTest` (job `android`), and `:shared:iosSimulatorArm64Test` plus `app/iosApp/build.sh --simulator` on the w7 runner (job `ios`), on pushes and pull requests that touch `app/**`; keep lint error-clean so it stays green
- `android-release.yml` (manual dispatch on `main`) publishes to Google Play and creates a GitHub Release tagged `android-vX.Y.Z` with the signed APK. Android tags are always `android-v*`: plain `v*` tags belong to the backend and trigger `build.yml`'s container/Helm release
- Required GitHub secrets for Google Play publishing:
  - `PLAY_SERVICE_ACCOUNT_JSON_B64`
  - `ANDROID_UPLOAD_KEYSTORE_B64`
  - `ANDROID_UPLOAD_KEYSTORE_PASS`
  - `ANDROID_UPLOAD_KEY_ALIAS`
  - `ANDROID_UPLOAD_KEY_PASS`

## Deprecation Checks

- When updating SDK versions, check for deprecated APIs and update to modern alternatives
- Always search online for current best practices when encountering deprecation warnings
