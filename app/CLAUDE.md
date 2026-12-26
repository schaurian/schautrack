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
- `app/scripts/` - `bump-version.sh`, `generate-changelog.sh` and `release_version.py` (the committed `app/version.properties`), used by the release workflow
- `.github/workflows/android-ci.yml`, `.github/workflows/android-release.yml` - Android CI/CD

## Architecture

- The app is native Kotlin + Jetpack Compose throughout. There is no WebView: anything web-only (an old server's UI, the API docs, Report issue) opens in a Custom Tab (`ui/shell/Browser.kt`). `NoWebViewTest` guards this.
- Data goes over `/api/v1` with the app's bearer token (`stk_…`). The session surface (cookie + CSRF + step-up) is used only for what a token must never reach: sign-in and pre-auth flows, credentials (password, 2FA, passkeys, email, SSO), API tokens, export/import, account deletion, the AI key, and admin. `StepUpRequired` from a session call opens `StepUpSheet` and retries once.
- Navigation is four bottom tabs (Today, Plan, Settings, Account) with a small typed back stack in `ui/shell/Nav.kt`; Admin is a route under Account. No Navigation-Compose.
- `MIN_SERVER_VERSION` (`data/ServerCompat.kt`) is the first server release with the v1 parity endpoints; older servers get the "server too old" screen.
- Live updates come from `GET /api/v1/events` (okhttp-sse) while the app is in the foreground; events only trigger refetches. Events sent while the stream is closed are lost, so every return to the foreground (and a reconnect) refetches `/me` and emits the app-local `ServerEvent.Resync` (`SessionScope.onForeground`/`relay`); every screen that listens for events must also reload on `isResync`. The stream honours `Retry-After` on a 429 (the server caps streams per account) and never retries faster than its backoff. `/me` goes through `OrderedMeApi`, so an older `GET /me` never replaces a newer PATCH echo; screens hand echoes to the shell's `onMeChanged` directly, never through a flow the screen must be collecting.
- Passkeys use Credential Manager without Play services, so they need Android 14 (API 34) or later; SSO uses a Custom Tab and a PKCE handoff to `<applicationId>:/oidc-done`, received by `OidcRedirectActivity`, which forwards it (CLEAR_TOP | SINGLE_TOP) to the MainActivity under the tab; an open step-up sheet and its verifier live in the nav's saved state, so they survive the app being killed behind the tab.

## Design rules

- Every colour comes from `LocalStColors` / `MaterialTheme.colorScheme`; no `Color(0x…)` outside `ui/theme/` (`NoRawColorTest`). Red only as `destructive`.
- Use the `ui/design` components (shadcn-matching: `StButton`, `StCard`, `StSheet`, `StTabs`, …).
- Colour parity with the web (docs/design/theme.md): `StColors` in `ui/theme/Color.kt` holds the web's token values for light and dark, and `toColorScheme()` maps them onto Material 3 so stock components land on them. Status is `success` / `warning` / `destructive` (`Status`, `statusStroke`, `statusTextColor` in `ui/design/StStatus.kt`), never colour alone: an icon or text goes with it, the warning ring is dashed. A macro's own colour comes from `LocalStColors.current.macro.of(key)` (`calories`/`kcal`, `protein`, `carbs`, `fat`, `fiber`, `sugar`); a status colour wins over it. Charts use `chart[0..4]`. Purple (`brand`) is the logo tile only, as on the web.
- Dark mode is dark grey by default (`DarkBase` `#1A1A1A`), configurable per device to Black or Graphite (Settings → Preferences); light/dark/system is per device too.
- Touch targets are at least 44dp; "today" always comes from `me.server.today`.

## Strings

- The web's locale JSON is the one wording table. Never edit `strings_web.xml` by hand: refresh `strings-source/` from the web's `client/src/i18n/locales` (record the commit in `SOURCE_REF`) and run `python3 app/scripts/gen_strings.py`. CI runs it with `--check`.
- App-only wording (no web counterpart) goes in `composeResources/values/strings_app.xml` and, translated with the web catalogue's terms, in `values-<lang>/strings_app.xml` for all seven other languages. `AppStringsLocalesTest` fails on a missing key, a changed placeholder, or the English text copied over (a short allowlist holds words that are the same in a language, like fr "Graphite"). Never change a web key's English value for the app's sake.

## Emulator on w0

A headless emulator on w0 runs debug builds, so you can drive the app and take screenshots without a phone. It uses the `schautrack` AVD: API 36, Google APIs, x86_64, 1080x2340, KVM with swiftshader. Everything goes through `~/bin/schautrack-emu` on w0, which is installed from [`app/scripts/schautrack-emu`](scripts/schautrack-emu). After changing the script, reinstall it with `scp app/scripts/schautrack-emu w0:bin/`. `~/bin` is not on the PATH of a non-interactive ssh session, so call it by full path. SSH needs the YubiKey, and a "Permission denied" means another session is holding the key, so the `w0` function below retries.

```bash
w0() {  # ssh to w0, retrying while the YubiKey is busy with another session (exit 255)
  local rc
  for _ in 1 2 3 4 5 6; do
    ssh -o ControlPath=none -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o LogLevel=ERROR w0 "$@" && return 0
    rc=$?; [ $rc -ne 255 ] && return $rc; sleep 4
  done; return 255
}
SCRATCH=/path/to/your/scratchpad/emu; mkdir -p "$SCRATCH"   # where screenshots land locally
APK=$(w0 '~/bin/schautrack-emu build main')        # a pushed branch, tag or full 40-char sha; prints the APK path
w0 "~/bin/schautrack-emu up && ~/bin/schautrack-emu install $APK && ~/bin/schautrack-emu launch"
w0 '~/bin/schautrack-emu dump' | grep -o 'text="[^"]*"[^>]*bounds="[^"]*"'   # find tap targets
w0 '~/bin/schautrack-emu tap 540 731 && ~/bin/schautrack-emu text https://staging.schautrack.com'
w0 '~/bin/schautrack-emu shot login'              # prints ~/.cache/schautrack-emu/shots/login.png
w0 'cat ~/.cache/schautrack-emu/shots/login.png' > "$SCRATCH/login.png"   # copy it back
w0 '~/bin/schautrack-emu down'                     # always finish with down
```

- The other subcommands are `status`, `swipe X1 Y1 X2 Y2 [ms]`, `key KEYCODE`, `stop-app`, `logcat [args]` (no args dumps the app's log) and `adb ARGS…`, which runs on the emulator's serial.
- The debug package is `to.schauer.schautrack.debug` (`prodDebug`). It has no default server, so type one on the login screen. If you log in, use a throwaway staging account, never production.
- `build` fetches from GitHub, so push your branch first. A short sha can't be fetched. Another agent's `gradle --stop` on w0 can kill a build ("stop command received"); just run it again.
- `up`, `down` and `status` share a lock, `build` has its own, and the emulator always listens on `emulator-5584`. That makes calls from parallel agents safe: there is at most one instance. Other emulators and the taldro CI also run on w0, so never use a bare `adb`, `adb kill-server` or `pkill emulator`.
- Booting from the snapshot takes 6–17s, depending on load; a cold boot takes about 35s. `down` saves the snapshot first, which takes from 2s to about a minute, so installed apps and app state survive. `down --discard` skips the save and returns to the last saved state.

## CI/CD

- `app-ci.yml` runs `gen_strings.py --check`, then `:androidApp:assembleProdDebug lintProdDebug testProdDebugUnitTest` and `:shared:testAndroidHostTest` (job `android`), and `:shared:iosSimulatorArm64Test` plus `app/iosApp/build.sh --simulator` on the w7 runner (job `ios`), on pushes and pull requests that touch `app/**`; keep lint error-clean so it stays green
- `android-release.yml` (manual dispatch on `main`) publishes to Google Play and creates a GitHub Release tagged `android-vX.Y.Z` with the signed APK. Android tags are always `android-v*`: plain `v*` tags belong to the backend and trigger `build.yml`'s container/Helm release
- **The version is committed, not computed at release time:** `app/version.properties` holds `versionName` and `versionCode`, Gradle reads it, and F-Droid builds the `android-v*` tag from it. Releasing is two steps: (1) `python3 app/scripts/release_version.py bump` writes the next version (semver from `bump-version.sh`; versionCode `1810000000 + major*1e6 + minor*1e3 + patch`, above the old time-based codes, last 1804663047 for 0.9.1) and a draft `fastlane/metadata/android/en-US/changelogs/<versionCode>.txt` (max 500 characters; edit it), in a PR; (2) after the merge, dispatch `android-release.yml`, which only checks the file (`release_version.py check --release`) and refuses an unbumped version, an existing tag, a code not above the last release's, or a missing changelog. `app-ci.yml` runs `release_version.py check` on every change. `VERSION_NAME`/`VERSION_CODE` env vars still override the file (`android-staging.yml` uses them). Details: [docs/fdroid.md](docs/fdroid.md)
- No Google "Dependency Info" block (`dependenciesInfo` in `androidApp/build.gradle.kts`): F-Droid rejects it. `scripts/check_dependency_info.py` checks the APK and AAB in the release run before the Play upload
- **Every Android release also refreshes the pictures:** the Play listing screenshots and feature graphic (`fastlane/metadata/android/en-US/images/`, ≤2:1, opaque PNG) and `assets/screenshot-1..3.png`, captured with `StoreShotsFlow` on the w0 emulator and framed by `scripts/store-frames.ts`. Commands: root `CLAUDE.md` > Deployment step 5 and [docs/screenshots/README.md](../docs/screenshots/README.md#regenerate-on-w0). Upload them in Play Console by hand.
- Required GitHub secrets for Google Play publishing:
  - `PLAY_SERVICE_ACCOUNT_JSON_B64`
  - `ANDROID_UPLOAD_KEYSTORE_B64`
  - `ANDROID_UPLOAD_KEYSTORE_PASS`
  - `ANDROID_UPLOAD_KEY_ALIAS`
  - `ANDROID_UPLOAD_KEY_PASS`

## iOS release (TestFlight)

- `ios-release.yml` (manual dispatch on `main`: `gh workflow run ios-release.yml --ref main`) runs on w7: `bundle exec fastlane ios beta` (from `app/`) links the release Kotlin framework, regenerates the Xcode project, archives (`iosApp/build.sh --archive`), exports a signed IPA, uploads it to TestFlight, then the workflow tags `ios-vX.Y.Z` and creates a GitHub Release (never "latest"). Internal testers get each build once Apple has processed it; nothing goes to external review
- **Tags:** iOS has its own line, `ios-vX.Y.Z`, from `TAG_PREFIX=ios-v scripts/bump-version.sh` (the default stays `android-v`; `scripts/test_release_scripts.py` holds both). Never `v*` (the backend's). The build number (`CFBundleVersion`) is the latest TestFlight build + 1, so it never collides with an earlier upload
- **Signing is cloud-managed** through the App Store Connect API key: the archive is ad-hoc signed (it keeps `schautrack.entitlements`; the team has no registered device, so no development profile exists), and `xcodebuild -exportArchive -allowProvisioningUpdates -authenticationKey*` re-signs it with Apple's cloud-held distribution certificate and an App Store profile Xcode creates itself. No `.p12`, no profile and no temporary keychain on w7. `build.sh` fails the export when the signed app has lost the associated domains (passkeys, invite links)
- `fastlane ios register` registers `to.schauer.schautrack` with the Associated Domains capability (idempotent) and fails with instructions when the App Store Connect app record is missing: the API cannot create one, so it is a one-time *New App* in the web UI (iOS, name Schautrack, bundle id `to.schauer.schautrack`, SKU `schautrack`)
- Required GitHub secrets: `ASC_KEY_ID`, `ASC_ISSUER_ID`, `ASC_KEY_P8_B64` (the `.p8`, base64). The workflow stops before checkout when one is missing. The team (`KAZMSNYV43`) is public and comes from `project.yml`; `APPLE_TEAM_ID` overrides it for local runs only. The key needs the Admin role (cloud-managed distribution certificates); it is a team key, so it is shared with every app on the team
- w7 prerequisites: Xcode, `brew install xcodegen ruby` (keg-only Ruby 4 at `/opt/homebrew/opt/ruby/bin`). `Gemfile.lock` pins fastlane with sha256 checksums and is installed frozen; release runs use their own `GRADLE_USER_HOME`, `KONAN_DATA_DIR` and `BUNDLE_PATH` next to the workspace, so nothing a pull-request CI run wrote ends up in a signed build
- Archive locally without a key (no export): `app/iosApp/build.sh --archive`

## Deprecation Checks

- When updating SDK versions, check for deprecated APIs and update to modern alternatives
- Always search online for current best practices when encountering deprecation warnings
