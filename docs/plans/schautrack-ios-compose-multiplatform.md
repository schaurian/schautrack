# Schautrack iOS App (Compose Multiplatform) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: use superpowers:subagent-driven-development or superpowers:executing-plans to carry this plan out task by task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** An iOS app that does everything the native Android app does after the parity work (`docs/plans/schautrack-app-parity.md`, "the parity plan"). Both apps are built from ONE Kotlin codebase and look the same: the same tokens, components, navigation, wording and configurable dark-grey base (`DarkBase`). The owner's decision (2026-12-06): "yes plan it with compose multiplatform". Android must not regress at any step. TestFlight carries the result. App Review gets a demo account on production.

**Architecture:** Four tiers, in this order:
1. **Restructure:** the Gradle root `android/` becomes `app/`, with `app/shared` (KMP, Compose Multiplatform), `app/androidApp` and `app/iosApp`. The parity code first moves into `shared/src/androidMain` unchanged.
2. **Move into common:** in three steps, the code moves to `commonMain`. First the data layer (Ktor instead of OkHttp, kotlinx-datetime instead of java.time). Then the design system, the strings and the platform seams. Then the features. Every platform API sits behind a small seam (`platform/` for UI, `data/sys/` for data), with an Android actual that wraps the existing code and an iOS actual.
3. **iOS:** a SwiftUI host with one `ComposeUIViewController`, then the iOS actuals (media, auth), signing, TestFlight and the store listing.
4. **Server:** one change, B5. It serves `apple-app-site-association` and adds an iOS redirect allow-list to the B4 OIDC handoff.

The Linux CI on main-ha compiles everything, including the iOS klibs. w7 links, runs the simulator and signs.

**Tech Stack:**
- Existing: Kotlin 2.5.0, AGP 9.5.x, Compose BOM 2026.12.00 (Android), Material3, kotlinx.serialization 1.13, coroutines 1.11, Robolectric 4.17, the Play publisher plugin.
- New (K1/K2/K3 pin them in `app/gradle/libs.versions.toml`):
  - Compose Multiplatform `org.jetbrains.compose` 1.13.0 (runtime, foundation, material3, ui, components-resources, ui-tooling-preview), `org.jetbrains.compose.ui:ui-backhandler` 1.13.0;
  - AGP `com.android.kotlin.multiplatform.library` 9.5.x (same version as `com.android.application`);
  - Ktor 3.6.2: core, content-negotiation, serialization-kotlinx-json, `ktor-client-okhttp` (Android), `ktor-client-darwin` (iOS), `ktor-client-mock` (tests);
  - kotlinx-datetime 0.8.0;
  - `org.jetbrains.androidx.lifecycle` 2.11.0: viewmodel-compose, runtime-compose, viewmodel-savedstate;
  - `io.github.g0dkar:qrcode-kotlin` 4.5.0 (TOTP QR in common).
- Removed: `okhttp-sse` and the direct OkHttp API use (OkHttp stays only as the Ktor engine), ZXing `QRCodeWriter` (ZXing core stays for decoding on Android), `java.time` in shared code.
- iOS: Xcode on w7 (27.x), XcodeGen (on w7), Maestro (1.41, on w7), deployment target iOS 17.0, iPhone only, portrait.
- Reference implementation: `schaurian/taldro` (public, archived): `app/shared/build.gradle.kts`, `app/iosApp/{project.yml,build.sh,run-sim.sh,ExportOptions.plist}`, `.github/workflows/{ios,ipa}.yml`. Read a file there before writing its counterpart here. Copy decisions, not versions: taldro is on AGP 8.13, Kotlin 2.2, CMP 1.9.

**Spec:** this document. Its inputs, read 2026-12-06:
- the parity plan on `app-parity-plan` (its Parity matrix, File map, A1–A3 contracts and lanes L1–L7, F);
- `native-android-monorepo` at `fd4fe582` (PR #722);
- taldro's KMP app and iOS CI;
- the main-ha ARC scale set `main-ha-schautrack` (`k8s` repo, `clusters/main-ha/apps/ci-runners/`).

The integration branch `parity-app` does not exist yet. This plan therefore takes its inventory of what moves from the parity plan's File map and A2 contract, not from code. Every lane starts with a re-inventory step (Global Constraints, "Lane start").

## Coordinator rulings

## Global Constraints

**Preconditions (the coordinator checks each before the task that needs it)**
- **P0 (start, before K1 and B5): the parity work has landed.**
  - Parity F is merged into the parity integration branch `parity-app` (the brief's name; if the parity coordinator kept `native-android-monorepo`, read that name everywhere this plan says `parity-app`), and its whole gate (AND, GO, E for all seven flow classes, S) is green.
  - B1–B4 are merged into `staging`, and B4 had its adversary pass.
  - Nobody writes to the parity branches any more.
  - Check: `git log origin/parity-app --oneline | grep -c 'remove the WebView fallback'` = 1, and `WebAppActivity.kt` is absent.
- **P1 (before K1): `ios-app` exists.** The coordinator creates it from the parity tip: `git push origin origin/parity-app:refs/heads/ios-app`. It is the integration branch for every app task here.
- **P2 (before any iOS or Android e2e against staging): staging runs the parity server.** `https://staging.schautrack.com/api/health` answers with a version that contains B1–B4, and `GET /api/v1/openapi.json` lists `/days`. CLAUDE.md on `main` says the hosted staging was shut down on 2026-11-22, while the owner's brief says it runs. Until P2 holds, e2e runs against the w0 compose stack (recipe E-local).
- **P3 (before I3's passkey and SSO e2e): B5 is merged and deployed to staging**, with `IOS_APP_IDS=KAZMSNYV43.to.schauer.schautrack.staging.debug,KAZMSNYV43.to.schauer.schautrack` set. Also, `PASSKEYS_RP_ID` on staging and production equals the instance host (`staging.schautrack.com`, `production.schautrack.com`). If it is the apex `schautrack.com`, iOS fetches the association file from the apex (the GitHub Pages site), not from the API host. The coordinator then rules where that file goes, and I3 runs SSO only.
- **P4 (before R's upload): the App Store Connect app record exists** for bundle id `to.schauer.schautrack`, named "Schautrack", SKU `schautrack-ios`. Creating an app record is not possible with an API key; it needs the owner's Apple ID session. That is a one-time owner action, and the coordinator asks for it as soon as INF has registered the bundle id.
- **P5 (before R's review package): the App Review demo account exists on production.**
  1. Mint an invite on production with the same SQL as the parity plan's "E2E account", for `appreview@schauer.to`.
  2. Register it through the app.
  3. Verify the email by SQL.
  4. Seed it with 14 days of entries through the API (`app/e2e/ios/seed.sh`, I1).
  5. Store the credentials in Bitwarden (org "Lobster", collection "AI Access", item "schautrack production app-review").

**Branches and merging**
- App tasks: branch `ios/<slug>` from `origin/ios-app` (after the task's predecessors merged), PR into `ios-app`.
- B5: branch `ios/b5-aasa` from `origin/staging`, PR into `staging` (CLAUDE.md "Branch Strategy").
- INF changes the k8s repo through its own branch and PR there.
- `ios-app` goes to `main` through one final PR (F), which the coordinator merges.
- **Agents never merge.** The coordinator merges after two checks:
  1. `gh pr diff <n> --name-only` lists only that task's File-map paths.
  2. The gate output ends in `EXIT=0`.
- **Move PRs keep their history.** K1, K2, K3, K4a, K4b and K5 each contain a pure-move commit (`git mv`, zero content change; check with `git show --stat -M100% <sha>`, where every line is a rename). The coordinator merges these PRs with `gh pr merge --merge`, never `--squash`, so the rename survives and `git log --follow` / `git blame -C` keep working.
- Stage by explicit path. Never `git add -A`, `git add .` or `git commit -a`. Conventional titles (`refactor(app):`, `feat(ios):`, `feat(api):`, `ci(ios):`). Every commit ends `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Only one agent writes a lane's branch. Nobody else pushes to it while its agent is live.

**Lane start (every app task)**
1. Run `git ls-tree -r --name-only origin/ios-app -- app/shared/src | grep <your dirs>` and compare it with your File-map rows.
2. A file that the parity lanes added and this plan does not name belongs to the task whose directory contains it.
3. A file outside every row stops the lane: report it to the coordinator.

**Machines**
- w5 (the workstation): clones, edits and `git` only. Nothing builds, tests, formats, links, screenshots or runs an emulator or simulator there.
- w0: Linux builds, the Android emulator, the compose stack and the web captures. w7 (`ssh w7`, ProxyJump w0): Kotlin/Native linking, `iosSimulatorArm64Test`, xcodebuild, the simulator and Maestro, and signing.
- `w0-build` and `w0-fmt` are taldro-only; use the recipes below.
- Waits are foreground and bounded (`timeout`). Never pipe a gate through `tail` or `head`; end it with `; echo "EXIT=$?"`.
- Locks, because both hosts are shared:
  - Android emulator on w0: `flock /mnt/build/scratch/schautrack-emulator.lock` (the parity plan's lock).
  - Everything Apple on w7, CI jobs included: `/opt/homebrew/bin/flock ~/.ci-locks/apple.lock`. INF installs `flock` and creates the directory. The keychain search list is per user, so signing and simulator work never overlap.
- At most three app lanes run at once (token budget).

**Gate recipes** (`<slug>` the lane slug, `<ref>` the pushed branch)
```
# clone once per lane (each host)
ssh w0 'git clone -q https://github.com/schaurian/schautrack.git /mnt/build/scratch/schautrack-ios-<slug>/repo; echo "EXIT=$?"'
ssh w7 'zsh -lc "mkdir -p ~/schautrack-ios/<slug> && git clone -q https://github.com/schaurian/schautrack.git ~/schautrack-ios/<slug>/repo; echo EXIT=\$?"'

# KMP — Linux gate on w0 (what app-ci.yml runs)
ssh w0 'cd /mnt/build/scratch/schautrack-ios-<slug>/repo && git fetch -q origin && git checkout -q --detach origin/<ref> && git log --oneline -1 && python3 app/scripts/gen_strings.py --check && python3 -m unittest app/scripts/test_gen_strings.py && cd app && timeout 3000 ./gradlew --no-daemon :androidApp:assembleProdDebug :androidApp:lintProdDebug :androidApp:testProdDebugUnitTest :shared:testAndroidHostTest :shared:compileKotlinIosArm64 :shared:compileKotlinIosSimulatorArm64; echo "EXIT=$?"'

# MAC — Apple gate on w7. Before I1 it is only the shared tests; from I1 on it is app/iosApp/ci/gate.sh
ssh w7 'zsh -lc "cd ~/schautrack-ios/<slug>/repo && git fetch -q origin && git checkout -q --detach origin/<ref> && git log --oneline -1 && /opt/homebrew/bin/flock ~/.ci-locks/apple.lock timeout 3600 app/iosApp/ci/gate.sh; echo EXIT=\$?"'
#   before I1: replace "app/iosApp/ci/gate.sh" with "sh -c \"cd app && ./gradlew --no-daemon :shared:iosSimulatorArm64Test\""

# GO — server gate for B5: the parity plan's GO recipe with <P>=4 and its slug

# AND-E — Android emulator regression on w0: the parity plan's E recipe, with "android" replaced by "app"
#   and the Gradle task :androidApp:connectedStagingDebugAndroidTest, for the flow classes the task names

# SIM — iOS simulator e2e on w7 (I1 creates run-e2e.sh). Credentials arrive on stdin, never in argv or a file:
bw get password "schautrack staging parity-e2e" | ssh w7 'zsh -lc "read -r P; export E2E_EMAIL=parity-e2e@schauer.to E2E_PASSWORD=\$P; cd ~/schautrack-ios/<slug>/repo && /opt/homebrew/bin/flock ~/.ci-locks/apple.lock timeout 3600 app/e2e/ios/run-e2e.sh --server <server> --flows <a,b> --shots ~/schautrack-ios/<slug>/shots; echo EXIT=\$?"'

# E-local — staging unavailable: the parity plan's E-local on w0, then a reverse tunnel so the simulator reaches it as http://localhost:3000
ssh -N -J w0 -R 3000:w0.fritz.box:3000 w7 &   # bounded: kill it after the SIM run; the Debug Info.plist allows localhost only

# S3 — triptych on w0: web (the parity plan's S web capture, 390x844 DSF3), Android (AND-E shots), iOS (SIM shots, copied w7 -> w0 with scp -3)
ssh w0 'cd /mnt/build/scratch/schautrack-ios-<slug>/shots && for s in <screens>; do for m in light dark; do magick web/$m-$s.png android/$m-$s.png ios/$m-$s.png +append tri-$s-$m.png; done; done; echo "EXIT=$?"'
```
The viewport is the same everywhere: 390×844 pt or dp at 3x (1170×2532 px). The simulator is an **iPhone 16e** (390×844 pt), the emulator is the parity plan's 390×844 dp setup, and the web is captured at 390px.

Agents OPEN every triptych (Read the PNG). The PR body names each triptych and gives one sentence per screen on any visible difference between the three. Shots stay on w0 and are not committed (except the store screenshots in R).

**Design and wording (unchanged from the parity plan, now in common code)**
- The parity plan's "Design rules (app)" hold verbatim:
  - every colour comes from `LocalStColors`;
  - `NoRawColorTest`;
  - status without hue;
  - 44dp touch targets;
  - "today" comes from `me.server.today`.
- One wording table: the web locale JSON. `app/scripts/gen_strings.py` writes it into Compose resources (K3). App-only strings live in `strings_app.xml`, in English only; a lane that needs a new one stops and asks. The strings this plan adds are listed in K3 and I2.
- **There is no iOS-only and no Android-only UI.** The only allowed differences are the platform seams in K3 and the rows listed in Decided question 23.

**Mutations**
- Every rule names one mutation. **MUST-RUN** ones guard money, data, privacy or a security boundary. A lane applies all of its MUST-RUNs, runs the named tests in ONE call per host, reverts them, and pastes the red output in its PR body. The rest are listed as "not run".
- A mutation counts only if the named assertion fails because of it. A mutation that only breaks compilation, or that a fallback still satisfies, does not count. Each MUST-RUN says why nothing else keeps its assertion true.
- **Migration rule:** a parity MUST-RUN whose test moved to a new harness (MockWebServer to Ktor `MockEngine`, JUnit4 to `kotlin.test` in commonTest) is re-run red ONCE, in the task that moved it. The task lists them by their parity id.

**E2E per PR:** one simulator run (SIM) and one emulator run (AND-E), each for the task's own flows. The full suites run only in F.

## Decided questions

1. **Delivery.** The plan lives at `docs/plans/schautrack-ios-compose-multiplatform.md` on branch `ios-cmp-plan` (from `app-parity-plan`), pushed without a PR, as the brief asked. That departs from the planner default (`docs/superpowers/plans/`, merged docs PR), exactly as the parity plan's Decided question 1 did.
2. **Start.** Nothing here starts before P0. iOS is a follow-on: it moves the parity code and does not race it. Moving files under seven live parity lanes would conflict with every one of them.
3. **Layout: `android/` becomes `app/`**, with `app/shared`, `app/androidApp` and `app/iosApp`, as in taldro. `android/` would misname a Gradle root that builds iOS, and in-repo paths are cheap to change once. Four things outside `app/` read the old path, and K1 updates each:
   - the CI path filters (`android-ci.yml` becomes `app-ci.yml`, `android-release.yml`);
   - `build.yml`'s git-cliff `--exclude-path='android/**'`;
   - `.gitignore`;
   - the fastlane metadata, which IzzyOnDroid reads. It moves to `app/androidApp/fastlane/`, and the IzzyOnDroid recipe's `subdir` must follow (coordinator item).

   History: `git log --follow` and `git blame -C` follow pure renames, and the move commits are merged without squash. Tags stay `android-v*`, and `bump-version.sh` reads tags, not paths.
4. **Namespaces.** The shared module keeps Android namespace `to.schauer.schautrack`, so `R` and every package stay the same. `androidApp` becomes `to.schauer.schautrack.android` (its `BuildConfig` moves there). `applicationId`s, flavours, signing and the Play setup do not change. `BuildConfig.DEFAULT_SERVER` is read through `AppConfig` (K1), which each host fills.
5. **Bundle ids mirror the Android ids**:
   - Release: `to.schauer.schautrack`, server `https://production.schautrack.com`.
   - Debug: `to.schauer.schautrack.staging.debug`, server `https://staging.schautrack.com`.

   The B4 OIDC redirect `<id>:/oidc-done` therefore means the same app on both platforms. Only Release is signed for distribution; Debug is ad-hoc signed (`-`) for the simulator. Minimum iOS 17.0 (passkeys need 16, the newer `ASWebAuthenticationSession` callback API needs 17.4 and is used behind an availability check), iPhone only, portrait, as Android.
6. **Networking: Ktor 3.6.2.** The engine is OkHttp on Android, so Android keeps OkHttp's TLS, proxy and HTTP/2 behaviour, and Darwin (NSURLSession) on iOS.
   - SSE is parsed by our own `parseSse` over `bodyAsChannel()`, not the Ktor SSE plugin. It is engine-agnostic and covered by the A2 tests.
   - The session cookie lives in our own `CookiesStorage` over `SecureStore`. The Darwin session is configured with NO cookie storage, NO cookie handling and NO URL cache (K2, MUST-RUN). Otherwise NSURLSession would keep a second cookie jar that logout cannot clear.
   - `followRedirects = false`. A session call that answers `text/html` is treated as `SessionExpired` (K2). That covers NSURLSession following a redirect to the SPA login page on its own.
7. **Storage.**
   - `KeyValueStore`: Android = the SAME `SharedPreferences` file `schautrack_prefs` and the same keys `PrefsSessionStore` uses today, so existing installs keep their session (K2, MUST-RUN); iOS = `NSUserDefaults`.
   - `SecureStore`, for the token and session cookie: Android = the same prefs as today (no behaviour change in this plan); iOS = Keychain generic password, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, service `to.schauer.schautrack.session`.
   - No DataStore and no multiplatform-settings dependency.
8. **Strings: Compose Multiplatform resources**, not moko-resources. They are first-party, need no extra Gradle plugin, and support `values-xx`, `%1$s` and `<plurals>`. `gen_strings.py` writes `app/shared/src/commonMain/composeResources/values{,-de,-es,-fr,-it,-nl,-pl,-pt}/strings_web.xml`. Its naming and placeholder rules (parity A1) are unchanged; only the escaping becomes CMP's (K3).
9. **Language.** Android keeps `AppCompatDelegate.setApplicationLocales`. iOS cannot switch language in-app without a restart, so its Preferences row reads "Language — Change in iOS Settings" and opens the app's page in Settings. `Info.plist` lists `CFBundleLocalizations` (the 8 locales), so iOS offers the per-app language there. `me.patch(language)` is still sent (emails use it): iOS sends the language the app actually runs in, on start, when it differs from `me.user.language`.
10. **Date/time: kotlinx-datetime 0.8.0** everywhere in shared code. Locale-aware output (dates, decimals) goes through `Platform.formatDate` / `formatDecimal` (K3), because kotlinx-datetime has no localized month names. `TimeZone.availableZoneIds` feeds the timezone list.
11. **ViewModels and lifecycle: JetBrains `lifecycle` 2.11.0.** `ViewModel`, `viewModelScope`, `SavedStateHandle` (the L6 PKCE verifier) and `collectAsStateWithLifecycle` are all common.
12. **Navigation** stays the parity `NavState`. `BackHandler` comes from `org.jetbrains.compose.ui:ui-backhandler`. iOS gets the edge-swipe back gesture through it (CMP's iOS back-gesture support), and every pushed route and sheet also has the visible Back control it already has.
13. **No image library.** Picked photos are previewed with `decodeToImageBitmap()`, and the app loads no remote images. Charts stay hand-drawn on Canvas (parity Decided question 18).
14. **TOTP QR** uses `qrcode-kotlin` in common. An Android host test decodes its output with ZXing, a different library, so the encoder is never checked against itself.
15. **Barcode on iOS: AVFoundation** (`AVCaptureMetadataOutput`, EAN-13/EAN-8/UPC-E) inside a `UIKitView`, not VisionKit's `DataScannerViewController`. It is a view embedded in our own sheet like CameraX on Android, it works from iOS 17 on every device, and it needs no full-screen system UI.
    - AVFoundation reports UPC-A as an EAN-13 with a leading `0`. `normalizeBarcode` (common) maps that to the 12-digit UPC-A that ZXing reports on Android, so the server sees the same code from both.
    - The simulator has no camera. Debug builds accept a launch argument `-inject_barcode <digits>` (I2).
16. **Photo on iOS:** `PHPickerViewController` (library; it needs no permission) and `UIImagePickerController` (camera, shown only when the source is available, so never on the simulator). Encoding re-renders the JPEG through `UIGraphicsImageRenderer`, which strips EXIF and GPS (I2, MUST-RUN). Debug builds accept `-inject_photo_fixture 1`, which makes the picker return a bundled fixture.
17. **Passkeys on iOS:** `ASAuthorizationPlatformPublicKeyCredentialProvider`. The WebAuthn JSON mapping is common code (I3). Associated domains are compiled into the entitlement, so iOS passkeys work only for `staging.schautrack.com` and `production.schautrack.com`. For any other server the passkey buttons are hidden, and password, TOTP and SSO work as before. That is an Apple constraint, not a choice.
18. **OIDC on iOS:** `ASWebAuthenticationSession` with callback scheme = bundle id, redirect `<bundle id>:/oidc-done`, PKCE as in B4, and `prefersEphemeralWebBrowserSession = true`: no Safari cookie sharing and no "wants to use … to sign in" alert. On Android the Custom Tab and `OidcRedirectBus` stay, behind the same `AuthBrowser` seam.
19. **Documents** (legal, API docs, Report issue) open in `SFSafariViewController` on iOS, and in a Custom Tab on Android, through `Platform.openExternal`.
20. **Realtime** works as on Android: `/api/v1/events` while the app is in the foreground (lifecycle `STARTED`). The server pings every 25 s, and the events request sets `socketTimeoutMillis = 90_000` and no request timeout. **No push notifications** (the app has none), no APNs entitlement and no background modes.
21. **Haptics** use Compose `LocalHapticFeedback`, which maps to the system feedback generators on iOS. No seam.
22. **Share sheet** (`UIActivityViewController`) is used for the backup codes ("Save" in L7) and the export file. The export goes through `UIDocumentPickerViewController(forExporting:)`. Import uses `UIDocumentPickerViewController(forOpeningContentTypes: [.json])`.
23. **Android-only and iOS-only UI.** None, apart from these platform rows:
    - the language row (Decided question 9);
    - the passkey availability rule (Decided question 17, and API 34+ on Android);
    - the camera button (hidden when no camera);
    - the back control (system Back on Android, edge swipe on iOS; both keep the on-screen Back).

    Material ripples and the Material3 components stay on iOS: the design is shadcn-like and already platform-neutral.
24. **Tests.**
    - ViewModel and data tests move to `commonTest` (`kotlin.test`, `kotlinx-coroutines-test`, Ktor `MockEngine`) and run twice: JVM (`:shared:testAndroidHostTest`, on w0 and CI) and the iOS simulator (`:shared:iosSimulatorArm64Test`, on w7).
    - Compose UI tests stay Robolectric tests in `androidHostTest`, a harness the parity lanes already proved.
    - iOS UI is verified end to end with Maestro flows on the simulator (`app/e2e/ios/flows/*.yaml`).
    - Android e2e stays the parity instrumented classes.
25. **iOS e2e addressing.** Compose `Modifier.testTag` is exposed to iOS as `accessibilityIdentifier`, and Maestro addresses it as `id:`. I1 proves this on the gallery first: `maestro hierarchy` shows the tags. If it does not, I1 switches flows to `text:` with the English strings and records the fact under the PR's "Deviations".
26. **Theme on iOS.**
    - `System` follows the iOS appearance (`isSystemInDarkTheme()` reads the trait collection).
    - `Light` / `Dark` set `window.overrideUserInterfaceStyle`, so the status bar, keyboards, alerts, the photo picker and the web-auth sheet match.
    - The launch screen colour is an asset, `#FFFFFF` light and `#1A1A1A` dark (`DarkBase`), so the first frame never flashes. The dark base presets apply as on Android.
27. **Insets and keyboard.**
    - The SwiftUI host ignores the safe area, and Compose applies `WindowInsets.safeDrawing` itself, as on Android edge-to-edge.
    - `ComposeUIViewController(configure = { onFocusBehavior = OnFocusBehavior.DoNothing })`, because the default panning plus our `imePadding()` would move a focused field twice.
    - `StSheet` and every screen with a text field at the bottom apply `imePadding()`.
28. **Dynamic Type.** I1 checks whether Compose on iOS scales `sp` with the content-size category (screenshot at AX1). If it does not, `MainViewController` provides `LocalDensity` with `fontScale = contentSizeScale(category)`: XS 0.82, S 0.88, M 0.94, L 1.0, XL 1.12, XXL 1.24, XXXL 1.35, AX1 and up 1.6 (the cap protects the fixed 44dp controls from clipping).
29. **Accessibility.** Compose semantics map to UIAccessibility. Every interactive node already has a label (the parity design components). On iOS, `maestro hierarchy` for each screen must show a non-empty label on every element that is clickable, and the gallery flow fails if one is missing (I1).
30. **Signing.** No new certificate is made:
    - the existing App Store Connect API key "taldro-ci" (team-level, so it serves any app of team `KAZMSNYV43`);
    - the existing Apple Distribution certificate (its `.p12` built with `openssl pkcs12 -legacy`; it expires 2027-09-22);
    - a NEW App Store provisioning profile "schautrack App Store" for `to.schauer.schautrack`, with capability Associated Domains, created through the API (INF).

    The secret names are taldro's seven: `APPSTORE_ISSUER_ID`, `APPSTORE_KEY_ID`, `APPSTORE_PRIVATE_KEY`, `IOS_TEAM_ID`, `IOS_CERT_P12_B64`, `IOS_CERT_PASSWORD`, `IOS_PROFILE_B64`.
31. **Versions.** `CFBundleShortVersionString` is the `android-vX.Y.Z` version the release is cut for (the dispatch input of `ios-release.yml`), so both stores show one number. `CFBundleVersion` is Android's versionCode formula, `1800000000 + (epoch − 1751328000)/10`, which rises monotonically per upload.
32. **Third-party AI consent (App Review Guideline 5.1.2(i)).** The photo estimate sends a photo through the server to an outside AI provider. Before the FIRST estimate per server, both apps show a consent sheet (I2, copy in full there). The answer is stored per device and server; declining returns to Manual. It lives in shared code, so Android gets it too: one behaviour, one design.
33. **Sign in with Apple (Guideline 4.8).** Not added. Recommendation: the SSO button is the server operator's own identity provider, which is 4.8's "company's own account system" case. The review notes say so, and production must not have a consumer social login (Google, Facebook) configured as its OIDC issuer at review time (coordinator check in R). If it does, R stops and the coordinator rules.
34. **Linux CI** runs on `main-ha-schautrack` (ARC, ephemeral, 2 CPU / 3 GiB pod, `maxRunners: 1`). Fork PRs run on `ubuntu-latest`, with the expression `origin/ci-on-k8s` already uses.
    - A Gradle JVM, Kotlin/Native, AGP lint and Robolectric do not fit 3 GiB together. `app-ci.yml` therefore runs with `-Dorg.gradle.jvmargs="-Xmx1792m -XX:MaxMetaspaceSize=512m" -Pkotlin.compiler.execution.strategy=in-process --max-workers=2`, in three separate Gradle invocations: Android, shared host tests, iOS klibs.
    - INF measures the peak. If any invocation is OOM-killed, INF raises `main-ha-schautrack` to 6 GiB and drops `main-ha-taldro` to `maxRunners: 1` (taldro is archived), which keeps `ci-budget`'s 16 GiB quota.
35. **Kotlin/Native on Linux** compiles both iOS klibs (`compileKotlinIosArm64`, `compileKotlinIosSimulatorArm64`) in every PR. That type-checks every `iosMain` actual. Linking, `iosSimulatorArm64Test`, xcodebuild and the simulator run only on w7: in `ios.yml` for PRs that touch `app/iosApp/**` or `app/shared/src/ios*/**`, and through recipe MAC in every lane.
36. **Length.** This plan is about 1,000 lines. It refers to parity matrix rows and parity tests by id instead of restating them. Code is written out in full only for the seam contracts, the AASA document and allow-list, the Darwin session rules, the consent copy and `Info.plist` / entitlements.

## Parity coverage on iOS

Every row of the parity plan's Parity matrix (1–55) reaches iOS through the shared code moved in K4a/K4b/K5. The rows that need an iOS actual, and the task that supplies it:

| Parity rows | Needs on iOS | Task |
|---|---|---|
| 2, 45, 50 (passkey parts) | `PasskeyClient` (ASAuthorization) | I3 |
| 3, 5 (SSO signup), 46, 50 (SSO) | `AuthBrowser` (ASWebAuthenticationSession) | I3 |
| 8, 41, 47 (docs link), 14-in-Help | `Platform.openExternal` (SFSafariViewController) | I3 |
| 20 | `PhotoPicker`, `encodeForEstimate`, AI consent | I2 |
| 21 | `BarcodeScannerView` | I2 |
| 44 (save backup codes), 48 | `ShareSheet`, `FileExporter`, `FileImporter` | I2 |
| 35 (language), 36 | `Platform.applyLocale`, `applyTheme` | I1 |
| 47 (copy token), 44 (copy secret) | `Platform.copyText(sensitive = true)` | I1 |
| 14 | Darwin SSE (K2) plus the foreground lifecycle | K2, K5 |
| everything else | nothing platform-specific | K4a, K4b, K5 |

## File map

`C` = `app/shared/src/commonMain/kotlin/to/schauer/schautrack`, `A` = the same under `androidMain`, `I` = under `iosMain`, `CT` / `AT` / `IT` = under `commonTest` / `androidHostTest` / `iosTest`, `RES` = `app/shared/src/commonMain/composeResources`. No two tasks that can run at the same time own one path. Sequential tasks that share a path are listed with "(after X)".

| Task | Owns |
|---|---|
| INF | `docs/ios/w7-runner.md` (new), `docs/ios/apple-signing.md` (new). Outside this repo: w7 `~/actions-runner-schautrack/`, `~/.ci-locks/`; the k8s repo's `clusters/main-ha/apps/ci-runners/{scale-set-schautrack,scale-set-taldro}.yaml` (only if the measurement needs it); Bitwarden items; GitHub repo secrets |
| B5 | `internal/config/config.go` (`IOSAppIDs`), `internal/handler/apple_app_site.go` (new), `internal/handler/apple_app_site_test.go` (new), `internal/handler/oidc_app.go`, `internal/handler/oidc_app_test.go`, `internal/config/config_test.go`, `cmd/server/main.go` (one route line), `helm/schautrack/values.yaml` + `helm/schautrack/templates/deployment.yaml` (env `IOS_APP_IDS`), `README.md` and `CLAUDE.md` (env tables only) |
| K1 | every path under `android/**` → `app/**` (moves); `app/{settings.gradle.kts,build.gradle.kts,gradle.properties,gradle/libs.versions.toml}`, `app/androidApp/build.gradle.kts`, `app/shared/build.gradle.kts` (all new, replacing the Groovy files), `C/AppConfig.kt` (new), `C/Probe.kt` (new; K3 deletes it), `A/**` (moved parity code; content edits limited to `BuildConfig` → `AppConfig`), `app/androidApp/src/main/kotlin/to/schauer/schautrack/MainActivity.kt` (moved), `app/androidApp/src/main/AndroidManifest.xml`, `.github/workflows/android-ci.yml` → `.github/workflows/app-ci.yml`, `.github/workflows/android-release.yml`, `.github/workflows/build.yml` (git-cliff exclude lines only), `.gitignore` (android lines), `CLAUDE.md` / `README.md` / `CONTRIBUTING.md` (the android paragraphs), `app/CLAUDE.md`, `app/README.md`, `app/docs/fdroid-izzyondroid.md`, `AT/NoRawColorTest.kt` |
| K2 (after K1) | `C/data/**` (moved from `A/data/**`), the bounded call-site exception in K2's Behaviour (`A/ui/**`, `MainActivity.kt`), `C/data/sys/**` (new), `A/data/sys/**` (new), `I/data/sys/**` (new), `CT/data/**`, `CT/fakes/**` (moved from `AT/`), `IT/data/**` (new), `AT/data/sys/LegacyPrefsTest.kt` (new), `app/gradle/libs.versions.toml`, `app/shared/build.gradle.kts` |
| K3 (after K2) | `C/ui/theme/**`, `C/ui/design/**` (moved), `C/platform/**` (new), `A/platform/**` (new; the Android code extracted from `A/ui/{addfood,login,auth,account}/**`), `I/platform/**` (new; stubs), `RES/**` (new), `app/scripts/gen_strings.py`, `app/scripts/test_gen_strings.py`, `app/androidApp/src/debug/**`, `CT/ui/theme/**`, `AT/ui/design/**`, `AT/NoRawColorTest.kt` (after K1), `AT/platform/**` (new), `res/font/**` (moved to `RES/font/`; the Android `strings_{web,app}.xml` stay until K5), `C/Probe.kt` (delete), the Android `strings_app.xml` (new keys only, until K5), the bounded call-site exception in K3's Strings section, `app/gradle/libs.versions.toml` and `app/shared/build.gradle.kts` (after K2) |
| K4a (after K3) | `C/ui/{today,addfood,todos,notes,plan,weight}/**`, `C/ui/settings/sections/{GoalsSection,PreferencesSection,SavedFoodsSection,TodosNotesSection}.kt` (moved), `CT/ui/{today,addfood,todos,notes,plan,weight}/**`, `CT/ui/settings/{Goals,Preferences}*` (moved), `AT/ui/{today,addfood}/**` (Compose UI tests, stay) |
| K4b (after K3) | `C/ui/{login,auth,account,admin,sharing}/**`, `C/ui/settings/sections/{SharingSection,AiSection,HelpSection}.kt` (moved), `CT/ui/{auth,account,admin,sharing}/**`, `CT/ui/LoginViewModelTest.kt`, `CT/ui/settings/{Ai,Help}*` (moved) |
| I1 (after K3) | `app/iosApp/**` except the files that I2, I3 and R own; `I/MainViewController.kt`, `I/IosHost.kt` (new), `I/platform/{IosPlatform,LocaleAndTheme,Clipboard}.ios.kt` (replacing K3's stubs), `IT/platform/ContentSizeTest.kt`, `C/ui/gallery/DesignGallery.kt` (moved from `app/androidApp/src/debug/`; the debug activity keeps calling it), `.github/workflows/ios.yml` (new), `.github/workflows/app-ci.yml` (the `ios` job only, after K1), `app/e2e/ios/{run-e2e.sh,lib.sh,seed.sh,check-a11y.py}` (new), `app/e2e/ios/flows/gallery.yaml` |
| K5 (after K4a, K4b, I1) | deletion of `app/shared/src/androidMain/res/values*/strings_{web,app}.xml` and of the generator's Android output, `app/scripts/gen_strings.py` (after K3), `C/ui/shell/**`, `C/ui/settings/{SettingsScreen,HomeViewModel}.kt`, `C/AppRoot.kt` (new), `C/AppGraph.kt` (new), `CT/ui/shell/**` (moved), `app/androidApp/src/main/kotlin/to/schauer/schautrack/MainActivity.kt`, `I/MainViewController.kt` (after I1), `app/e2e/ios/flows/{shell,today,todos-notes,plan-goals,sharing,account-admin}.yaml` |
| I2 (after K5) | `I/platform/{PhotoPicker,ImageEncode,BarcodeScanner,Files,ShareSheet}.ios.kt`, `IT/platform/{ImageEncodeTest,BarcodeNormalizeTest}.kt`, `C/ui/addfood/AiConsent.kt` (new) and the photo call site in `C/ui/addfood/AddFoodSheet.kt` (after K4a), `CT/ui/addfood/AiConsentTest.kt`, `RES/values/strings_app.xml` (consent keys only, after K3), `app/iosApp/Debug/fixture-meal.jpg`, `app/e2e/ios/flows/{addfood,account-data}.yaml` |
| I3 (after K5; e2e after P3) | `I/platform/{PasskeyClient,AuthBrowser,ExternalOpener}.ios.kt`, `C/platform/WebAuthnJson.kt` (new), `C/platform/OidcCallback.kt` (new), `CT/platform/{WebAuthnJsonTest,OidcCallbackTest}.kt`, `app/e2e/ios/flows/{auth,account-security}.yaml` |
| R (after INF, I1; upload after I2, I3, P4, P5) | `app/iosApp/schautrack/PrivacyInfo.xcprivacy`, `app/iosApp/schautrack/Assets.xcassets/AppIcon.appiconset/**`, `app/iosApp/ExportOptions.plist`, `app/iosApp/scripts/check-privacy-manifest.sh`, `app/iosApp/fastlane/**`, `.github/workflows/ios-release.yml`, `docs/ios/app-review.md` |
| F | `app/CLAUDE.md`, `app/README.md`, `CLAUDE.md` (the iOS paragraph), `docs/ios/README.md` (new) |

## Lanes and sequence

| Lane | Tasks (in order) | Starts when |
|---|---|---|
| 1 INF | INF, then R | P0 |
| 2 SRV | B5 | P0 (B4 is on `staging`) |
| 3 CORE | K1, then K2 | P1 |
| 4 UI-A | K3, then K4a | K2 merged |
| 5 UI-B | K4b | K3 merged |
| 6 SHELL | I1, then K5, then F | I1: K3 merged; K5: K4a, K4b and I1 merged |
| 7 MEDIA | I2 | K5 merged |
| 8 AUTH | I3 | K5 merged (e2e: P3) |

```
INF ───────────────────────────────────────────────┐
B5  ──────────────────────────────┐                 │
K1 → K2 → K3 ─┬→ K4a ─┐           │                 │
              ├→ K4b ─┼→ K5 ─┬→ I2 ─┐             │
              └→ I1 ──┘      ├→ I3 ─┼→ R (upload) → F
                             └──────┘
```
At most three app lanes at once: (K4a, K4b, I1), then (I2, I3, R). INF and B5 are small and run beside them.

---

## Task INF: w7 runner for schautrack, Apple identifiers, secrets, CI budget

**Files:** File map, row INF. INF writes no app code.

**Steps:**
- [ ] 1. **Runner on w7**, beside phenoform's and taldro's, touching neither. Follow taldro's `docs/superpowers/plans/2026-09-16-ios/w7-setup.md` §3, with these values:
  - directory `~/actions-runner-schautrack`;
  - runner name `w7-schautrack`, labels `schautrack-mac` (plus `self-hosted`, `macOS`, `ARM64` from the runner itself);
  - `config.sh` run through `zsh -lc`, so that `.path` has Homebrew and mise;
  - launchd service `actions.runner.schaurian-schautrack.w7-schautrack`.

  The registration token comes from `gh api -X POST repos/schaurian/schautrack/actions/runners/registration-token` on w5. It is passed once and never written to a file.
- [ ] 2. **Fork guard.** Write `~/actions-runner-schautrack/job-started.sh`, a copy of the main-ha guard (`k8s` repo `clusters/main-ha/apps/ci-runners/manifests/job-guard.yaml`, the `job-started.sh` body) with `expected=schaurian/schautrack` hard-coded. In `~/actions-runner-schautrack/.env` set `ACTIONS_RUNNER_HOOK_JOB_STARTED=/Users/<user>/actions-runner-schautrack/job-started.sh`, then restart the service.
- [ ] 3. **Capacity.** One runner process means one job at a time. `brew install flock fastlane` (discoteq flock; fastlane for R's `deliver`) and `mkdir -p ~/.ci-locks`. Every Apple job in `ios.yml` / `ios-release.yml` and every agent SSH session takes `~/.ci-locks/apple.lock`. Workflows also set `concurrency: group: w7-apple, cancel-in-progress: false`.
- [ ] 4. **Simulator device.** Create an iPhone 16e on the newest available iOS runtime as `schautrack-e2e` (`xcrun simctl create`, after looking it up by name first, as taldro's `run-sim.sh` does). Record its udid in `docs/ios/w7-runner.md`.
- [ ] 5. **Apple identifiers, through the App Store Connect API**, with the "taldro-ci" key from Bitwarden. Use a short Python script run on w5 with PyJWT, kept in the scratchpad and never committed:
  - register bundle id `to.schauer.schautrack` (platform IOS) with capability `ASSOCIATED_DOMAINS`;
  - register `to.schauer.schautrack.staging.debug` the same way, so the Debug build's entitlements are valid for the simulator;
  - create profile `schautrack App Store` (type `IOS_APP_STORE`) for `to.schauer.schautrack` with the existing Apple Distribution certificate;
  - download the profile.

  Then ask the coordinator for P4 (the app record).
- [ ] 6. **Secrets.**
  - Bitwarden (org Lobster `071cde17-…`, collection AI Access `13b623e2-…`), created with `organizationId` and `collectionIds` in the payload: "schautrack iOS App Store profile" (base64 profile, UUID, expiry).
  - Find the existing certificate and API key items with `bw list items --search`, and record their item NAMES (never the values) in `docs/ios/apple-signing.md`.
  - Set the seven GitHub secrets on `schaurian/schautrack` (Decided question 30) with `bw get … | gh secret set NAME`, piped and never echoed.
- [ ] 7. **CI budget.** Read the peak memory of the `app-ci.yml` runs of the K1, K3 and K5 PRs (K1 alone says little: its `commonMain` is two files; K5 compiles everything in common). Read the peak memory from the job log (`/usr/bin/time -v` around each Gradle invocation, a step K1 adds) and record it in `docs/ios/w7-runner.md`. If any invocation was OOM-killed, open the k8s PR of Decided question 34 (scale-set limits 6 Gi; taldro `maxRunners: 1`), and update `manifests/budget.yaml`'s arithmetic comment in the same PR.
- [ ] 8. **Docs.**
  - `docs/ios/w7-runner.md`: what was installed, the guard, the lock, the device, and how to remove each.
  - `docs/ios/apple-signing.md`: the identifiers, profile name, expiry dates, the Bitwarden item names, and how to renew the profile.

**Acceptance:**
- (a) `gh api repos/schaurian/schautrack/actions/runners --jq '.runners[]|{name,status,labels:[.labels[].name]}'` shows `w7-schautrack` online with `schautrack-mac`.
- (b) A `workflow_dispatch` of a throwaway workflow on a scratch branch, `runs-on: [self-hosted, macOS, schautrack-mac]`, prints `xcodebuild -version`, and the branch is then deleted.
- (c) The guard refuses a simulated fork event. Run `GITHUB_REPOSITORY=schaurian/schautrack GITHUB_EVENT_NAME=pull_request GITHUB_EVENT_PATH=<file with head.repo.full_name=evil/schautrack> ~/actions-runner-schautrack/job-started.sh; echo $?`, which must print 1. The same with `schaurian/schautrack` must print 0.
- (d) `gh secret list` shows the seven names.
- (e) The profile is valid: on w7, `security cms -D -i` shows the bundle id and `com.apple.developer.associated-domains`.

**Mutations:**
- MUST-RUN M-INF-1 (security boundary): comment out the `pull_request` head check in `job-started.sh`. Acceptance (c) exits 0 for the fork event, because nothing else on w7 inspects the event, and the job would run with access to the signing keychain. Restore it, and show (c) red and then green in the PR or issue comment where INF reports.

**Commit:** `docs(ios): w7 runner and Apple signing records`. Stage `docs/ios/w7-runner.md` and `docs/ios/apple-signing.md`. The PR goes into `ios-app`.

---

## Task B5: apple-app-site-association and the iOS OIDC redirect allow-list

**Files:** File map, row B5. There is no v1 API change, so there is no contract PR. The "contract" is the JSON document and the handoff rule below, which I3 codes against.

**Behaviour.** These are security rules and are written out in full.
```go
// internal/config/config.go
IOSAppIDs []string // IOS_APP_IDS: comma list of "<TEAMID>.<bundle id>", e.g. "KAZMSNYV43.to.schauer.schautrack"
var iosAppIDPattern = regexp.MustCompile(`^[A-Z0-9]{10}\.[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)
// Load(): any entry that does not match → return nil, fmt.Errorf("FATAL: IOS_APP_IDS: invalid entry %q", e)
// (fail closed: Load already returns an error for a bad DATABASE_URL; main exits on it)
func (c *Config) IOSBundleIDs() []string // the part after the first '.', same order
```
`GET /.well-known/apple-app-site-association` (also `HEAD`), registered in `main.go` next to `assetlinks.json`, outside auth, CSRF and redirects:
- it answers 404 when `IOSAppIDs` is empty;
- otherwise it answers 200 with `Content-Type: application/json` and `Cache-Control: public, max-age=3600`, and this exact body, with `ids` in config order:
```json
{
  "applinks": {
    "details": [
      {
        "appIDs": ["<ids…>"],
        "components": [
          { "/": "/register", "?": { "invite": "?*" }, "comment": "invite links open sign-up in the app" }
        ]
      }
    ]
  },
  "webcredentials": { "apps": ["<ids…>"] }
}
```
OIDC handoff (B4's `oidc_app.go`):
- `client` accepts `android` and `ios`; anything else → 400.
- For `client=ios`, `redirect_uri` MUST equal `<bundle>:/oidc-done` for a bundle in `cfg.IOSBundleIDs()`. For `client=android`, B4's rule is unchanged: the `ANDROID_PACKAGE_NAME` list only. The two lists never mix.
- The stored state records `client`. The exchange and every other B4 rule are unchanged.

**Tests:**
1. `IOS_APP_IDS` unset → 404.
2. Set to `KAZMSNYV43.to.schauer.schautrack.staging.debug,KAZMSNYV43.to.schauer.schautrack` → 200, and the body equals the golden JSON above with both ids in that order (compared as a decoded value, so whitespace does not matter).
3. `IOS_APP_IDS=to.schauer.schautrack` (no team) → `Load` returns the error; so does `ABC.to.x`.
4. `client=ios&redirect_uri=to.schauer.schautrack:/oidc-done` with the ids from 2 → 302 to the IdP.
5. `client=ios&redirect_uri=evil:/oidc-done` → 400.
6. `client=ios` with a redirect for a package that is ONLY in `ANDROID_PACKAGE_NAME` → 400.
7. `client=desktop` → 400.
8. B4's tests stay green unchanged.

**Mutations:**
- MUST-RUN M-B5-1 (security): for `client=ios`, accept any `redirect_uri` that ends in `:/oidc-done`. Test 5 gets 302 instead of 400. That allow-list is the only check on `redirect_uri` before the code goes to that scheme. PKCE still protects the exchange, but the code would reach a foreign app.
- Not run M-B5-2: emit the bundle without the team prefix; test 2 fails on the golden value.

**Adversary:** B5 extends the B4 handoff, so it joins B4's adversary scope. One adversary pass before B5 is deployed to production (owner memory "Adversary before release").

**Commit:** `feat(auth): apple-app-site-association and iOS redirect allow-list for the OIDC app handoff`. The PR goes into `staging`, and the gate is GO. After the merge, the coordinator deploys to staging and sets `IOS_APP_IDS` (P3).

---

## Task K1: restructure into `app/` with a KMP shared module (Android unchanged)

**Files:** File map, row K1.

**Steps:**
- [ ] 1. **Re-inventory** (Global Constraints, "Lane start").
- [ ] 2. **Pure-move commit 1** (no content change):
  - `git mv android app`;
  - `git mv app/app app/androidApp`;
  - `git mv app/androidApp/src/main/java/to/schauer/schautrack app/shared/src/androidMain/kotlin/to/schauer/schautrack`;
  - then move `MainActivity.kt` back to `app/androidApp/src/main/kotlin/to/schauer/schautrack/`;
  - `git mv app/androidApp/src/test/java/to/schauer/schautrack app/shared/src/androidHostTest/kotlin/to/schauer/schautrack`;
  - `git mv` the main `res/**` that shared code references (`values*/strings_*.xml`, `font/**`, any drawables `R.drawable` points at from shared code) to `app/shared/src/androidMain/res/`. Launcher icons, `values*/themes.xml`, `colors.xml`, the splash and the `staging`/`prod` flavour res stay in `androidApp`;
  - `git mv app/fastlane app/androidApp/fastlane` (after the first move, fastlane sits at `app/fastlane`);
  - `git mv .github/workflows/android-ci.yml .github/workflows/app-ci.yml`.

  Check with `git show --stat -M100% HEAD` that every line is a rename.
- [ ] 3. **Commit 2: Gradle in Kotlin DSL with a version catalog.**
  - `app/settings.gradle.kts`: `rootProject.name = "schautrack"`, `include(":shared", ":androidApp")`, the repositories as today.
  - `app/build.gradle.kts`: plugins `apply false`.
  - `app/gradle/libs.versions.toml`: every version from today's `android/app/build.gradle` plus CMP 1.13.0 and the AGP KMP plugin.
  - `app/shared/build.gradle.kts`:
    - plugins `kotlin.multiplatform`, `com.android.kotlin.multiplatform.library`, `org.jetbrains.compose`, compose compiler, serialization;
    - `kotlin { android { namespace = "to.schauer.schautrack"; compileSdk = 37; minSdk = 24; androidResources.enable = true; withHostTest { isIncludeAndroidResources = true } } }`, written in the AGP 9.5 KMP DSL (read the AGP 9.5 docs for the exact block name);
    - `iosArm64()`, `iosSimulatorArm64()`, each with `binaries.framework { baseName = "shared"; isStatic = true }`;
    - `androidMain` gets every dependency the app has today;
    - the host tests get the Robolectric `--add-exports` jvmArg from today's build file (copy the comment too);
    - `coreLibraryDesugaring` stays in `androidApp`.
  - `app/androidApp/build.gradle.kts`: today's `android/app/build.gradle` translated one to one (flavours, signing, the APK rename, `play {}`), with `namespace = "to.schauer.schautrack.android"` and `implementation(project(":shared"))`.
  - `app/gradle.properties`: today's values plus `kotlin.mpp.enableCInteropCommonization=true`, and `org.gradle.jvmargs=-Xmx4g …` with taldro's comment (w7 needs 4g to link the release framework).
- [ ] 4. **Commit 3: content edits the move forces.**
  - Add `C/AppConfig.kt`: `object AppConfig { lateinit var defaultServer: String; lateinit var versionName: String; var isDebug: Boolean = false }`. `MainActivity` sets it from `BuildConfig` before `setContent`.
  - Replace every `BuildConfig.X` in `A/**` with `AppConfig.x`.
  - The manifest names `to.schauer.schautrack.MainActivity` fully qualified.
  - `NoRawColorTest` scans `app/shared/src/{commonMain,androidMain}/kotlin/**/ui/**` minus `ui/theme`, and asserts `scannedFiles >= 40`, so the guard cannot go vacuous after a move.
  - `gen_strings.py` keeps its output in `app/shared/src/androidMain/res` for now, and `--check` asserts that it compared at least 8 files.
- [ ] 5. **Commit 4: CI, scripts, docs.**
  - `app-ci.yml`:
    - paths `app/**` and `.github/workflows/app-ci.yml`;
    - `runs-on` uses the `origin/ci-on-k8s` expression (forks → `ubuntu-latest`, else `main-ha-schautrack`);
    - `working-directory: app`;
    - three Gradle steps, each wrapped in `/usr/bin/time -v`, with Decided question 34's flags:
      1. `:androidApp:assembleProdDebug :androidApp:lintProdDebug :androidApp:testProdDebugUnitTest`;
      2. `:shared:testAndroidHostTest`;
      3. `:shared:compileKotlinIosArm64 :shared:compileKotlinIosSimulatorArm64`;
    - an `actions/cache` for `~/.konan`, keyed on `app/gradle/libs.versions.toml`;
    - the `gen_strings --check` step.
  - `android-release.yml`: `working-directory: app`, task `:androidApp:publishProdReleaseBundle :androidApp:assembleProdRelease`, the APK path `app/androidApp/build/outputs/apk/prod/release/…`, and the scripts at `app/scripts/`.
  - `build.yml`: `--exclude-path='app/**'`.
  - `.gitignore`: the `android/` lines become `app/` lines, plus `app/iosApp/*.xcodeproj`, `app/iosApp/build`, `app/shared/build`.
  - Docs: the root `CLAUDE.md` tree line and "Android app" paragraph, `README.md`, `CONTRIBUTING.md`, `app/CLAUDE.md`, `app/README.md`, and `app/docs/fdroid-izzyondroid.md` (new paths and a note that the IzzyOnDroid recipe needs `subdir: app/androidApp`).

**Tests:**
- The parity unit tests run unchanged under `:shared:testAndroidHostTest` and `:androidApp:testProdDebugUnitTest`. The count of executed tests equals the parity F count: compare the `tests="N"` sums of the JUnit XML before and after, and give both numbers in the PR body.
- `NoRawColorTest` passes and reports ≥ 40 files.
- `compileKotlinIosArm64` passes with a `commonMain` of `AppConfig` plus one trivial `@Composable fun Probe() { Text("ok") }` (`C/Probe.kt`, deleted in K3).
- On w7, `:shared:linkDebugFrameworkIosSimulatorArm64` links that framework, which proves skiko and the Compose runtime link with these versions four tasks before I1.

**Gates:** KMP; MAC (`:shared:iosSimulatorArm64Test` and `:shared:linkDebugFrameworkIosSimulatorArm64`, which prove the toolchain links on w7); AND-E for `TodayFlow` and `AuthFlow` (smoke: the app still starts and signs in).

**Mutations:**
- Not run M-K1-1: point `NoRawColorTest` at `app/shared/src/commonMain/kotlin/**` only; the ≥ 40 assertion fails, because commonMain holds one file.
- There is no MUST-RUN: K1 moves code and changes no rule.

**Commit titles:** `refactor(app): move android/ to app/ (pure rename)`, `build(app): Kotlin DSL, version catalog, KMP shared module`, `refactor(app): AppConfig instead of BuildConfig in shared code`, `ci(app): app-ci on main-ha with iOS klib compile`.

---

## Task K2: data layer into commonMain (Ktor, kotlinx-datetime, stores, crypto)

**Files:** File map, row K2.

**Interfaces.** These are the data seams, written out in full. Everything else in `data/**` keeps the parity A2 signatures, with exactly these replacements:
- `java.time.LocalDate` becomes `kotlinx.datetime.LocalDate`;
- `HttpUrl` in `AuthApi.oidcStartUrl` becomes `String`;
- `AccountApi.export(sink: OutputStream)` becomes `export(sink: ExportSink)`;
- `AccountApi.import(source: InputStream, dryRun)` becomes `import(file: ByteArray, dryRun)`;
- `EventsApi` keeps `fun events(): Flow<ServerEvent>`.
```kotlin
// C/data/sys/Sys.kt
expect fun httpEngine(): io.ktor.client.engine.HttpClientEngine     // OkHttp on Android, Darwin on iOS
expect fun sha256(data: ByteArray): ByteArray                     // MessageDigest / CC_SHA256
expect fun secureRandomBytes(size: Int): ByteArray                 // SecureRandom / SecRandomCopyBytes (throws on failure)
interface KeyValueStore {
    fun getString(key: String): String?; fun putString(key: String, value: String?)   // null removes
    fun getLong(key: String): Long?;     fun putLong(key: String, value: Long?)
}
interface SecureStore { fun read(key: String): String?; fun write(key: String, value: String?) }  // null deletes
class Stores(val prefs: KeyValueStore, val secure: SecureStore)
// A/data/sys/AndroidStores.kt: AndroidStores(context): prefs AND secure both over getSharedPreferences("schautrack_prefs"),
//   with the SAME keys PrefsSessionStore used (server_url, token, token_id as Long, email, session_cookie, theme, darkBase …)
// I/data/sys/IosStores.kt: prefs = NSUserDefaults.standardUserDefaults; secure = Keychain(service = "to.schauer.schautrack.session")
// C/platform-free export sink (also used by K3's FileExporter)
fun interface ExportSink { suspend fun write(chunk: ByteArray) }
```
Darwin session rules, written out in full because they are the privacy decision:
```kotlin
// I/data/sys/HttpEngine.ios.kt
actual fun httpEngine(): HttpClientEngine = Darwin.create { configureSession { configureDarwinSession(this) } }
fun configureDarwinSession(c: NSURLSessionConfiguration) {
    c.HTTPCookieStorage = null                                       // our CookiesStorage is the only jar
    c.HTTPShouldSetCookies = false
    c.HTTPCookieAcceptPolicy = NSHTTPCookieAcceptPolicy.NSHTTPCookieAcceptPolicyNever
    c.URLCache = null                                                // no on-disk copy of API responses
}
```
Keychain items: `kSecClassGenericPassword`, `kSecAttrService = "to.schauer.schautrack.session"`, `kSecAttrAccount = key`, `kSecAttrAccessible = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (never synced, never in a backup restored to another device). An update is a delete plus an add, so the accessibility class is always the current one. Port the CF bridging from taldro's `app/shared/src/iosMain/kotlin/com/taldro/app/auth/Keychain.kt`.

**Behaviour:**
- `V1Http` and `SessionHttp` become Ktor clients with the parity A2 behaviour.
  - `SessionHttp` installs `HttpCookies` with `PersistentCookiesStorage(stores.secure)`, which keeps only `schautrack.sid` for the configured server host.
  - Both clients set `followRedirects = false`.
  - `SessionHttp` maps four responses: 302/303 to `/login` → `SessionExpired`; 401 → `SessionExpired`; a 2xx with `Content-Type: text/html` on an `/api/*` call → `SessionExpired`; and the A2 CSRF and step-up rules.
- `parseSse(channel: ByteReadChannel): Flow<ServerEvent>` handles `event:` / `data:` / blank-line framing, ignores `ping` and comments, and drops malformed `data`.
- PKCE (`Pkce.kt`): the verifier is 32 bytes from `secureRandomBytes`, base64url without padding; the challenge is `b64url(sha256(verifier))`.
- `UUID`s for idempotency keys come from `kotlin.uuid.Uuid.random()`.
- The whole `data/**` package moves to `commonMain`. Fakes and tests move to `commonTest`, rewritten from MockWebServer to `MockEngine` with the same cases.
- **Bounded call-site exception.** K2 changes types that code it does not own still uses: the ViewModels and screens in `A/ui/**` until K4a/K4b, and `MainActivity` until K5. K2 may edit those files ONLY to keep them compiling, with no behaviour change:
  - `java.time.LocalDate` ↔ `kotlinx.datetime.LocalDate` at the call (`toKotlinLocalDate()` / `toJavaLocalDate()`);
  - `oidcStartUrl(…)` now returns a `String` (`Uri.parse` at the Custom Tab call);
  - the export/import call sites wrap the SAF streams into `ExportSink` / `readBytes()`;
  - `MainActivity` builds `SessionStore` over `AndroidStores(this)`.
  
  The PR body lists every such file with a one-line reason, as parity A1 did. The coordinator's diff check accepts `A/ui/**` and `MainActivity.kt` for K2 on that list only.

**Tests** (commonTest unless marked; the parity A2 tests 1–10 keep their numbers and inputs):
- A2-1 … A2-10, ported.
- K2-11: `SessionHttp` on 200 `text/html` for `GET /api/settings` → `SessionExpired`.
- K2-12: `parseSse` over `"event: entry-change\ndata: {\"sourceUserId\":7}\n\n: c\n\nevent: ping\ndata: {}\n\n"` → exactly `[ServerEvent("entry-change", 7)]`.
- K2-13 (AT, `LegacyPrefsTest`): write the legacy keys into `schautrack_prefs` exactly as parity `PrefsSessionStore.save` did (token `stk_x`, token_id `42L`, email, session_cookie, server_url). Then a `SessionStore` over `AndroidStores` reads the same session.
- K2-14 (IT): `configureDarwinSession(NSURLSessionConfiguration.defaultSessionConfiguration)` → `HTTPCookieStorage == null`, `!HTTPShouldSetCookies`, the accept policy is Never, `URLCache == null`.
- K2-15 (IT): the test binary has no Keychain (`errSecNotAvailable`, taldro's `KeychainTokenStoreTest` records this on w7), so the rule is tested as pure functions, as taldro does. `keychainAddQuery("token", "stk_secret")` (the dictionary `SecItemAdd` receives) has `kSecAttrAccessible == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` and `kSecAttrService == "to.schauer.schautrack.session"`. `IosSecureStore(fakeKeychain).write("token", "stk_secret")` lands in the fake, and `NSUserDefaults.standardUserDefaults.dictionaryRepresentation()` contains no value equal to `"stk_secret"`. That the real Keychain persists is proven by K5's SIM relaunch step.
- K2-16 (CT): the RFC 7636 appendix B vector through the common `sha256` → `E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM` (runs on JVM AND the iOS simulator, so both actuals are checked).

**Gates:** KMP; MAC (`:shared:iosSimulatorArm64Test`); AND-E for all seven parity flow classes in one emulator run (the data layer touches every flow).

**Mutations:**
- MUST-RUN, re-run under the new harness: M-A2-1, M-A2-2, M-A2-3, M-A2-4, with the breaks and reasons the parity plan gives.
- MUST-RUN M-K2-1 (data): `AndroidStores` uses the prefs file `schautrack_session`. K2-13 reads `null`, and every existing install would be signed out. Nothing else reads the old file.
- MUST-RUN M-K2-2 (privacy): delete `c.HTTPCookieStorage = null` and `c.HTTPShouldSetCookies = false`. K2-14 fails on both assertions. Nothing else configures the Darwin session. The real effect would be a second, system-managed copy of `schautrack.sid` that logout does not clear.
- MUST-RUN M-K2-3 (security): put `kSecAttrAccessibleAfterFirstUnlock` (without ThisDeviceOnly) into `keychainAddQuery`. K2-15's accessibility assertion fails. `keychainAddQuery` is the only place an item's attributes are built (updates are delete plus add), and the session would otherwise migrate into backups.
- Not run M-K2-4: drop the `text/html` rule; K2-11 fails.

That is seven MUST-RUNs, above the usual five, because the migration rule re-runs A2's four. They go in one JVM call and one w7 call.

**Commit titles:** `refactor(app): move the data layer to commonMain (pure move)`, `feat(app): Ktor clients, kotlinx-datetime, platform stores and crypto`, `test(app): data tests in commonTest on JVM and the iOS simulator`.

---

## Task K3: design system, strings and platform seams into common

**Files:** File map, row K3.

**Interfaces.** These are the UI platform seams, written out in full. `Platform` is provided once by the host through `LocalPlatform`. The `@Composable` factories are `expect`.
```kotlin
// C/platform/Platform.kt
data class AppInfo(val versionName: String, val osName: String, val osVersion: String)
enum class DateStyle { Short, Medium, Long, WeekdayShort }
interface Platform {
    val appInfo: AppInfo
    val canSetLocaleInApp: Boolean                       // Android true, iOS false (Decided question 9)
    fun applyLocale(tag: String?)                        // Android: AppCompatDelegate; iOS: no-op
    fun openAppLanguageSettings()                        // iOS: UIApplicationOpenSettingsURLString; Android: unused
    fun applyTheme(dark: Boolean?)                       // null = system; Android: bar icon tint; iOS: window.overrideUserInterfaceStyle
    fun copyText(text: String, sensitive: Boolean)      // Android: EXTRA_IS_SENSITIVE when sensitive; iOS: localOnly + 60 s expiry when sensitive
    fun openExternal(url: String)                        // Custom Tab / SFSafariViewController
    fun formatDecimal(value: Double, maxFractionDigits: Int): String
    fun formatDate(date: kotlinx.datetime.LocalDate, style: DateStyle): String
}
val LocalPlatform: ProvidableCompositionLocal<Platform>

// C/platform/Media.kt
class PickedImage(val bytes: ByteArray, val mimeType: String)
interface PhotoPicker { val canUseCamera: Boolean; fun pickFromLibrary(); fun takePhoto() }
@Composable expect fun rememberPhotoPicker(onResult: (PickedImage?) -> Unit): PhotoPicker
expect suspend fun encodeForEstimate(image: PickedImage, maxEdgePx: Int = 1280, jpegQuality: Int = 80): String // data URI, metadata stripped
enum class Symbology { Ean13, Ean8, UpcA, UpcE }
enum class ScannerUnavailable { NoCamera, PermissionDenied }
@Composable expect fun BarcodeScannerView(modifier: Modifier, symbologies: Set<Symbology>,
    onCode: (String) -> Unit, onUnavailable: (ScannerUnavailable) -> Unit)
fun normalizeBarcode(raw: String, reportedAs: Symbology): String  // EAN-13 starting "0" with UpcA requested → 12-digit UPC-A

// C/platform/Files.kt
interface FileExporter { fun export(suggestedName: String, mimeType: String, write: suspend (ExportSink) -> Unit) }
@Composable expect fun rememberFileExporter(onDone: (Boolean) -> Unit): FileExporter
interface FileImporter { fun pick(mimeTypes: List<String>) }
@Composable expect fun rememberFileImporter(onResult: (ByteArray?) -> Unit): FileImporter
interface ShareSheet { fun shareText(text: String) }
@Composable expect fun rememberShareSheet(): ShareSheet

// C/platform/Auth.kt
class PasskeyCancelled : Exception(); class PasskeyFailed(message: String) : Exception(message)
interface PasskeyClient { val isAvailable: Boolean; suspend fun get(requestJson: String): String; suspend fun create(creationJson: String): String }
@Composable expect fun rememberPasskeyClient(serverHost: String): PasskeyClient   // Android: Credential Manager, API 34+
interface AuthBrowser { suspend fun authenticate(url: String, callbackScheme: String): String? } // callback URL, or null if cancelled
@Composable expect fun rememberAuthBrowser(): AuthBrowser                        // Android: Custom Tab + OidcRedirectBus
```
- **Android actuals** are the parity code, extracted from `ui/addfood` (CameraX + ZXing, `ImageEncoder`, the camera and gallery launchers), `ui/login` and `ui/auth` (Credential Manager, Custom Tab, `OidcRedirectBus`), and `ui/account` (SAF, the clipboard), into `A/platform/`. The feature code then calls only the seams, and K4a/K4b move it.
- **iOS actuals** in K3 are stubs:
  - `isAvailable = false`, `canUseCamera = false`;
  - pickers that call back with `null`;
  - `BarcodeScannerView` calls `onUnavailable(NoCamera)`;
  - `openExternal` calls `UIApplication.openURL`.

  The UI hides what is unavailable. I1, I2 and I3 replace the stubs.

**Strings (Compose resources):**
- `gen_strings.py` writes `RES/values{,-de,-es,-fr,-it,-nl,-pl,-pt}/strings_web.xml`. `strings_app.xml` moves to `RES/values/`. Fonts move to `RES/font/`.
- CMP escaping: an apostrophe and a double quote are written literally (XML does not require escaping them; CMP does not unescape `\'`). `<` and `&` are entity-escaped. A `@` or `?` at the start of a value needs no escape. `%` that is not part of a placeholder becomes `%%`.
- `--check` asserts that it compared exactly 8 `strings_web.xml` files.
- Code changes: `stringResource(R.string.x)` becomes `stringResource(Res.string.x)`, and `pluralStringResource` likewise. `Res` lives in package `to.schauer.schautrack.resources` (`compose.resources { packageOfResClass = … }`).
- **Two outputs until K5.** `gen_strings.py` ALSO keeps writing the Android `strings_web.xml` into `app/shared/src/androidMain/res`, because the feature and shell code in `androidMain` still reads `R.string` until K4a, K4b and K5 move it. `--check` checks both sets (8 + 8 files). K5 deletes the Android output and its XML. Code K3 itself moves (theme, design) uses `Res.string`. The Android extraction into `A/platform/` edits `A/ui/{addfood,login,auth,account}/**` call sites to use the seams; those edits are K3's bounded call-site exception, listed in the PR body as in K2.
- New app-only strings (English), written to `RES/values/strings_app.xml` AND the Android `strings_app.xml` until K5:
  - `language_change_in_settings` "Change in iOS Settings"
  - `camera_unavailable` "No camera on this device"
  - `passkeys_unavailable_server` "Passkeys work with schautrack.com servers only in this app."
- Typography uses `Font(Res.font.noto_sans_…)`.

**Tests:**
1. The parity A1 theme tests 1–5 are ported to `CT/ui/theme`.
2. `test_gen_strings.py` keeps its cases with the CMP escaping: `"Don't"` → `Don't`; `"50%"` → `50%%`; `"{{n}} left of {{goal}}"` → `%1$s left of %2$s`; the `--check` file count.
3. (AT) A generated key with an apostrophe and a `%1$s` resolves through `getString(Res.string.…, "3")` to the exact web text with `3` substituted, and a test-only key `50%` (from the fixture catalogue in `test_gen_strings.py`'s fixtures) resolves to exactly `50%`. This test decides the `%` rule: if CMP prints `50%%`, the generator writes a bare `%` instead, and the PR records it.
4. (AT) `copyText("stk_x", sensitive = true)` puts a `ClipData` whose description extras contain `EXTRA_IS_SENSITIVE = true`; `sensitive = false` does not.
5. (CT) `normalizeBarcode("0012345678905", Ean13)` with UpcA requested → `"012345678905"`; `"4006381333931"` stays; an EAN-8 stays.
6. (AT) The Robolectric `StButton(destructiveOutline)` test (parity A1 test 8) passes from `AT/ui/design`.

**Gates:** KMP; MAC; AND-E for `AddFoodFlow` and `AuthFlow` (the seams moved their platform code); the DesignGallery on the Android emulator, shot light and dark and compared with the parity A1 gallery shots.

**Mutations:**
- MUST-RUN M-K3-1 (security): drop the `EXTRA_IS_SENSITIVE` extra. Test 4 fails. Nothing else marks the clip, and the API token would show in the Android 13+ clipboard preview and keyboard suggestions.
- Not run M-K3-2: escape `'` as `\'`; test 3 reads `Don\'t`.
- Not run M-K3-3: `normalizeBarcode` returns `raw`; test 5 fails.

**Commit titles:** `refactor(app): move theme and design system to commonMain (pure move)`, `feat(app): Compose resources generated from the web catalogue`, `feat(app): platform seams with Android actuals and iOS stubs`.

---

## Task K4a: day-to-day features into common (Today, Add food, Todos, Notes, Plan, Weight, Settings sections)

**Files:** File map, row K4a.

**Behaviour:**
- Run the re-inventory first.
- A pure-move commit moves the directories to `C/ui/…` and their ViewModel tests to `CT/ui/…`.
- The edit commit makes them compile in common:
  - `java.time` becomes kotlinx-datetime (`Clock.System` never decides "today": `me.server.today` does, as before);
  - `String.format` becomes `LocalPlatform.current.formatDecimal`;
  - `R.string` becomes `Res.string`;
  - the Android APIs become the K3 seams.
- Behaviour is unchanged and the UI is pixel-identical on Android.
- Compose UI tests (parity L1 test 3, L2's Robolectric tests) stay in `AT/ui/…` and import the moved composables.

**Tests:** the parity L1–L4 tests, ported, with the same inputs and expected values. The executed-test count, before and after, goes in the PR body.

**Gates:** KMP; MAC; AND-E for `TodayFlow`, `AddFoodFlow`, `TodosNotesFlow` and `PlanGoalsFlow`; S3 is not run yet (iOS cannot show these screens before K5).

**Mutations** (all re-runs under the migration rule, with the parity breaks):
- MUST-RUN M-L1-1, M-L2-1, M-L2-2, M-L2-3, M-L3-1, M-L4-1, M-L4-2.
- M-L1-2 is not re-run: its Compose test did not change harness.

There are seven, by the migration rule. They go in one JVM call and one w7 call (the ViewModel tests also run on the simulator).

**Commit titles:** `refactor(app): move Today, Add food, Todos, Notes, Plan, Weight to commonMain (pure move)`, `refactor(app): day-to-day features compile in common`.

---

## Task K4b: account features into common (Auth, Account, Admin, Sharing, AI, Help)

**Files:** File map, row K4b.

**Behaviour:**
- The same shape as K4a.
- L6's PKCE verifier keeps living in `SavedStateHandle` (the common lifecycle one).
- The OIDC flow calls `AuthBrowser.authenticate(oidcStartUrl(…), callbackScheme = appId)`. The Android actual (K3) keeps the parity scheme check from `OidcRedirectBus` and returns the callback URL. In common, K4b extracts `code` with a private helper in `ui/auth`. I3 later replaces that helper with its common `parseOidcCallback` (one call site, I3's single edit outside its row; it is listed in I3).
- L7's TOTP QR uses `qrcode-kotlin`. The export streams through `FileExporter` and `ExportSink`; the import reads `ByteArray` from `FileImporter`.
- The Report issue URL takes the app and OS versions from `LocalPlatform.current.appInfo`.

**Tests:**
- The parity L5–L7 tests, ported.
- New (AT): the `qrcode-kotlin` matrix for `otpauth://totp/Schautrack:a@b?secret=JBSWY3DPEHPK3PXP&issuer=Schautrack`, rendered to a bitmap and decoded with ZXing, equals the input string.

**Gates:** KMP; MAC; AND-E for `SharingFlow`, `AuthFlow` and `AccountAdminFlow`.

**Mutations** (re-runs under the migration rule, with the parity breaks):
- MUST-RUN M-L5-1, M-L5-2, M-L6-1, M-L7-1, M-L7-2, M-L7-3, M-L7-4.
- Not run M-K4b-1: build the QR from the secret alone instead of the full `otpauth://` URL; the round-trip test fails on string equality.

**Commit titles:** `refactor(app): move auth, account, admin, sharing to commonMain (pure move)`, `refactor(app): account features compile in common`.

---

## Task I1: iOS host app, iOS CI, simulator harness (gallery first)

**Files:** File map, row I1. Starts after K3, in parallel with K4a and K4b.

**Host (copy taldro's shape, adapting the names):**
- `app/iosApp/project.yml` (XcodeGen; the `.xcodeproj` is gitignored):
  - target `schautrack`, iOS 17.0, `ARCHS: arm64`, `TARGETED_DEVICE_FAMILY: 1`, portrait;
  - the `syncComposeResourcesForIos` pre-build script with taldro's comment;
  - Debug bundle `to.schauer.schautrack.staging.debug` with the simulator framework path; Release `to.schauer.schautrack` with the device framework path;
  - `DEVELOPMENT_TEAM: KAZMSNYV43`, so ad-hoc Debug builds carry the team-prefixed `application-identifier` that associated domains need;
  - a Debug-only resource `app/iosApp/Debug/` (I2's fixture).
- `app/iosApp/build.sh`, as taldro's:
  - `--simulator`: link `:shared:linkDebugFrameworkIosSimulatorArm64`, ad-hoc sign (`CODE_SIGN_IDENTITY=-`);
  - `--device --configuration Release`: link `:shared:linkReleaseFrameworkIosArm64`, unsigned;
  - the version comes from `--version X.Y.Z` (default `0.0.0`), the build number from the formula in Decided question 31.
- `app/iosApp/ci/gate.sh`: `cd app && ./gradlew --no-daemon :shared:iosSimulatorArm64Test`, then `build.sh --simulator`, then `build.sh --device --configuration Release`, then `plutil -extract NSAppTransportSecurity raw` on the built Release `Info.plist`, which must FAIL: the key is absent in Release.
- `app/iosApp/schautrack/SchautrackApp.swift`: SwiftUI `@main`, `ComposeRoot` (`UIViewControllerRepresentable` around `MainViewControllerKt.MainViewController()`), `.ignoresSafeArea(.all)`, `.ignoresSafeArea(.keyboard)`, and `onOpenURL` and `onContinueUserActivity` forwarded to `IosHost.open(url:)` (the `/register?invite=` universal link). `AppDelegate.swift` handles the cold-launch URL.
- `I/MainViewController.kt`:
  ```kotlin
  fun MainViewController(): UIViewController =
      ComposeUIViewController(configure = { onFocusBehavior = OnFocusBehavior.DoNothing }) { IosRoot() }
  ```
  `IosRoot` shows `DesignGallery` until K5 switches it to `AppRoot`. It provides `LocalPlatform` (`IosPlatform`) and, if needed, the Dynamic Type density (Decided question 28).
- `I/platform/LocaleAndTheme.ios.kt`:
  - `applyTheme` sets `overrideUserInterfaceStyle` on every window of the connected `UIWindowScene`s (Unspecified / Light / Dark);
  - `applyLocale` is a no-op;
  - `openAppLanguageSettings` opens `UIApplicationOpenSettingsURLString`.
- `I/platform/Clipboard.ios.kt`: `copyText(text, sensitive)` → `UIPasteboard.generalPasteboard.setItems(listOf(mapOf("public.utf8-plain-text" to text)), options = if (sensitive) mapOf(UIPasteboardOptionLocalOnly to true, UIPasteboardOptionExpirationDate to NSDate(now + 60 s)) else emptyMap())`.
- `IosPlatform` fills `AppInfo` from `CFBundleShortVersionString` and `UIDevice.currentDevice.systemVersion`, `formatDate` with `NSDateFormatter` (current locale), and `formatDecimal` with `NSNumberFormatter`.

**Info.plist** (`app/iosApp/schautrack/Info.plist`) carries every key the app needs, so I2 and I3 never edit it. User-facing copy, in full:
- `CADisableMinimumFrameDurationOnPhone` true (CMP aborts at launch without it).
- `ITSAppUsesNonExemptEncryption` false.
- `CFBundleLocalizations`: en, de, es, fr, it, nl, pl, pt.
- `UILaunchScreen` → `UIColorName` `LaunchBackground` (asset: any `#FFFFFF`, dark `#1A1A1A`).
- `NSCameraUsageDescription`: "Schautrack uses the camera to photograph a meal for a calorie estimate and to scan barcodes on food packaging."
- `CFBundleURLTypes`: scheme `$(PRODUCT_BUNDLE_IDENTIFIER)` (the OIDC callback, used by `ASWebAuthenticationSession`).
- `SchautrackDefaultServer`: `$(SCHAUTRACK_DEFAULT_SERVER)`, a build setting per configuration (Decided question 5).
- Debug only, injected by `project.yml`'s Debug `INFOPLIST_PREPROCESS` or a separate Debug plist: `NSAppTransportSecurity` → `NSAllowsLocalNetworking` true (recipe E-local). Release has no ATS exception.

**Entitlements** (`app/iosApp/schautrack/schautrack.entitlements`): `com.apple.developer.associated-domains` = `webcredentials:production.schautrack.com`, `webcredentials:staging.schautrack.com`, `applinks:production.schautrack.com`, `applinks:staging.schautrack.com`. Nothing else: no push, no background modes.

**CI** (`.github/workflows/ios.yml`, on `workflow_call` and `workflow_dispatch`):
- `runs-on: [self-hosted, macOS, schautrack-mac]`;
- `if:` skips fork PRs;
- `concurrency: w7-apple`;
- steps: checkout, mise java, Gradle setup, a `~/.konan` cache, then `/opt/homebrew/bin/flock ~/.ci-locks/apple.lock app/iosApp/ci/gate.sh`;
- the `.app` uploaded for 7 days.

`app-ci.yml` gains a `changes` filter and an `ios` job that calls `ios.yml` when `app/iosApp/**` or `app/shared/src/ios*/**` changed.

**Simulator harness** (`app/e2e/ios/`):
- `run-e2e.sh --server <url> --flows <list> --shots <dir> [--appearance light,dark]`:
  - boots `schautrack-e2e` (iPhone 16e);
  - `simctl status_bar override` (9:41, full battery);
  - installs the Debug app;
  - for each appearance (`simctl ui appearance`): launches with `-server_url <url>`, then runs `maestro test --udid … -e EMAIL -e PASSWORD -e SHOTS=<dir>/<appearance> flows/<f>.yaml`.
- Flows call `takeScreenshot: ${SHOTS}/<screen>`.
- The settle waits are Maestro `extendedWaitUntil` on a test tag, never fixed sleeps, except for taldro's documented 4 s after an appearance change.
- `seed.sh` seeds through v1 with a token minted for the run.
- `check-a11y.py <hierarchy.json>` fails when a clickable element has an empty label.
- `flows/gallery.yaml` opens each gallery section, shoots it, dumps `maestro hierarchy` and runs `check-a11y.py`.

**Tests:**
1. (IT) `contentSizeScale` mapping per Decided question 28: L → 1.0, XXXL → 1.35, AX5 → 1.6.
2. (IT) `IosPlatform.formatDecimal(1.5, 1)` under `de_DE` → `"1,5"`.
3. `gate.sh`'s ATS check: the Release `Info.plist` has no `NSAppTransportSecurity`.
4. SIM `gallery` in light and dark: shots `gallery-buttons`, `gallery-forms`, `gallery-sheets`, `gallery-status`, and `check-a11y.py` passes.
5. Dynamic Type: `simctl ui <udid> content_size accessibility-extra-large`, re-shoot `gallery-forms`. Text is larger and nothing clips (look at it); record whether the mapping fallback was needed.
6. Keyboard: the gallery's bottom text field, focused → shot `gallery-keyboard`; the field is visible above the keyboard.
7. Theme: system light with the app pref Dark → shot shows dark (`#1A1A1A`) Compose and a dark status bar.

**Gates:** KMP; MAC (`gate.sh`); SIM (`gallery`); S3 for the gallery against the Android gallery shots and the redesign's component screenshots.

**Mutations:**
- MUST-RUN M-I1-1 (security boundary): add `NSAllowsArbitraryLoads` to the base `Info.plist`. Test 3 fails, because `gate.sh` is the only check that reads the built Release plist. The effect would be cleartext HTTP allowed to any server in the store build.
- Not run M-I1-2: the mapping returns 1.0 for XXXL; test 1 fails.

**Commit titles:** `feat(ios): SwiftUI host with Compose Multiplatform, iOS CI on w7, simulator harness`.

---

## Task K5: shell into common; the full app runs on iOS

**Files:** File map, row K5.

**Behaviour:**
- Pure move of `ui/shell/**`, `SettingsScreen` and `HomeViewModel` to `C/`.
- `AppGraph(config, stores, engine, platform)` builds `Apis` and the controllers (it replaces the parity wiring in `MainActivity`).
- `AppRoot(graph)` is the old `MainActivity` content: theme, version check, re-scope, login, shell.
- `MainActivity` becomes about 30 lines: `AppConfig`, `AndroidStores`, `AppGraph`, `setContent { AppRoot(graph) }`, and the OIDC intent forwarding to the Android `AuthBrowser`.
- `MainViewController` switches to `AppRoot(IosHost.graph)`.
- The events collection runs while `LocalLifecycleOwner` is at least `STARTED` (CMP's iOS lifecycle follows the scene).
- The re-scope, version-check and Nav tests (parity A3) move to `CT/ui/shell`.
- With no `R.string` user left in `androidMain`, K5 deletes `app/shared/src/androidMain/res/values*/strings_{web,app}.xml`, removes the generator's Android output, and `--check` checks the 8 Compose files only. `grep -rn "R\.string" app/shared/src` is empty.

**Flows** (Maestro, mirroring the parity Android classes step for step, minus what needs I2/I3):
- `shell` (login, the four tabs, theme switch);
- `today` (parity L1 E steps 1–6);
- `todos-notes` (L3 E);
- `plan-goals` (L4 E: the Language step checks the "Change in iOS Settings" row instead);
- `sharing` (L5 E with two accounts; the Report-issue step asserts that a Safari view opened);
- `account-admin` (L7 E steps 1, 3, 6: password with step-up, tokens, admin invite; 2FA and the export are I2/I3).

Each flow shoots the screens the parity lane named. The `shell` flow also terminates and relaunches the app after login and expects Today without a sign-in screen. That proves the real Keychain persists the session, which the iOS test binary cannot (K2-15). One flow verifies session expiry: delete the server session (`seed.sh expire-session`), trigger a session call, and expect the login screen in re-auth mode. That is the real-NSURLSession check behind Decided question 6.

**Tests:** the parity A3 tests 1–5, ported (`CT/ui/shell`).

**Gates:** KMP; MAC; SIM for all six flows in light and dark; AND-E for all seven classes; S3 for every parity screen name listed in L1, L3, L4, L5 and L7. The PR body gives one triptych per screen and mode, each looked at.

**Mutations:**
- MUST-RUN M-A3-1, re-run under the migration rule (mint before revoke, with the parity break).
- Not run M-K5-1: collect events regardless of lifecycle; the `CT` lifecycle test that asserts zero `events()` calls while `CREATED` fails.

**Commit titles:** `refactor(app): move the shell to commonMain (pure move)`, `feat(app): AppRoot shared by Android and iOS`, `test(ios): simulator flows for the shell and day-to-day features`.

---

## Task I2: iOS media — photo, AI consent, barcode, files, share

**Files:** File map, row I2.

**Behaviour:**
- `rememberPhotoPicker`:
  - `pickFromLibrary` presents `PHPickerViewController` (filter images, selection limit 1) from the top view controller and loads `public.jpeg`/`public.heic` data;
  - `takePhoto` presents `UIImagePickerController(sourceType = camera)`;
  - `canUseCamera` = `UIImagePickerController.isSourceTypeAvailable(camera)`;
  - in Debug builds with launch argument `-inject_photo_fixture 1`, both return `Debug/fixture-meal.jpg`. The guard is `kotlin.native.Platform.isDebugBinary && bundleId.endsWith(".debug")`.
- `encodeForEstimate`: decode to `UIImage`, scale the longest edge to `maxEdgePx` with `UIGraphicsImageRenderer` (scale 1), then `UIImageJPEGRepresentation(q = jpegQuality/100)`. The data URI is built from the RE-RENDERED bytes only.
- `BarcodeScannerView`: `UIKitView` with an `AVCaptureSession` and an `AVCaptureMetadataOutput` (types from `symbologies`; UpcA maps to EAN-13 plus normalisation); the session runs on a background queue; permission is requested on first use, and denial → `onUnavailable(PermissionDenied)`. No camera → `NoCamera`. In Debug with `-inject_barcode <digits>`, it emits `<digits>` once after 1 s.
- Files:
  - `rememberFileExporter` writes chunks to a temp file in `NSTemporaryDirectory()`, presents `UIDocumentPickerViewController(forExportingURLs:)`, and deletes the temp file afterwards whatever the result;
  - `rememberFileImporter` presents `UIDocumentPickerViewController(forOpeningContentTypes: [UTTypeJSON])` and reads with security-scoped access;
  - `rememberShareSheet` presents `UIActivityViewController`.
- **AI consent** (`C/ui/addfood/AiConsent.kt`, both platforms; Decided question 32).
  - Before the first `foods.estimate` per server, `AddFoodSheet`'s Photo view shows `StAlertDialog`. Copy in full (`strings_app.xml`, English):
    - `ai_consent_title` "Send this photo for an estimate?"
    - `ai_consent_body` "To estimate calories, your Schautrack server sends the photo to %1$s. That service may keep it under its own terms. Nothing is sent until you agree."
    - `ai_consent_provider_unknown` "an outside AI service"
    - `ai_consent_agree` "Agree and continue"
    - `ai_consent_decline` "Not now"
  - `%1$s` is the provider name from the AI settings payload when the user's own key is in use (OpenAI, Anthropic, Google, Ollama → "your Ollama server"), otherwise `ai_consent_provider_unknown`.
  - Agree stores `schautrack.aiConsent.<server host>` = `"1"` in `KeyValueStore`. Decline returns to Manual and sends nothing.

**Tests:**
1. (IT) Encode `IT` resource `gps.jpg` (a JPEG with an EXIF GPS block). `CGImageSourceCopyPropertiesAtIndex` on the output has no `kCGImagePropertyGPSDictionary` and no `kCGImagePropertyExifDictionary` maker data, and the longest edge is ≤ 1280.
2. (IT) `normalizeBarcode` via the iOS path: metadata type EAN-13 `0036000291452` with UpcA requested → `036000291452`.
3. (CT) Consent:
   - no stored consent → the estimate action opens the dialog and the fake records no `estimate`;
   - Decline → still none, and the view is Manual;
   - Agree → one `estimate` and the key is stored;
   - a second photo → no dialog;
   - a different server host → the dialog again.
4. SIM `addfood` (light and dark): Manual with an expression, Saved → Track, Photo with the fixture (consent dialog shot `addfood-consent`, then the estimate), Scan with `-inject_barcode 4006381333931`, and the camera button absent on the simulator. Shots: `addfood-manual`, `addfood-saved`, `addfood-photo`, `addfood-consent`, `settings-saved-foods`.
5. SIM `account-data`: export (shot of the document picker presented), dry-run import of a bundled export fixture, backup-code share sheet presented.
6. AND-E `AddFoodFlow`: the consent dialog appears once on Android too, and the parity steps pass.

**Gates:** KMP; MAC; SIM (`addfood`, `account-data`); AND-E (`AddFoodFlow`); S3 for the add-food screens.

**Mutations:**
- MUST-RUN M-I2-1 (privacy): build the data URI from the ORIGINAL bytes when they are already under `maxEdgePx`. Test 1 finds the GPS dictionary, because the fixture is 800 px, so only the re-render strips it, and nothing downstream strips it either: the server forwards the image to the AI provider as is.
- MUST-RUN M-I2-2 (privacy, money): call `foods.estimate` without checking the stored consent. Test 3's first case records an `estimate` and no dialog state. The dialog is the only gate before the photo leaves the device.
- Not run M-I2-3: drop EAN-8 from the metadata types; the SIM scan of an EAN-8 fixture times out.

**Live capture** (the camera and AVFoundation on a real device) cannot run on the simulator. The coordinator rules (below) whether a device check is wanted; this plan does not schedule one.

**Commit titles:** `feat(ios): photo picker, metadata-stripping encoder, AVFoundation barcode scanner, document export/import`, `feat(app): consent before sending a photo to an AI provider`.

---

## Task I3: iOS auth — passkeys, SSO via ASWebAuthenticationSession, Safari views

**Files:** File map, row I3, plus one call site in `C/ui/auth/` (K4b's private `code` helper → `parseOidcCallback`).

**Interfaces (common, written out because they are the security rules):**
```kotlin
// C/platform/OidcCallback.kt
/** Returns the code only for exactly "<expectedScheme>:/oidc-done?code=<b64url>" (one code, nothing else); else null. */
fun parseOidcCallback(url: String, expectedScheme: String): String?
// C/platform/WebAuthnJson.kt — the server's JSON (go-webauthn) <-> what ASAuthorization needs
data class PasskeyRequest(val rpId: String, val challenge: ByteArray, val allowCredentialIds: List<ByteArray>, val userVerification: String)
data class PasskeyCreation(val rpId: String, val challenge: ByteArray, val userId: ByteArray, val userName: String, val excludeCredentialIds: List<ByteArray>)
fun parseRequestOptions(json: String): PasskeyRequest      // accepts {"publicKey":{…}} and bare
fun parseCreationOptions(json: String): PasskeyCreation
fun assertionJson(credentialId: ByteArray, clientDataJson: ByteArray, authenticatorData: ByteArray, signature: ByteArray, userHandle: ByteArray?): String
fun attestationJson(credentialId: ByteArray, clientDataJson: ByteArray, attestationObject: ByteArray): String
// all byte fields base64url WITHOUT padding; "type":"public-key"; "id" == "rawId"
fun passkeyHostSupported(host: String): Boolean = host == "production.schautrack.com" || host == "staging.schautrack.com"
```
**Behaviour:**
- `rememberPasskeyClient(serverHost)`:
  - `isAvailable = passkeyHostSupported(serverHost)`;
  - `get` → `ASAuthorizationPlatformPublicKeyCredentialProvider(rpId).createCredentialAssertionRequestWithChallenge(…)`, with `allowedCredentials` set, performed by an `ASAuthorizationController` whose presentation anchor is the key window;
  - `create` → `createCredentialRegistrationRequestWithChallenge(…, name, userID)`;
  - user cancel → `PasskeyCancelled`; any other error → `PasskeyFailed(localizedDescription)`.
- `rememberAuthBrowser`: `ASWebAuthenticationSession(url, callbackURLScheme = scheme)` (the iOS 17.4 `callback: .customScheme` initializer when available), `prefersEphemeralWebBrowserSession = true`, and a presentation-context provider returning the key window. It returns the callback URL, or `null` on cancel.
- `openExternal` presents `SFSafariViewController` for http(s) URLs and calls `UIApplication.openURL` for `mailto:`.

**Tests:**
1. (CT) `parseOidcCallback`:
   - `to.schauer.schautrack:/oidc-done?code=abc_-` → `"abc_-"`;
   - `evil:/oidc-done?code=abc` → null;
   - `to.schauer.schautrack:/other?code=abc` → null;
   - `…?code=a&code=b` → null;
   - `…?error=access_denied` → null.
2. (CT) The `go-webauthn` request fixture (captured from the staging begin endpoint and committed under `CT/resources/`) parses to the expected rpId, challenge bytes and allowed ids; `assertionJson` for fixed bytes equals a golden string with unpadded base64url (`-_`, no `=`).
3. (CT) `passkeyHostSupported("tracker.example.org")` = false.
4. SIM `auth` against staging (P3): password and TOTP login; SSO login through the web-auth sheet if staging has an OIDC provider (else skip with a note); a passkey register then login on the simulator (enrol simulated biometrics with `simctl` Face ID enrolment, then a Maestro `pressKey`/system prompt accept). If the simulator refuses passkeys outright, the lane records the exact error under "Deviations" and the coordinator rules. Shots: `login`, `register`, `verify-email`, `forgot`, `login-sso-sheet`, `passkey-prompt`.
5. SIM `account-security`: enable 2FA (the secret read from the screen through the test TOTP helper in `seed.sh`), disable it, add and delete a passkey, SSO link if available, and open the privacy page (Safari view shot). Shots: `account-security`, `account-tokens`.

**Gates:** KMP; MAC; SIM (`auth`, `account-security`); AND-E (`AuthFlow`, `AccountAdminFlow`: the shared `parseOidcCallback` now runs on Android too); S3 for the auth and account screens.

**Mutations:**
- MUST-RUN M-I3-1 (security): `parseOidcCallback` ignores the scheme. Test 1's `evil:` case returns `"abc"`. `ASWebAuthenticationSession` only filters by scheme when it is the one opening the URL; the parser is the app's own check, and on Android it is the only one.
- MUST-RUN, re-run M-L6-1 (verifier single use) on the iOS simulator test run as well, because the iOS `AuthBrowser` is a new path into the same ViewModel.
- Not run M-I3-2: padded base64 in `assertionJson`; test 2's golden fails.
- Not run M-I3-3: `passkeyHostSupported` returns true; test 3 fails (the OS would refuse anyway).

**Commit titles:** `feat(ios): passkeys with ASAuthorization, SSO with ASWebAuthenticationSession, Safari views`.

---

## Task R: signing, TestFlight, privacy manifest, App Store listing

**Files:** File map, row R.

**Behaviour:**
- **`ios-release.yml`** (`workflow_dispatch`, input `version` matching `^[0-9]+\.[0-9]+\.[0-9]+$`, `main` or `ios-app` only, runs on `schautrack-mac` under the Apple lock). It is taldro's `ipa.yml` with four differences:
  - the bundle id is `to.schauer.schautrack` and the profile `schautrack App Store`;
  - the build number follows Decided question 31;
  - the signing keychain cleanup removes the profile by its UUID file name, `~/Library/{MobileDevice,Developer/Xcode/UserData}/Provisioning Profiles/<uuid>.mobileprovision`. taldro's cleanup deleted a file name it never wrote, so it left profiles behind;
  - before the archive it runs `check-privacy-manifest.sh` on the built app.

  Upload with `xcrun altool --upload-app` using the API key file written under `~/private_keys` and removed in a `trap`. If altool refuses, fall back to `ExportOptions.plist` `destination = upload` with `-authenticationKeyPath`.
- **`PrivacyInfo.xcprivacy`:**
  - `NSPrivacyTracking` false, and no tracking domains.
  - Collected types, all linked, not used for tracking, purpose App Functionality:
    - `EmailAddress`;
    - `UserID`;
    - `Health` (calorie and macro entries, weight, body fat);
    - `PhotosorVideos` (the photo estimate);
    - `OtherUserContent` (notes, todos, saved-food names).
  - Accessed APIs: `UserDefaults` CA92.1 and `FileTimestamp` C617.1, plus any further required-reason category that the check script finds.
- **`check-privacy-manifest.sh <App.app>`** runs `nm -u` on the binary and maps the required-reason symbols:
  - `NSUserDefaults` → UserDefaults;
  - `stat`/`fstat`/`lstat`/`getattrlist` → FileTimestamp;
  - `mach_absolute_time`/`systemUptime` → SystemBootTime;
  - `statfs`/`volumeAvailableCapacity…` → DiskSpace;
  - `activeInputModes` → ActiveKeyboards.

  It exits 1 when a category is used but missing from the manifest.
- **Icon** (monochrome): `AppIcon.appiconset` holds three 1024² PNGs:
  - default: the parity launcher mark (`app/androidApp/src/main/res/drawable/ic_launcher_foreground.xml`, rendered with `rsvg-convert` on w0) in black on white, no alpha;
  - dark: white on transparent, which iOS composes on its dark backdrop;
  - tinted: a grayscale mark.
- **Store listing** (`app/iosApp/fastlane/`, used with `fastlane deliver` on w7 through the API key):
  - `metadata/en-US/{name,subtitle,description,keywords,privacy_url,support_url,release_notes}.txt`, adapted from `app/androidApp/fastlane/metadata/android/en-US/`;
  - privacy URL `https://production.schautrack.com/privacy`;
  - `screenshots/en-US/` holds 5 PNGs at 6.9" (1320×2868, iPhone 17 Pro Max simulator, light): Today, Add food, Plan, Settings, Account. They are taken with `run-e2e.sh --device "iPhone 17 Pro Max"` against staging with the parity-e2e account seeded to look real (no personal data);
  - age rating answers in `rating_config.json` (no objectionable content, no unrestricted web access, medical/treatment info "none");
  - review information: the demo account (P5) and notes.
- **`docs/ios/app-review.md`** holds the review notes, which R also puts into `fastlane/metadata/review_information/notes.txt`:
  - the app is invite-only;
  - the demo account signs in to the preset production server with the given credentials;
  - SSO, if shown, is the operator's own identity provider (Decided question 33);
  - account deletion is in Account → Danger zone;
  - photos go to an AI provider only after the in-app consent;
  - no tracking, no ads.

**Tests:**
1. `check-privacy-manifest.sh` on the I1-built Release app exits 0.
2. The same with the UserDefaults entry deleted from a temp copy of the manifest exits 1 and names `NSPrivacyAccessedAPICategoryUserDefaults`.
3. `ios-release.yml` dispatched for the version the coordinator names produces a build that App Store Connect lists (via the API: `GET /v1/builds?filter[app]=…`) as `VALID` with export compliance not pending (`ITSAppUsesNonExemptEncryption` = false).
4. After the run, on w7: `security list-keychains -d user` has no `schautrack-signing` keychain, and no profile with the new UUID is left in either profile directory.
5. The store screenshots: open each one and check that it is 1320×2868, light, and has no simulator status-bar oddities (9:41 override).

**Gates:** MAC; the release dispatch (test 3); the fastlane `deliver --verify_only` equivalent (`deliver` with `--skip_binary_upload --submit_for_review false`, then review the uploaded metadata through the API).

**Mutations:**
- Not run M-R-1: the deletion in test 2 is itself the mutation of the manifest rule.
- There is no MUST-RUN: no money, data, privacy-flow or security code changes here. The privacy manifest is a declaration, and its check is test 2.

**Coordinator gate:** the R lane does NOT submit for review. It reports "TestFlight build N processed; metadata uploaded; ready to submit", and submission is the coordinator's call.

**Commit titles:** `ci(ios): signed release and TestFlight upload`, `feat(ios): privacy manifest, monochrome icon, App Store listing and review notes`.

---

## Task F: whole gate, docs, PR `ios-app` → `main`

**Steps:**
- [ ] 1. **Coverage table.** For each Parity-matrix row 1–55, name the iOS flow and step that exercises it, and the Android class. A row without an iOS flow step stops F.
- [ ] 2. **Docs.**
  - `app/CLAUDE.md`: the module layout, the seam rule ("no Android or iOS API in `commonMain`; add a seam in `platform/` or `data/sys/`"), the gates, w7.
  - `app/README.md`: building iOS.
  - Root `CLAUDE.md`: one paragraph on iOS.
  - `docs/ios/README.md`: an index of `docs/ios/*`.
- [ ] 3. **Whole gate:**
  - KMP at the `ios-app` tip;
  - MAC;
  - SIM for ALL flows (`gallery shell today addfood todos-notes plan-goals sharing auth account-security account-data account-admin`) in light and dark, against staging;
  - AND-E for all seven parity classes in one emulator run;
  - S3 for every screen in both modes, as one contact sheet per tab (`magick montage`), each looked at;
  - Dynamic Type spot check (AX1) on Today and Add food.
- [ ] 4. **Mutation recap.** List every MUST-RUN from K2–I3 with its PR and red-output link. None is re-run.
- [ ] 5. **Adversary pass** on the iOS session handling: Keychain, cookie jar, the OIDC callback, passkey JSON, the clipboard and the injection seams being dead in Release. The adversary checks the last point on the Release `.app` with `strings`/`nm` for `inject_` and finds the guard.
- [ ] 6. **Binary size.** Record the App Store "estimated download size" for the TestFlight build, from App Store Connect's build details or the App Thinning report from `xcodebuild -exportArchive` with `thinning = <thin-for-all-variants>`. Expect roughly 25–40 MB. More than 60 MB is a finding for the coordinator.
- [ ] 7. **PR `ios-app` → `main`** (the coordinator merges it with `gh pr merge --merge`, never `--squash`: a squash would collapse every pure-move commit and void Decided question 3's history argument). Checklist:
  - [ ] `gh pr diff --name-only` contains only `app/**`, `.github/workflows/{app-ci,android-release,ios,ios-release,build}.yml`, `.gitignore`, `CLAUDE.md`, `README.md`, `CONTRIBUTING.md`, `docs/ios/**`, and this plan;
  - [ ] no `android/` path remains (`git ls-tree -r --name-only HEAD | grep -c '^android/'` = 0);
  - [ ] `grep -rn "import java\.\|import android\.\|import platform\." app/shared/src/commonMain` is empty;
  - [ ] the Android `applicationId`s, flavours, signing and versionCode scheme are unchanged;
  - [ ] the TestFlight build from R is processed;
  - [ ] the IzzyOnDroid path note is in the PR body for the coordinator.

**Commit:** `docs(app): Kotlin Multiplatform layout, seams and iOS build`.

---

## Risks and open decisions (each with the recommendation taken)

1. **Compose Multiplatform on iOS maturity.** CMP iOS is stable (since 1.8). The weak spots are text input, sheets with the keyboard, and scroll physics that do not feel native.
   - Recommendation: accept it. Insets and keyboard follow Decided question 27, and I1 has the keyboard and Dynamic Type checks.
   - Every iOS-only workaround goes into `iosMain` behind a seam and never into a feature composable.
   - If a specific component is unusable on iOS (most likely `ModalBottomSheet` with the keyboard), `StSheet` alone switches to a full-height custom sheet on iOS through `expect val sheetStyle`. That is the one allowed visual difference, and only after I1 shows the defect in a screenshot.
2. **Binary size.** Skia plus the Kotlin/Native runtime adds about 20–30 MB to the download.
   - Recommendation: accept it. Measure it in F.
   - Do not strip Compose resources or fonts: Noto Sans is one family.
3. **Text input and IME.** Known CMP iOS gaps: marked-text composition for CJK input, some autocorrect and selection-menu behaviours, and the phone keypad for the amount field (it has no `/`, the same as the web's `inputmode="tel"` on iOS Safari).
   - Recommendation: keep `KeyboardType.Phone` for parity with the web and Android. The 8 supported locales are all Latin script, so CJK composition is out of scope.
   - The SIM flows type into every text field once.
4. **Keeping Android-only UI anywhere.** Recommendation: no. Decided question 23 lists the platform rows.
   - Material3's Android-specific look is already gone, because the parity design system is custom.
   - A per-platform UI fork would double every later feature, which is what the owner chose CMP to avoid.
5. **Passkeys on the simulator** may refuse without an iCloud-signed-in simulator. Recommendation: try first, as I3 test 4 does. If it refuses, the coordinator rules between a TestFlight device check by an agent-driven device (not available today) and accepting passkeys as "built, unit-tested, server-verified with a recorded assertion fixture".
6. **Live camera capture and barcode on a real device** are not agent-verifiable on a simulator. Recommendation: rely on the injection seams and the encoder and normalisation tests. The coordinator rules whether to add a device check (see below).
7. **Staging availability (P2).** CLAUDE.md on `main` says hosted staging was shut down. Recommendation: E-local is the fallback, and staging is required only for P3 (associated domains need a public HTTPS host).
8. **ARC memory.** Decided question 34 covers it with a measurement and a ready k8s change.
9. **w7 contention.** w7 is the owner's machine, which runs three runners and agent sessions. Recommendation: one lock for all Apple work (Global Constraints). The taldro runner on w7 can be stopped, since taldro is archived; that is a coordinator call, and INF does not touch it.
10. **The App Review outcome for an invite-only app.** Recommendation: the demo account, the prefilled production server and explicit notes (R). Account deletion is native (L7). If Review asks for open sign-up, that is the owner's call.

## Coordinator must rule (collected)

- Whether PR #722 merges to `main` before or after `ios-app` (P0/P1 assume `parity-app`, the brief's name).
- P2: is staging up, and which server version?
- P3: is `PASSKEYS_RP_ID` the host or the apex on staging and production?
- P4: the owner creates the App Store Connect app record (it cannot be done with an API key).
- P5: the production invite for the App Review account.
- The IzzyOnDroid recipe `subdir` change after K1.
- Whether production's OIDC issuer is a consumer social login (Decided question 33).
- Submission for App Review after R.
- Whether a real-device check of camera, barcode and passkeys is wanted. This plan schedules none, because the owner forbids hand checks.
- Stopping taldro's runner on w7, and the k8s budget PR if INF's measurement needs it.
