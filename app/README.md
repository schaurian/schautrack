> [!NOTE]
> The Android and iOS app lives in the [Schautrack monorepo](https://github.com/schaurian/schautrack) under `app/` (Kotlin Multiplatform, Compose Multiplatform).
> It used to be the separate `schaurian/schautrack-android` repository, whose full history was imported here.
> See the [root README](../README.md) for the project's status.

<p align="center">
  <img src="assets/app-icon.png" alt="Schautrack" width="120" height="120">
</p>

<h1 align="center">Schautrack Android</h1>

<p align="center">
  The Android app for <a href="https://schautrack.com">Schautrack</a> - a self-hostable, open-source, AI-powered calorie tracker for you and your friends.
</p>

<p align="center">
  <a href="https://play.google.com/store/apps/details?id=to.schauer.schautrack"><img src="https://play.google.com/intl/en_us/badges/static/images/badges/en_badge_web_generic.png" alt="Get it on Google Play" height="80"></a>
</p>

> **Want to test?** The app is currently in closed testing. Write "hi" with your Google Play email to [getschautrackapp@schauer.to](mailto:getschautrackapp@schauer.to) and I'll add you and send you the link. I really appreciate early testers - this will change to open access once we have enough users!

## About

The native Android app for Schautrack, written in Kotlin with Jetpack Compose. Everything you can do in the web app works here too: the day view with the timeline and friends' days, adding food by amount sums, AI photo, barcode or saved foods, todos and notes, the plan with its chart, all settings, sharing, sign-in with passkeys (Android 14+) or SSO, account security, API tokens, export and import, and admin. It uses the same design and wording as the web, in 8 languages, with a dark-grey dark mode that you can switch to black or graphite.

By default, the app connects to the hosted instance, but you can change the server URL on the login screen to use your own self-hosted instance (server 2.9.2 or later). Release builds only talk HTTPS; plain `http://` is allowed in debug builds for LAN testing.

## Screenshots

<p align="center">
  <img src="assets/screenshot-1.png" width="200" alt="Your whole day at a glance: the Today screen with the calorie ring and five macro bars">
  <img src="assets/screenshot-2.png" width="200" alt="Log food in seconds: the Add food sheet with barcode, photo and saved foods">
  <img src="assets/screenshot-3.png" width="200" alt="Keep each other on track: this week's rings for you and a friend">
</p>

## Building

From the repository root (`app/` is the Gradle root):

```bash
cd app
./gradlew :androidApp:assembleProdDebug
./gradlew :androidApp:testProdDebugUnitTest :shared:testAndroidHostTest   # unit tests (JDK 21 for Robolectric)
./gradlew :shared:iosSimulatorArm64Test   # shared tests on iOS (macOS)
cd ..
app/iosApp/build.sh --simulator           # the iOS app (macOS, Xcode, xcodegen)
app/iosApp/sim.sh --no-build              # install and launch it on the schautrack-ios simulator
python3 scripts/gen_strings.py    # regenerate strings_web.xml after refreshing app/src/main/strings-source
```

End-to-end flows live in `app/src/androidTest/.../e2e/` (one class per area: `ShellFlow`, `TodayFlow`,
`AddFoodFlow`, `TodosNotesFlow`, `PlanGoalsFlow`, `SharingFlow`, `AuthFlow`, `AccountAdminFlow`,
`IntegrationFlow`, `SsoFlow`, `AccountDataFlow`).
They run against a real server (`-e server`, `-e email`, `-e password`, plus per-class arguments
documented in each class) with `connectedStagingDebugAndroidTest`.

`SsoFlow` needs an OpenID provider: run the stub `go run ./cmd/mock-oidc` (e2e only; it approves
every sign-in as the identity set through `POST /control/identity`) where both the server and the
emulator reach it at the same URL, e.g. in the server container's network namespace on
`localhost:9400` with `adb reverse tcp:9400 tcp:9400`, and start the server with
`OIDC_ISSUER=http://localhost:9400`, `OIDC_CLIENT_ID=schautrack-e2e`, any `OIDC_CLIENT_SECRET`.
Passkey sign-in has no e2e: the emulator has no passkey provider without a Google account.

CI runs `assembleProdDebug lintProdDebug testProdDebugUnitTest` in
[`.github/workflows/android-ci.yml`](../.github/workflows/android-ci.yml) on
every change under `app/`. Play releases go through
[`.github/workflows/android-release.yml`](../.github/workflows/android-release.yml)
(manual dispatch; tags are `android-vX.Y.Z`).

## Contributing

See [CONTRIBUTING.md](../CONTRIBUTING.md) for guidelines.

## License

AGPL-3.0 - See [LICENSE](../LICENSE) for details.
