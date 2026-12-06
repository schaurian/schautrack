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

- `android/app/build.gradle` - SDK versions and dependencies
- `android/app/src/main/java/to/schauer/schautrack/MainActivity.kt` - Main app code
- `android/fastlane/metadata/android/` - store / F-Droid listing metadata
- `android/scripts/` - `bump-version.sh` and `generate-changelog.sh`, used by the release workflow
- `.github/workflows/android-ci.yml`, `.github/workflows/android-release.yml` - Android CI/CD

## CI/CD

- `android-ci.yml` runs `assembleProdDebug lintProdDebug testProdDebugUnitTest` (working directory `android/`) on pushes and pull requests that touch `android/**`; keep lint error-clean so it stays green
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
