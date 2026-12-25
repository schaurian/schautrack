# F-Droid (f-droid.org main repository)

F-Droid builds the app from source at an `android-v*` tag and signs it with its own key (or
with ours, if the build is reproducible; see below). This page lists what the repository does
for that build. Nothing here submits anything: the submission is a "New App" merge request to
`gitlab.com/fdroid/fdroiddata`, made by hand.

## Version: `app/version.properties`

F-Droid reads `versionName` and `versionCode` from the files at the tagged commit; it sets no
environment variables. So the version is committed:

- `app/version.properties` holds both. `androidApp/build.gradle.kts` reads it;
  `VERSION_NAME`/`VERSION_CODE` env vars still override it (only `android-staging.yml` sets
  them, for the separate staging package).
- **versionCode** = `1810000000 + major*1000000 + minor*1000 + patch` (0.10.0 is 1810010000).
  It is derived from the name, so every machine computes the same code, and it grows with
  semver. The old scheme was time-based (`1.8e9 + (now - 2025-07-01)/10s`); its last release,
  0.9.1, is 1804663047 on Play production, and every new code is above that. Play's ceiling,
  2100000000, is reached at major 290. Minor and patch must stay below 1000.
- **Releasing** never writes to `main`:
  1. `python3 app/scripts/release_version.py bump` writes the next version (semver from
     `bump-version.sh`) and a draft `fastlane/metadata/android/en-US/changelogs/<versionCode>.txt`.
     Edit the changelog (at most 500 characters), open a PR, merge it.
  2. Dispatch `android-release.yml`. It runs `release_version.py check --release`, which
     refuses a version that still names the last release, an existing tag, a code that is not
     above the last release's (read from `version.properties` at that tag, or 1804663047 for
     tags older than the file), and a missing or oversized changelog. The tag it creates
     points at the merged bump commit, so the tag carries its own version.
- `app-ci.yml` runs `release_version.py check` on every app change: the file is either the
  last release unchanged or a valid bump above it. It needs full history with tags and fails
  when no `android-v*` tag is reachable.
- Play's release notes still come from `androidApp/src/main/play/release-notes/en-US/default.txt`
  (Gradle Play Publisher); the fastlane changelog is what F-Droid shows. Two files, by design
  of the two tools.

Suggested fdroiddata fields (unverified against fdroiddata CI):
`subdir: app/androidApp`, `gradle: [prod]`, `UpdateCheckMode: Tags ^android-v.*$`,
`UpdateCheckData: app/version.properties|versionCode=(\d+)|.|versionName=(.+)`,
`AutoUpdateMode: Version`, plus the `output:` line below.

## No Dependency Info block

AGP normally adds Google's encrypted dependency list to the APK Signing Block (ID
`0x504B4453`) and to the AAB (`BUNDLE-METADATA/com.android.tools.build.libraries/dependencies.pb`).
F-Droid rejects the APK block, and Play does not require it (it only feeds the Console's SDK
insights). `androidApp/build.gradle.kts` turns both off with `dependenciesInfo`.
`scripts/check_dependency_info.py` checks the built APK and AAB in the release run, before the
Play upload; `zipinfo` cannot see the APK block because it is not a zip entry.

Debug builds never carry the block, so `app-ci.yml` (which builds debug only) cannot catch a
regression; the release run does.

## Reproducible builds

Measured 2026-12-25 on w0 (JDK 21, build-tools 37, `--no-build-cache`, no env): two clean
clones of the same commit in different directories, `:androidApp:assembleProdRelease
:androidApp:bundleProdRelease`. The APK and the AAB were **byte-identical** (same SHA-256,
signed with the same local debug key):

- zip entry timestamps are AGP's fixed 1981-01-01, no build time anywhere;
- `assets/dexopt/baseline.prof` and `baseline.profm` were identical in both builds;
- `META-INF/version-control-info.textproto` holds only `generate_error_reason:
  NO_SUPPORTED_VCS_FOUND`: the Gradle root is `app/`, not the git root, so AGP records no
  commit. That is the same in every build, F-Droid's included.

Not verified, and needed before setting `Binaries:` / `AllowedAPKSigningKeys:` in fdroiddata:

- a comparison against F-Droid's own build, with their JDK and build-tools.
  `android-release.yml` now builds with JDK 21, like `app-ci.yml` and the measurement above;
  that is an alignment, not a measured fix (no JDK 17 vs 21 difference was tested), and
  F-Droid's build-server JDK is unverified;
- how fdroidserver handles this build file: a build without the upload-key env vars falls
  back to **debug signing** (`signingConfigs.release` → `initWith(debug)`), so a no-env build is
  signed, and the prod release APK is renamed to `schautrack-<versionName>.apk` in a `doLast`.
  fdroidserver strips signing configs (`remove_signing_keys`) and looks for the APK itself;
  the recipe probably needs an `output:` line such as
  `output: build/outputs/apk/prod/release/schautrack-$$VERSION$$.apk` (with `subdir:
  app/androidApp`), and possibly a CI-only check that drops the debug fallback;
- whether the KMP build (Kotlin/Native toolchain for the iOS targets) works offline on
  F-Droid's build server;
- whether fdroidserver finds the fastlane metadata at `app/fastlane` when the subdir is
  `app/androidApp` (it may need a copy or symlink at `app/androidApp/fastlane`).
