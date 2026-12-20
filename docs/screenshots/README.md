# Screenshots

Every picture of the app in this repository, on schautrack.com and on Google
Play is generated from a seeded demo account (`scripts/demo-seed.ts`: fictional
meals, weights, todos and a linked friend "Alex"), in **dark mode only**, on one
flat stage colour (`scripts/frame-style.ts`, the icon's purple; no gradients,
glows or shadows).

| What | Where | Made by |
| --- | --- | --- |
| Web captures, README hero, link preview | `docs/screenshots/*.png` (`hero.png`, `og.png`; `dashboard.png` stays for outside links) | `scripts/screenshots.ts` |
| Android captures (1080x2400, not committed) | any folder | `scripts/android-shots.sh` + `StoreShotsFlow` (skipped unless `-e storeShots true`, which the script passes) |
| Google Play / F-Droid phone screenshots, feature graphic | `app/fastlane/metadata/android/en-US/images/` (`phoneScreenshots/1..6.png`, `featureGraphic.png`), copies in `app/assets/` | `scripts/store-frames.ts` |
| schautrack.com images | the `gh-pages` branch: `shots/`, `og.png` | `scripts/site-shots.sh` |

## Regenerate

The week strip fills best when "today" is late in the week. The seed picks
the week start that fits, and `DEMO_TZ` (default `Europe/Berlin`) moves "today"
across midnight; the current set was seeded with `DEMO_TZ=America/New_York` on
a Sunday.

```sh
# 1. Web: test stack on :3001, seed, capture (Playwright).
npm run screenshots

# 2. Android: debug app + test APK (build both together, so they share a
#    signing key), a booted emulator (Pixel 6 profile, API 36), then capture.
(cd app && ./gradlew :androidApp:assembleStagingDebug :androidApp:assembleStagingDebugAndroidTest)
sh scripts/android-shots.sh /tmp/android-shots http://10.0.2.2:3001

# 3. Frame them for Google Play.
npx tsx scripts/store-frames.ts /tmp/android-shots

# 4. Website set, written into a gh-pages checkout (ImageMagick 7 with AVIF/WebP).
git worktree add ../schautrack-gh-pages origin/gh-pages
sh scripts/site-shots.sh ../schautrack-gh-pages /tmp/android-shots
```

On NixOS, Playwright's browsers and the Android emulator do not run on the
host: run steps 1 and 3 in `mcr.microsoft.com/playwright:v<version>-noble` with
the repository mounted, and the emulator in the same image with `/dev/kvm`
passed through and the SDK mounted.

## Upload to Google Play

Nothing uploads listing images automatically: `android-release.yml` publishes
only the app bundle. To replace the listing images, either upload
`phoneScreenshots/1..6.png` and `featureGraphic.png` by hand in Play Console
(Grow users > Store presence > Main store listing > Phone screenshots, Feature
graphic; delete the old ones first). That is the tested route. fastlane
`supply` with the Play service account should do the same, but this command
has not been run against the listing yet:

```sh
fastlane supply --package_name to.schauer.schautrack \
  --json_key service-account.json \
  --metadata_path app/fastlane/metadata/android \
  --skip_upload_apk --skip_upload_aab --skip_upload_changelogs \
  --skip_upload_metadata
```

For each image type it finds locally, supply clears what the listing has and
uploads the local files, which also removes the blank tiles. Leave out
`--skip_upload_metadata` only if the listing text in `en-US/*.txt` should be
pushed too.
