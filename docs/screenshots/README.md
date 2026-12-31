# Screenshots

Every picture of the app in this repository, on schautrack.com and on Google
Play is generated from a seeded demo account (`scripts/demo-seed.ts`: fictional
meals, weights, todos and a linked friend "Alex"), in **dark mode only**, on one
flat stage colour (`scripts/frame-style.ts`, the icon's purple; no gradients,
glows or shadows).

| What | Where | Made by |
| --- | --- | --- |
| Web captures, README hero, link preview | `docs/screenshots/*.png` (`hero.png`, `og.png`; `dashboard.png` stays for outside links) | `scripts/screenshots.ts` |
| Android captures (1080x2400, or 1080x2340 on w0; not committed) | any folder | `scripts/android-shots.sh` + `StoreShotsFlow` (skipped unless `-e storeShots true`, which the script passes) |
| Google Play / F-Droid phone screenshots, feature graphic | `app/fastlane/metadata/android/en-US/images/` (`phoneScreenshots/1..7.png`, `featureGraphic.png`), copies in `app/assets/` | `scripts/store-frames.ts` |
| schautrack.com images | the `gh-pages` branch: `shots/`, `og.png` | `scripts/site-shots.sh` |

## Regenerate

The week strip (web Timeline, Android "This week") is captured one week
back: both capture flows press "Previous week" and wait until both rows count
seven logged days, because this week only holds the days up to today and is
mostly empty early in the week. The seed fills six weeks for the demo account
and three for Alex, so last week is always full. `DEMO_TZ` (default
`Europe/Berlin`) sets the demo accounts' timezone; use one where it is not
yet near midnight, or "today" can roll over mid-run and come out empty.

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

## Regenerate on w0

Every release refreshes the pictures (root `CLAUDE.md`, Deployment). The
laptop runs NixOS, so the whole run happens on w0: its Docker, the Playwright
image and the `schautrack` emulator (app/CLAUDE.md, "Emulator on w0"). This
is how the v2.11.0 set was made (it ran as separate ssh calls; one script is
shown here); `w0` is the retrying ssh function
from app/CLAUDE.md.

```sh
SHA=$(git rev-parse origin/main)   # the released commit
PW=v$(node -p "require('./package-lock.json').packages['node_modules/@playwright/test'].version")-noble
w0 "set -e; mkdir -p ~/pics && cd ~/pics
  [ -d repo ] || git clone -q https://github.com/schaurian/schautrack repo
  git -C repo fetch -q origin && git -C repo checkout -q --detach $SHA
  [ -d site ] || git clone -q --branch gh-pages --single-branch https://github.com/schaurian/schautrack site
  # taldro's mailpit holds :8025 on w0; the stack needs only :3001.
  printf 'services:\n  mailpit:\n    ports: !reset []\n' > override.yml
  cd repo
  export COMPOSE_PROJECT_NAME=schautrack-pics ANDROID_HOME=\$HOME/Android/Sdk
  docker compose -f compose.test.yml -f ../override.yml up -d --build --wait
  PWRUN='docker run --rm --network host --user 1000:1000 --group-add 115 -e HOME=/tmp
    -e COMPOSE_PROJECT_NAME=schautrack-pics -v /var/run/docker.sock:/var/run/docker.sock
    -v /usr/bin/docker:/usr/bin/docker:ro -v \$PWD:/work -v \$HOME/pics/droid:/droid -w /work
    mcr.microsoft.com/playwright:$PW'
  mkdir -p ../droid
  \$PWRUN sh -c 'npm ci --ignore-scripts --no-audit --no-fund >/dev/null && npx tsx scripts/demo-seed.ts && npx tsx scripts/screenshots.ts'
  (cd app && ./gradlew --no-daemon -q :androidApp:assembleStagingDebug :androidApp:assembleStagingDebugAndroidTest)
  ~/bin/schautrack-emu up
  # android-shots.sh calls plain adb: pin it to the schautrack emulator.
  ANDROID_SERIAL=emulator-5584 PATH=\$ANDROID_HOME/platform-tools:\$PATH sh scripts/android-shots.sh ../droid http://10.0.2.2:3001
  \$ANDROID_HOME/platform-tools/adb -s emulator-5584 uninstall to.schauer.schautrack.staging.debug.test
  \$ANDROID_HOME/platform-tools/adb -s emulator-5584 uninstall to.schauer.schautrack.staging.debug
  ~/bin/schautrack-emu down --discard
  \$PWRUN npx tsx scripts/store-frames.ts /droid
  sh scripts/site-shots.sh ../site ../droid"
```

Then copy the changed files back **by name** (`docs/screenshots/*.png`,
`app/assets/screenshot-1..3.png`, `app/fastlane/.../featureGraphic.png` and
`phoneScreenshots/1..7.png`; `site/shots/*` and `site/og.png` for the
gh-pages PR), look at every one, and tear down with
`COMPOSE_PROJECT_NAME=schautrack-pics docker compose -f compose.test.yml down -v`.

**Without w0** (the v2.11.3 set was made this way, on the NixOS laptop): run
the emulator in the Playwright image with `--network host --device /dev/kvm`,
the SDK mounted at its host path, a scratch `ANDROID_AVD_HOME` holding a copy
of a Pixel 6 AVD set to `hw.lcd.height = 2340`, and **both**
`~/.android/adbkey` and `adbkey.pub` mounted into the container's
`$HOME/.android` (with only the public key, or none, the device stays
`unauthorized`). Before capturing, run
`adb -s emulator-5584 shell cmd overlay enable-exclusive --category com.android.internal.emulation.pixel_7a`:
the bare `google_apis_playstore` image has a 24dp status bar, which moves every
frame up and leaves a clipped card above the week strip and the plan chart; the
`pixel_7a` overlay matches w0's inset. Use the host's adb (the one that runs the
5037 server) and export `ANDROID_SERIAL=emulator-5584` for `android-shots.sh`:
a phone on wireless adb is often attached too. Gradle runs in the same image
with the host JDK (`-v /nix:/nix:ro`, `JAVA_HOME` set to the Temurin store
path), since AGP's aapt2 does not run on NixOS either.

The `schautrack` AVD is 1080x2340, not the Pixel 6's 1080x2400; the Play
frames scale to width and `site-shots.sh` picks the crop by height, so both
work. On gh-pages, the Android `<img>`s are then 540x1085.

**The weekday no longer matters** for the week strip: both flows capture
last week (see Regenerate). The server's "today" is still the real date, so
re-seed right before capturing, never across midnight in `DEMO_TZ`.

## Upload to Google Play

Nothing uploads listing images automatically: `android-release.yml` publishes
only the app bundle. To replace the listing images, either upload
`phoneScreenshots/1..7.png` and `featureGraphic.png` by hand in Play Console
(Grow users > Store presence > Main store listing > Phone screenshots, Feature
graphic; delete the old ones first), or through the Play Developer API in one edit (`edits.listings` image `deleteall` + upload, `validate`, `commit`, with the Play service account; used for the v2.12.0 and v2.13.0 sets, hashes read back afterwards). Those are the tested routes. fastlane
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
