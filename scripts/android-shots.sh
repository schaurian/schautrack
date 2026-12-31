#!/bin/sh
# Capture the Android app's store/website screenshots on an emulator.
#
#   scripts/android-shots.sh <out dir> [server]
#
# Prerequisites (see docs/screenshots/README.md):
#   - a server with the demo account: `npm run screenshots` (or the stack plus
#     `npm run screenshots:seed`); default server http://10.0.2.2:3001, which is
#     the host's :3001 as the emulator sees it
#   - the debug app and test APKs:
#       (cd app && ./gradlew :androidApp:assembleStagingDebug :androidApp:assembleStagingDebugAndroidTest)
#   - a booted emulator (Pixel 6 profile, 1080x2400, API 36) visible to `adb`
#
# Runs only StoreShotsFlow, which signs in as the demo account in the dark
# theme and writes dark-store-*.png; they are pulled into <out dir>. The
# SystemUI demo mode pins the status bar (09:00, full battery and wifi, no
# mobile, satellite or notification icons) so no capture shows the time or state of the run.
set -eu

OUT=${1:?out dir}
SERVER=${2:-http://10.0.2.2:3001}
APK=app/androidApp/build/outputs/apk
mkdir -p "$OUT"

adb wait-for-device
# A fresh install each run: debug keys differ between machines, and an
# update signed with another key is refused.
adb uninstall to.schauer.schautrack.staging.debug.test >/dev/null 2>&1 || true
adb uninstall to.schauer.schautrack.staging.debug >/dev/null 2>&1 || true
adb install -r -t "$APK/staging/debug/"*.apk
adb install -r -t "$APK/androidTest/staging/debug/"*.apk

demo() { adb shell am broadcast -a com.android.systemui.demo -e command "$@" >/dev/null; }
# Put the device back however the run ends.
anim_keys="window_animation_scale transition_animation_scale animator_duration_scale"
restore() {
  demo exit || true
  for k in $anim_keys; do adb shell settings put global $k 1 || true; done
}
trap restore EXIT

adb shell settings put global sysui_demo_allowed 1
demo enter
demo clock -e hhmm 0900
demo battery -e level 100 -e plugged false
demo network -e wifi show -e level 4 -e fully true
for icon in mobile airplane satellite; do demo network -e $icon hide; done
demo notifications -e visible false
# Animations off: a capture never lands mid-transition.
for k in $anim_keys; do adb shell settings put global $k 0; done

adb shell rm -rf /sdcard/Download/parity
pkg=$(adb shell pm list instrumentation | sed -n 's/^instrumentation:\(to\.schauer\.schautrack[^ ]*\.test\)\/\([^ ]*\) .*/\1\/\2/p' | head -1)
adb shell am instrument -w \
  -e class to.schauer.schautrack.e2e.StoreShotsFlow \
  -e storeShots true \
  -e server "$SERVER" -e email demo@schautrack.app -e password demo1234demo \
  "$pkg" | tee "$OUT/instrument.log"
grep -q '^OK (1 test)' "$OUT/instrument.log"

# The seven store-frames.ts frames; a missing one fails the run here, not there.
for name in today add week plan-chart todos today-sections server; do
  f=dark-store-$name.png
  adb pull "/sdcard/Download/parity/$f" "$OUT/$f" >/dev/null
  echo "  $OUT/$f"
done
