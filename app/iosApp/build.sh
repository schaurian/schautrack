#!/usr/bin/env bash
# Builds the iOS app. macOS only.
#   app/iosApp/build.sh [--simulator|--device] [--configuration Debug|Release]
# Links the Kotlin framework, regenerates schautrack.xcodeproj from project.yml, then xcodebuild.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IOS_DIR="$ROOT/app/iosApp"
DESTINATION_KIND="simulator"
CONFIGURATION="Debug"

while [ $# -gt 0 ]; do
  case "$1" in
    --simulator) DESTINATION_KIND="simulator"; shift ;;
    --device) DESTINATION_KIND="device"; shift ;;
    --configuration) CONFIGURATION="$2"; shift 2 ;;
    -h|--help) sed -n '2,4p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 1 ;;
  esac
done

command -v xcodebuild >/dev/null || { echo "xcodebuild not found; this script needs macOS" >&2; exit 1; }
XCODEGEN="$(command -v xcodegen || true)"
for candidate in /opt/homebrew/bin/xcodegen /usr/local/bin/xcodegen; do
  [ -n "$XCODEGEN" ] && break
  [ -x "$candidate" ] && XCODEGEN="$candidate"
done
[ -n "$XCODEGEN" ] || { echo "xcodegen not found; brew install xcodegen" >&2; exit 1; }

# The same version inputs as the APK (VERSION_NAME / VERSION_CODE from CI, else 1.0.0 / 1).
VERSION="${VERSION_NAME:-1.0.0}"
BUILD="${VERSION_CODE:-1}"

if [ "$DESTINATION_KIND" = "device" ]; then
  GRADLE_TASK=":shared:linkReleaseFrameworkIosArm64"
  DESTINATION="generic/platform=iOS"
  # No signing here: a device build is checked to compile and link, not shipped.
  SIGNING=(CODE_SIGNING_ALLOWED=NO)
else
  GRADLE_TASK=":shared:linkDebugFrameworkIosSimulatorArm64"
  DESTINATION="generic/platform=iOS Simulator"
  # Ad-hoc ("-"): no certificate or Apple account, and it embeds the application-identifier the
  # Keychain needs, so the session survives a restart in the simulator.
  SIGNING=(CODE_SIGNING_ALLOWED=YES CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual)
fi

echo "[ios] linking $GRADLE_TASK"
(cd "$ROOT/app" && ./gradlew --no-daemon -q "$GRADLE_TASK")

echo "[ios] generating schautrack.xcodeproj"
(cd "$IOS_DIR" && "$XCODEGEN" generate --quiet)

echo "[ios] xcodebuild $CONFIGURATION for $DESTINATION ($VERSION / $BUILD)"
xcodebuild \
  -project "$IOS_DIR/schautrack.xcodeproj" \
  -scheme schautrack \
  -configuration "$CONFIGURATION" \
  -destination "$DESTINATION" \
  -derivedDataPath "$IOS_DIR/build" \
  -quiet \
  MARKETING_VERSION="$VERSION" \
  CURRENT_PROJECT_VERSION="$BUILD" \
  "${SIGNING[@]}" \
  build
echo "[ios] built $IOS_DIR/build/Build/Products/$CONFIGURATION-iphonesimulator/Schautrack.app"
