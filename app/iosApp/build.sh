#!/usr/bin/env bash
# Builds the iOS app. macOS only.
#   app/iosApp/build.sh [--simulator|--device|--archive] [--configuration Debug|Release]
# Links the Kotlin framework, regenerates schautrack.xcodeproj from project.yml, then xcodebuild.
# --archive builds build/schautrack.xcarchive (always Release) and, when ASC_KEY_PATH, ASC_KEY_ID
# and ASC_ISSUER_ID are set, exports it signed for App Store Connect to build/export/Schautrack.ipa.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IOS_DIR="$ROOT/app/iosApp"
DESTINATION_KIND="simulator"
CONFIGURATION="Debug"

while [ $# -gt 0 ]; do
  case "$1" in
    --simulator) DESTINATION_KIND="simulator"; shift ;;
    --device) DESTINATION_KIND="device"; shift ;;
    --archive) DESTINATION_KIND="archive"; CONFIGURATION="Release"; shift ;;
    --configuration) CONFIGURATION="$2"; shift 2 ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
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

if [ "$DESTINATION_KIND" = "archive" ]; then
  [ "$CONFIGURATION" = "Release" ] || { echo "--archive builds Release only" >&2; exit 1; }
  GRADLE_TASK=":shared:linkReleaseFrameworkIosArm64"
  DESTINATION="generic/platform=iOS"
  # Archived unsigned: a signed device build needs a provisioning profile, and a development
  # profile cannot exist (the team has no registered device). The archived app is ad-hoc signed
  # with schautrack.entitlements afterwards, because the export re-signs with the entitlements it
  # finds there: an unsigned app would ship without the associated domains (passkeys, invites).
  SIGNING=(CODE_SIGNING_ALLOWED=NO)
elif [ "$DESTINATION_KIND" = "device" ]; then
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

if [ "$DESTINATION_KIND" = "archive" ]; then
  ARCHIVE="$IOS_DIR/build/schautrack.xcarchive"
  EXPORT_DIR="$IOS_DIR/build/export"
  rm -rf -- "${IOS_DIR:?}/build/schautrack.xcarchive" "${IOS_DIR:?}/build/export"
  echo "[ios] xcodebuild archive Release ($VERSION / $BUILD)"
  xcodebuild \
    -project "$IOS_DIR/schautrack.xcodeproj" \
    -scheme schautrack \
    -configuration Release \
    -destination "$DESTINATION" \
    -derivedDataPath "$IOS_DIR/build" \
    -archivePath "$ARCHIVE" \
    -quiet \
    MARKETING_VERSION="$VERSION" \
    CURRENT_PROJECT_VERSION="$BUILD" \
    "${SIGNING[@]}" \
    archive
  ARCHIVED_APP="$ARCHIVE/Products/Applications/Schautrack.app"
  [ -d "$ARCHIVED_APP" ] || { echo "[ios] archive has no $ARCHIVED_APP" >&2; exit 1; }
  if [ -d "$ARCHIVED_APP/Frameworks" ]; then
    find "$ARCHIVED_APP/Frameworks" -mindepth 1 -maxdepth 1 \( -name '*.framework' -o -name '*.dylib' \) \
      -exec codesign --force --sign - {} \;
  fi
  codesign --force --sign - --entitlements "$IOS_DIR/schautrack/schautrack.entitlements" "$ARCHIVED_APP"
  echo "[ios] archived $ARCHIVE"

  if [ -z "${ASC_KEY_PATH:-}" ] || [ -z "${ASC_KEY_ID:-}" ] || [ -z "${ASC_ISSUER_ID:-}" ]; then
    echo "[ios] ASC_KEY_PATH / ASC_KEY_ID / ASC_ISSUER_ID not set: archive only, no export"
    exit 0
  fi
  TEAM_ID="${APPLE_TEAM_ID:-KAZMSNYV43}"
  OPTIONS="$IOS_DIR/build/ExportOptions.plist"
  # Cloud-managed signing: with -allowProvisioningUpdates and the App Store Connect API key,
  # Xcode signs with Apple's cloud-held distribution certificate and creates or refreshes the
  # App Store profile itself. Nothing is imported into a keychain on the runner.
  cat > "$OPTIONS" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>method</key><string>app-store-connect</string>
  <key>destination</key><string>export</string>
  <key>signingStyle</key><string>automatic</string>
  <key>teamID</key><string>$TEAM_ID</string>
  <key>manageAppVersionAndBuildNumber</key><false/>
  <key>uploadSymbols</key><true/>
</dict>
</plist>
PLIST
  echo "[ios] exporting for App Store Connect (team $TEAM_ID)"
  xcodebuild -exportArchive \
    -archivePath "$ARCHIVE" \
    -exportPath "$EXPORT_DIR" \
    -exportOptionsPlist "$OPTIONS" \
    -allowProvisioningUpdates \
    -authenticationKeyPath "$ASC_KEY_PATH" \
    -authenticationKeyID "$ASC_KEY_ID" \
    -authenticationKeyIssuerID "$ASC_ISSUER_ID" \
    -quiet
  IPA="$EXPORT_DIR/Schautrack.ipa"
  [ -f "$IPA" ] || { echo "[ios] export produced no $IPA" >&2; exit 1; }

  # The export must keep the associated domains (passkeys, invite links); a signing setup that
  # drops them still uploads fine, so check the signed binary rather than trust it.
  CHECK_DIR="$IOS_DIR/build/ipa-check"
  rm -rf -- "${IOS_DIR:?}/build/ipa-check"
  mkdir -p "$CHECK_DIR"
  (cd "$CHECK_DIR" && unzip -q "$IPA")
  ENTITLEMENTS="$(codesign -d --entitlements - --xml "$CHECK_DIR/Payload/Schautrack.app" 2>/dev/null)"
  for domain in webcredentials:production.schautrack.com applinks:production.schautrack.com; do
    grep -q "$domain" <<<"$ENTITLEMENTS" || { echo "[ios] signed app lacks $domain" >&2; exit 1; }
  done
  codesign -dvv "$CHECK_DIR/Payload/Schautrack.app" 2>&1 | grep -E '^(Authority|TeamIdentifier)=' | head -2
  echo "[ios] exported $IPA"
  exit 0
fi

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
