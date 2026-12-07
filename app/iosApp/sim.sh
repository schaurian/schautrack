#!/usr/bin/env bash
# Installs the debug build on the named simulator (created on first use) and launches it.
#   app/iosApp/sim.sh [--name schautrack-ios] [--device-type "iPhone 17"] [--no-build]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIM_NAME="schautrack-ios"
DEVICE_NAME="iPhone 17"
BUILD=1
while [ $# -gt 0 ]; do
  case "$1" in
    --name) SIM_NAME="$2"; shift 2 ;;
    --device-type) DEVICE_NAME="$2"; shift 2 ;;
    --no-build) BUILD=0; shift ;;
    *) echo "unknown argument: $1" >&2; exit 1 ;;
  esac
done

[ "$BUILD" = 1 ] && "$ROOT/app/iosApp/build.sh" --simulator
APP="$ROOT/app/iosApp/build/Build/Products/Debug-iphonesimulator/Schautrack.app"
[ -d "$APP" ] || { echo "no app at $APP" >&2; exit 1; }

UDID="$(xcrun simctl list devices -j | python3 -c 'import json,sys;d=json.load(sys.stdin)["devices"];print(next((x["udid"] for r in d.values() for x in r if x["name"]==sys.argv[1]),""))' "$SIM_NAME")"
if [ -z "$UDID" ]; then
  RUNTIME="$(xcrun simctl list runtimes -j | python3 -c 'import json,sys;r=[x for x in json.load(sys.stdin)["runtimes"] if x["isAvailable"] and x["platform"]=="iOS"];print(r[-1]["identifier"] if r else "")')"
  DEVICE_TYPE="$(xcrun simctl list devicetypes -j | python3 -c 'import json,sys;t=json.load(sys.stdin)["devicetypes"];print(next((x["identifier"] for x in t if x["name"]==sys.argv[1]),""))' "$DEVICE_NAME")"
  [ -n "$RUNTIME" ] && [ -n "$DEVICE_TYPE" ] || { echo "no iOS runtime or no device type '$DEVICE_NAME'" >&2; exit 1; }
  UDID="$(xcrun simctl create "$SIM_NAME" "$DEVICE_TYPE" "$RUNTIME")"
fi
xcrun simctl boot "$UDID" 2>/dev/null || true
xcrun simctl bootstatus "$UDID" -b >/dev/null
xcrun simctl install "$UDID" "$APP"
xcrun simctl terminate "$UDID" to.schauer.schautrack.staging.debug >/dev/null 2>&1 || true
xcrun simctl launch "$UDID" to.schauer.schautrack.staging.debug
echo "UDID=$UDID"
