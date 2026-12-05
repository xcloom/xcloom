#!/usr/bin/env bash
# Judge J4 of the stage-swap pipeline: install and launch an app on an ALREADY BOOTED simulator.
#
#   sim-smoke.sh <App.app built for iphonesimulator> <booted-simulator-udid> [timeout-seconds]
#
# This script never boots, shuts down or erases a simulator: boot one with your machine's normal
# tooling first and pass its UDID. Device (iphoneos) builds cannot run on a simulator, so build
# the app for the simulator SDK, run it through the stage combination you want to judge, and
# point this script at the resulting .app.
# Output: one line, `PASS sim-smoke ...` or `ERROR sim-smoke: <reason>`; exit 0/1.
set -euo pipefail
APP="${1:?usage: sim-smoke.sh <App.app> <booted-udid> [timeout]}"
UDID="${2:?usage: sim-smoke.sh <App.app> <booted-udid> [timeout]}"
TIMEOUT="${3:-20}"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "SKIP sim-smoke: simulators only exist on macOS"
  exit 3
fi
state="$(xcrun simctl list devices | grep -F "$UDID" || true)"
if [[ "$state" != *"(Booted)"* ]]; then
  echo "ERROR sim-smoke: simulator $UDID is not booted (this script never boots one)"
  exit 1
fi
plist="$APP/Info.plist"
[[ -f "$plist" ]] || { echo "ERROR sim-smoke: $APP has no Info.plist (not an iOS simulator app?)"; exit 1; }
platform="$(/usr/libexec/PlistBuddy -c 'Print :DTPlatformName' "$plist" 2>/dev/null || true)"
if [[ -n "$platform" && "$platform" != *simulator* ]]; then
  echo "ERROR sim-smoke: $APP was built for '$platform', not a simulator SDK"
  exit 1
fi
bid="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$plist")"
if ! out="$(xcrun simctl install "$UDID" "$APP" 2>&1)"; then
  echo "ERROR sim-smoke: install failed: ${out//$'\n'/ }"
  exit 1
fi
if ! out="$(xcrun simctl launch --terminate-running-process "$UDID" "$bid" 2>&1)"; then
  echo "ERROR sim-smoke: launch failed: ${out//$'\n'/ }"
  exit 1
fi
pid="${out##*: }"
deadline=$((SECONDS + TIMEOUT))
while (( SECONDS < deadline )); do
  if ! xcrun simctl spawn "$UDID" launchctl list 2>/dev/null | grep -q "$bid"; then
    echo "ERROR sim-smoke: $bid (pid $pid) exited within ${TIMEOUT}s of launch"
    exit 1
  fi
  sleep 1
done
xcrun simctl terminate "$UDID" "$bid" >/dev/null 2>&1 || true
echo "PASS sim-smoke $bid stayed up for ${TIMEOUT}s on $UDID"
