#!/usr/bin/env bash
# Real end-to-end verification of `xcloom sandbox run-sim` on an unmodified Swift iOS app
# (`VPPositiveControl.app` — zero `dlsym`, zero `XCLOOM_*` env reads) inside a freshly booted
# iOS Simulator:
#   1. Unmodified `CLLocationManager` receiving real `simctl location` GPS `(37.7749, -122.4194)`.
#   2. `https://chaos.invalid/api/fault/orders` receiving injected `HTTP 502` directly inside
#      `NSURLProtocol` (preserving `https://` semantics without DNS or TLS downgrade).
#   3. `URLSession.shared` receiving injected `HTTP 502` on `/api/fault/orders` and `HTTP 200`
#      passthrough on `/health`.
#   4. Custom `URLSession(configuration: .default)` receiving injected `HTTP 502` on
#      `/api/fault/orders` and `HTTP 200` passthrough on `/health`.
#   5. Explicit honest reporting: `audio=not_injected`, `storekit=not_injected`,
#      `location_privacy_mutated=true`, `apns_app_receipt_confirmed=false`, and
#      `not_injected_stacks`.
#
# Shared-machine safety:
#   - Boots ONE `Shutdown` iPhone simulator only through the machine's boot queue
#     (`XCLOOM_SIM_BOOT_CMD` or `sim-boot` on `PATH`, see `scripts/lib/sim-lease.sh`), cleanly
#     skipping any candidate where the queue reports `"already booted"`.
#   - Shuts down ONLY the simulator THIS script freshly booted in `trap cleanup EXIT`.
#   - If `--udid <UUID>` is passed, uses that already-booted simulator and never shuts it down.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source=scripts/lib/sim-lease.sh
source "$REPO_ROOT/scripts/lib/sim-lease.sh"

TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
export CARGO_TARGET_DIR="$TARGET_DIR"

OUT_DIR="${XCLOOM_BENCH_OUT_DIR:-$TARGET_DIR/bench-evidence/ios-sim-sandbox-e2e}"
EXPLICIT_UDID=""
XCLOOM_BIN=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --udid)
      EXPLICIT_UDID="$2"
      shift 2
      ;;
    --xcloom-bin)
      XCLOOM_BIN="$2"
      shift 2
      ;;
    -h|--help)
      cat <<'USAGE'
Usage: scripts/bench/ios-sim-sandbox-e2e.sh [--out-dir DIR] [--udid UUID] [--xcloom-bin PATH]
USAGE
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

mkdir -p "$OUT_DIR"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/xcloom-sim-sandbox-e2e.XXXXXX")"
BOOTED_BY_US=""
UPSTREAM_PID=""
BUNDLE_ID="dev.xcloom.vp.positivecontrol.e2e"

cleanup() {
  local rc=$?
  if [[ -n "$UPSTREAM_PID" ]]; then
    kill "$UPSTREAM_PID" >/dev/null 2>&1 || true
    wait "$UPSTREAM_PID" >/dev/null 2>&1 || true
  fi
  if [[ -n "${ACTIVE_UDID:-}" ]]; then
    xcrun simctl uninstall "$ACTIVE_UDID" "$BUNDLE_ID" >/dev/null 2>&1 || true
  fi
  if [[ -n "$BOOTED_BY_US" ]]; then
    xcrun simctl shutdown "$BOOTED_BY_US" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
  exit "$rc"
}
trap cleanup EXIT

# Record host uptime / load average alongside evidence.
UPTIME_LINE="$(uptime)"
echo "$UPTIME_LINE" > "$OUT_DIR/host-uptime.txt"
echo "[e2e] host uptime: $UPTIME_LINE"

if [[ -z "$XCLOOM_BIN" ]]; then
  if [[ -x "$TARGET_DIR/debug/xcloom" ]]; then
    XCLOOM_BIN="$TARGET_DIR/debug/xcloom"
  else
    echo "[e2e] building xcloom binary in $TARGET_DIR..."
    (cd "$REPO_ROOT" && cargo build -p xcloom-cli --bin xcloom)
    XCLOOM_BIN="$TARGET_DIR/debug/xcloom"
  fi
fi

# 1. Start local loopback Python HTTP upstream returning HTTP 200 on /api/fault/orders and /health.
UPSTREAM_PORT_FILE="$WORK_DIR/upstream.port"
python3 - "$UPSTREAM_PORT_FILE" <<'PY' &
import http.server, json, socketserver, sys

port_file = sys.argv[1]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/api/fault"):
            body = json.dumps({"upstream": "healthy-orders-200", "path": self.path}).encode()
        else:
            body = json.dumps({"upstream": "healthy-ok-200", "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass

class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True

with ReusableTCPServer(("127.0.0.1", 0), Handler) as httpd:
    port = httpd.server_address[1]
    with open(port_file + ".tmp", "w") as f:
        f.write(str(port))
    import os
    os.replace(port_file + ".tmp", port_file)
    httpd.serve_forever()
PY
UPSTREAM_PID=$!

for _ in $(seq 1 100); do
  if [[ -s "$UPSTREAM_PORT_FILE" ]]; then
    break
  fi
  sleep 0.05
done
if [[ ! -s "$UPSTREAM_PORT_FILE" ]]; then
  echo "[e2e] FAIL: local loopback upstream server did not start" >&2
  exit 1
fi
UPSTREAM_PORT="$(cat "$UPSTREAM_PORT_FILE")"
LOCAL_BASE_URL="http://127.0.0.1:${UPSTREAM_PORT}"
HTTPS_FAULT_URL="https://chaos.invalid/api/fault/orders"
echo "[e2e] local upstream ready at $LOCAL_BASE_URL"

# 2. Compile unmodified Swift iOS positive-control app (ZERO dlsym, ZERO XCLOOM_* env reads).
APP_BUNDLE="$WORK_DIR/VPPositiveControl.app"
mkdir -p "$APP_BUNDLE"
cat > "$APP_BUNDLE/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>VPPositiveControl</string>
    <key>CFBundleIdentifier</key>
    <string>${BUNDLE_ID}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>VPPositiveControl</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSRequiresIPhoneOS</key>
    <true/>
    <key>MinimumOSVersion</key>
    <string>17.0</string>
    <key>NSLocationWhenInUseUsageDescription</key>
    <string>Location used to verify simulated GPS delivery.</string>
    <key>NSLocationAlwaysAndWhenInUseUsageDescription</key>
    <string>Location used to verify simulated GPS delivery.</string>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsLocalNetworking</key>
        <true/>
        <key>NSAllowsArbitraryLoads</key>
        <true/>
    </dict>
    <key>UIApplicationSceneManifest</key>
    <dict>
        <key>UIApplicationSupportsMultipleScenes</key>
        <false/>
        <key>UISceneConfigurations</key>
        <dict>
            <key>UIWindowSceneSessionRoleApplication</key>
            <array>
                <dict>
                    <key>UISceneConfigurationName</key>
                    <string>Default</string>
                    <key>UISceneDelegateClassName</key>
                    <string>SceneDelegate</string>
                </dict>
            </array>
        </dict>
    </dict>
    <key>ControlLocalBaseURL</key>
    <string>${LOCAL_BASE_URL}</string>
    <key>ControlHTTPSFaultURL</key>
    <string>${HTTPS_FAULT_URL}</string>
</dict>
</plist>
PLIST

cat > "$WORK_DIR/main.swift" <<'SWIFT'
import CoreLocation
import Foundation
import UIKit

final class AppDelegate: UIResponder, UIApplicationDelegate, CLLocationManagerDelegate {
    var window: UIWindow?
    private var locationManager: CLLocationManager?
    private let lock = NSLock()
    private var observedLat: Double?
    private var observedLon: Double?
    private var networkDone = false
    private var wroteResult = false
    private var results: [String: Any] = [:]

    func application(
        _ application: UIApplication,
        configurationForConnecting connectingSceneSession: UISceneSession,
        options: UIScene.ConnectionOptions
    ) -> UISceneConfiguration {
        let cfg = UISceneConfiguration(name: "Default", sessionRole: connectingSceneSession.role)
        cfg.delegateClass = SceneDelegate.self
        return cfg
    }

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        let lm = CLLocationManager()
        lm.delegate = self
        lm.desiredAccuracy = kCLLocationAccuracyBest
        self.locationManager = lm
        lm.startUpdatingLocation()

        let localBase = (Bundle.main.object(forInfoDictionaryKey: "ControlLocalBaseURL") as? String) ?? ""
        let httpsFault = (Bundle.main.object(forInfoDictionaryKey: "ControlHTTPSFaultURL") as? String) ?? ""

        let group = DispatchGroup()
        let runFetch: (String, URLSession, String) -> Void = { key, session, urlStr in
            guard let url = URL(string: urlStr) else { return }
            group.enter()
            var req = URLRequest(url: url)
            req.cachePolicy = .reloadIgnoringLocalCacheData
            req.timeoutInterval = 4.0
            session.dataTask(with: req) { data, response, error in
                var entry: [String: Any] = ["url": urlStr]
                if let http = response as? HTTPURLResponse {
                    entry["status"] = http.statusCode
                    entry["response_url"] = http.url?.absoluteString ?? ""
                } else {
                    entry["status"] = 0
                }
                if let data = data, let text = String(data: data, encoding: .utf8) {
                    entry["body"] = text
                }
                if let error = error {
                    entry["error"] = error.localizedDescription
                }
                self.lock.lock()
                self.results[key] = entry
                self.lock.unlock()
                group.leave()
            }.resume()
        }

        let customDefault = URLSession(configuration: URLSessionConfiguration.default)
        runFetch("https_shared_fault", URLSession.shared, httpsFault)
        runFetch("shared_local_fault", URLSession.shared, "\(localBase)/api/fault/orders")
        runFetch("shared_local_health", URLSession.shared, "\(localBase)/health")
        runFetch("custom_default_fault", customDefault, "\(localBase)/api/fault/orders")
        runFetch("custom_default_health", customDefault, "\(localBase)/health")

        group.notify(queue: .main) {
            self.lock.lock()
            self.networkDone = true
            let hasLoc = self.observedLat != nil
            self.lock.unlock()
            if hasLoc { self.finishAndExit() }
        }

        DispatchQueue.main.asyncAfter(deadline: .now() + 4.0) {
            self.finishAndExit()
        }
        return true
    }

    func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        manager.startUpdatingLocation()
    }

    func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        guard let loc = locations.last else { return }
        lock.lock()
        observedLat = loc.coordinate.latitude
        observedLon = loc.coordinate.longitude
        let ready = networkDone
        lock.unlock()
        manager.stopUpdatingLocation()
        if ready {
            DispatchQueue.main.async { self.finishAndExit() }
        }
    }

    private func finishAndExit() {
        lock.lock()
        if wroteResult { lock.unlock(); return }
        wroteResult = true
        var payload = results
        if let lat = observedLat, let lon = observedLon {
            payload["location"] = ["lat": lat, "lon": lon]
        }
        payload["pid"] = Int(getpid())
        lock.unlock()

        if let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first {
            let dest = docs.appendingPathComponent("control_result.json")
            if let data = try? JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted]) {
                try? data.write(to: dest, options: .atomic)
            }
        }
        exit(0)
    }
}

@objc(SceneDelegate)
final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    func scene(
        _ scene: UIScene,
        willConnectTo session: UISceneSession,
        options connectionOptions: UIScene.ConnectionOptions
    ) {
        guard let winScene = scene as? UIWindowScene else { return }
        let win = UIWindow(windowScene: winScene)
        let vc = UIViewController()
        vc.view.backgroundColor = .white
        win.rootViewController = vc
        win.makeKeyAndVisible()
        self.window = win
    }
}

UIApplicationMain(CommandLine.argc, CommandLine.unsafeArgv, nil, NSStringFromClass(AppDelegate.self))
SWIFT

HOST_ARCH="$(uname -m)"
SIM_SDK="$(xcrun --sdk iphonesimulator --show-sdk-path)"
echo "[e2e] compiling unmodified VPPositiveControl.app (${HOST_ARCH}-apple-ios17.0-simulator)..."
xcrun --sdk iphonesimulator swiftc \
  -target "${HOST_ARCH}-apple-ios17.0-simulator" \
  -sdk "$SIM_SDK" \
  -framework UIKit -framework CoreLocation -framework Foundation \
  -o "$APP_BUNDLE/VPPositiveControl" \
  "$WORK_DIR/main.swift"
codesign --force --sign - "$APP_BUNDLE" >/dev/null

# 3. Resolve or freshly boot ONE Shutdown iPhone simulator through the boot queue.
if [[ -n "$EXPLICIT_UDID" ]]; then
  if [[ "$EXPLICIT_UDID" == "booted" ]]; then
    echo "[e2e] FAIL: --udid must be an explicit simulator UUID, not 'booted'" >&2
    exit 2
  fi
  ACTIVE_UDID="$EXPLICIT_UDID"
  echo "[e2e] using caller-provided explicit simulator UDID=$ACTIVE_UDID"
elif [[ -n "${XCLOOM_SIM_UDID:-}" ]]; then
  sim_boot_queue_resolve || { echo "[e2e] FAIL: no simulator boot queue" >&2; exit 1; }
  SIM_STATE="$(python3 - "$XCLOOM_SIM_UDID" <<'PY'
import json, subprocess, sys
want = sys.argv[1].strip().upper()
data = json.loads(subprocess.check_output(["xcrun", "simctl", "list", "-j", "devices", "available"]))
for devs in data.get("devices", {}).values():
    for d in devs:
        if d.get("udid", "").upper() == want:
            print(d.get("state", ""))
            sys.exit(0)
sys.exit(1)
PY
)" || { echo "[e2e] FAIL: XCLOOM_SIM_UDID=$XCLOOM_SIM_UDID not found" >&2; exit 1; }
  if [[ "$SIM_STATE" != "Shutdown" ]]; then
    echo "[e2e] FAIL: XCLOOM_SIM_UDID=$XCLOOM_SIM_UDID is '$SIM_STATE' (already booted); refusing to adopt or shut it down" >&2
    exit 1
  fi
  BOOT_LOG="$WORK_DIR/sim-boot-env.log"
  sim_boot_queue_run "$XCLOOM_SIM_UDID" >"$BOOT_LOG" 2>&1
  if grep -qi "already booted" "$BOOT_LOG"; then
    echo "[e2e] FAIL: XCLOOM_SIM_UDID=$XCLOOM_SIM_UDID was booted by another process; refusing to adopt" >&2
    exit 1
  fi
  ACTIVE_UDID="$XCLOOM_SIM_UDID"
  BOOTED_BY_US="$XCLOOM_SIM_UDID"
  echo "[e2e] freshly booted XCLOOM_SIM_UDID=$ACTIVE_UDID via the boot queue"
else
  sim_boot_queue_resolve || { echo "[e2e] FAIL: no simulator boot queue" >&2; exit 1; }
  CANDIDATES="$(python3 - <<'PY'
import json, subprocess
data = json.loads(subprocess.check_output(["xcrun", "simctl", "list", "-j", "devices", "available"]))
cands = []
for runtime, devs in data.get("devices", {}).items():
    if "iOS" not in runtime:
        continue
    for d in devs:
        name = d.get("name", "").strip()
        low = name.lower()
        is_native = (name == "iPhone" or name.startswith("iPhone ")) and not any(k in low for k in ("xcloom", "oracle", "test", "duo"))
        if d.get("isAvailable") and d.get("state") == "Shutdown" and is_native:
            cands.append((name, d["udid"]))
cands.sort()
for _, udid in cands:
    print(udid)
PY
)"
  ACTIVE_UDID=""
  for cand in $CANDIDATES; do
    BOOT_LOG="$WORK_DIR/sim-boot-${cand}.log"
    if sim_boot_queue_run "$cand" >"$BOOT_LOG" 2>&1; then
      if grep -qi "already booted" "$BOOT_LOG"; then
        echo "[e2e] skipping $cand (collided with already-booted simulator)"
        continue
      fi
      ACTIVE_UDID="$cand"
      BOOTED_BY_US="$cand"
      echo "[e2e] freshly booted Shutdown simulator UDID=$ACTIVE_UDID via the boot queue"
      break
    else
      if grep -qi "already booted" "$BOOT_LOG"; then
        echo "[e2e] skipping $cand (already booted)"
        continue
      fi
      cat "$BOOT_LOG" >&2
      exit 1
    fi
  done
  if [[ -z "$ACTIVE_UDID" ]]; then
    echo "[e2e] FAIL: no available Shutdown iPhone simulator could be freshly booted" >&2
    exit 1
  fi
fi

# 4. Install positive-control app and run baseline (unhooked) verification.
xcrun simctl install "$ACTIVE_UDID" "$APP_BUNDLE"
DATA_CONTAINER="$(xcrun simctl get_app_container "$ACTIVE_UDID" "$BUNDLE_ID" data)"
RESULT_FILE="$DATA_CONTAINER/Documents/control_result.json"
rm -f "$RESULT_FILE"

echo "[e2e] running baseline (unhooked) launch..."
xcrun simctl launch --console "$ACTIVE_UDID" "$BUNDLE_ID" >/dev/null
cp "$RESULT_FILE" "$OUT_DIR/baseline_control_result.json"
rm -f "$RESULT_FILE"

# 5. Build iphonesimulator dylib and run `xcloom sandbox run-sim` with GPS + targeted NSURLSession fault.
DYLIB_PATH="$OUT_DIR/libXCLoomVirtualPeripherals.dylib"
"$XCLOOM_BIN" sandbox build-peripherals --out "$DYLIB_PATH" --platform ios-simulator --json > "$OUT_DIR/build-peripherals.json"

VP_CFG="$WORK_DIR/vp_gps.json"
cat > "$VP_CFG" <<'JSON'
{
  "location": {
    "lat": 37.7749,
    "lon": -122.4194
  }
}
JSON

CHAOS_CFG="$WORK_DIR/chaos_502.json"
cat > "$CHAOS_CFG" <<'JSON'
{
  "mode": "http-fault",
  "match_hosts": ["127.0.0.1", "chaos.invalid"],
  "path_prefix": "/api/fault",
  "status_code": 502,
  "body": "{\"chaos_injected\":true,\"status\":502}",
  "min_app_requests": 3
}
JSON

VP_LOG="$OUT_DIR/vp_events.jsonl"
RUN_SIM_JSON="$OUT_DIR/run-sim.json"

echo "[e2e] running xcloom sandbox run-sim (GPS + targeted HTTPS/HTTP 502 + native passthrough)..."
"$XCLOOM_BIN" sandbox run-sim \
  --udid "$ACTIVE_UDID" \
  --bundle-id "$BUNDLE_ID" \
  --vp-dylib "$DYLIB_PATH" \
  --vp-config "$VP_CFG" \
  --chaos-scenario "$CHAOS_CFG" \
  --vp-log "$VP_LOG" \
  --grant-location-privacy \
  --hold-secs 10 \
  --timeout-secs 20 \
  --terminate-existing \
  --json > "$RUN_SIM_JSON"

cp "$RESULT_FILE" "$OUT_DIR/injected_control_result.json"

# 6. Verify all real baseline vs injected assertions and emit e2e-summary.json.
python3 - "$OUT_DIR" "$UPTIME_LINE" "$ACTIVE_UDID" <<'PY'
import json, os, sys

out_dir, uptime_line, udid = sys.argv[1], sys.argv[2], sys.argv[3]
baseline = json.load(open(os.path.join(out_dir, "baseline_control_result.json")))
injected = json.load(open(os.path.join(out_dir, "injected_control_result.json")))
run_sim = json.load(open(os.path.join(out_dir, "run-sim.json")))

# Baseline checks
assert baseline["shared_local_fault"]["status"] == 200, f"baseline shared fault != 200: {baseline}"
assert baseline["custom_default_fault"]["status"] == 200, f"baseline custom fault != 200: {baseline}"
assert baseline["https_shared_fault"]["status"] == 0, f"baseline https.invalid should fail DNS: {baseline}"

# run-sim JSON checks
assert run_sim["ok"] is True
assert run_sim["vp_init_verified"] is True
assert run_sim["vp_init"]["session_swizzle_installed"] is True
assert "url_protocol_registered" not in run_sim["vp_init"]
assert run_sim["location_privacy_mutated"] is True
assert run_sim["peripherals"]["location"]["status"] == "injected_simctl"
assert run_sim["peripherals"]["location"]["cleared_on_exit"] is True
assert run_sim["peripherals"]["location"]["location_app_receipt_confirmed"] is False
assert run_sim["peripherals"]["audio"]["status"] == "not_injected"
assert run_sim["peripherals"]["storekit"]["status"] == "not_injected"
assert run_sim["apns_app_receipt_confirmed"] is False
assert run_sim["intercepted_requests"] == 3, f"expected exactly 3 fault-matching app requests: {run_sim}"
assert run_sim["faulted_requests"] == 3, f"expected 3 faulted requests: {run_sim}"

# Injected app observation checks
loc = injected.get("location") or {}
assert abs(loc["lat"] - 37.7749) < 1e-3 and abs(loc["lon"] - (-122.4194)) < 1e-3, f"bad GPS: {injected}"
assert injected["https_shared_fault"]["status"] == 502, f"https://chaos.invalid != 502: {injected}"
assert injected["https_shared_fault"]["response_url"] == "https://chaos.invalid/api/fault/orders"
assert injected["shared_local_fault"]["status"] == 502, f"URLSession.shared fault != 502: {injected}"
assert injected["shared_local_health"]["status"] == 200, f"URLSession.shared health != 200: {injected}"
assert "healthy-ok-200" in injected["shared_local_health"]["body"]
assert injected["custom_default_fault"]["status"] == 502, f"custom default fault != 502: {injected}"
assert injected["custom_default_health"]["status"] == 200, f"custom default health != 200: {injected}"
assert "healthy-ok-200" in injected["custom_default_health"]["body"]

summary = {
    "ok": True,
    "udid": udid,
    "host_uptime": uptime_line,
    "baseline_shared_fault_status": baseline["shared_local_fault"]["status"],
    "baseline_https_status": baseline["https_shared_fault"]["status"],
    "injected_gps": loc,
    "injected_https_status": injected["https_shared_fault"]["status"],
    "injected_shared_fault_status": injected["shared_local_fault"]["status"],
    "injected_shared_health_status": injected["shared_local_health"]["status"],
    "injected_custom_default_fault_status": injected["custom_default_fault"]["status"],
    "injected_custom_default_health_status": injected["custom_default_health"]["status"],
    "intercepted_requests": run_sim["intercepted_requests"],
    "faulted_requests": run_sim["faulted_requests"],
    "audio_status": run_sim["peripherals"]["audio"]["status"],
    "storekit_status": run_sim["peripherals"]["storekit"]["status"],
    "not_injected_stacks": run_sim["not_injected_stacks"],
}
with open(os.path.join(out_dir, "e2e-summary.json"), "w") as f:
    json.dump(summary, f, indent=2)
print("[e2e] PASS:", json.dumps(summary))
PY
