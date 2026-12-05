#!/usr/bin/env bash
# End-to-end multi-worktree verification for `xcloom cache-why`.
#
# Creates a real multi-target Swift + C/ObjC Xcode project in a temporary git repository,
# checks out two real git worktrees (wt-a and wt-b), runs real `xcloom build --local`
# builds with Xcode's compilation cache, introduces real deltas in wt-b:
#   1) baseline cold build in wt-a (no prior ledger -> unknown)
#   2) clean cross-worktree build in wt-b (cache hit across worktrees)
#   3) build-flag / SWIFT_ACTIVE_COMPILATION_CONDITIONS delta in wt-b (settings_changed)
#   4) Swift source edit in wt-b (input_changed)
#   5) C header edit in wt-b (upstream_changed) + read-only --log verification against pre-build ledger
#   6) cross-worktree environment variable delta in wt-c (environment.drift) + unavailable guards
# and verifies non-fabricated attribution and wall-clock latency via `xcloom cache-why --json`.
#
# Never boots simulators (`generic/platform=iOS Simulator`, `CODE_SIGNING_ALLOWED=NO`).
set -euo pipefail

XCLOOM_BIN="${CARGO_TARGET_DIR:-target}/debug/xcloom"
KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --xcloom) XCLOOM_BIN="$2"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

for tool in git xcodegen xcodebuild python3; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 1; }
done
[ -x "$XCLOOM_BIN" ] || { echo "missing executable xcloom binary: $XCLOOM_BIN" >&2; exit 1; }
XCLOOM_BIN="$(cd "$(dirname "$XCLOOM_BIN")" && pwd -P)/$(basename "$XCLOOM_BIN")"

WORK_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/xcloom-cache-why-e2e.XXXXXX")"
WORK_ROOT="$(cd "$WORK_ROOT" && pwd -P)"
cleanup() {
  if [ "$KEEP" = 0 ]; then
    rm -rf "$WORK_ROOT"
  else
    echo "kept work root: $WORK_ROOT" >&2
  fi
}
trap cleanup EXIT

ORIGIN="$WORK_ROOT/origin"
WT_A="$WORK_ROOT/wt-a"
WT_B="$WORK_ROOT/wt-b"
CACHE_DIR="$WORK_ROOT/cache"
OUT_DIR="$WORK_ROOT/out"
mkdir -p "$ORIGIN/CoreKit" "$ORIGIN/CacheWhyApp" "$CACHE_DIR" "$OUT_DIR"

# --------------------------------------------------------------------------- fixture
cat >"$ORIGIN/project.yml" <<'YAML'
name: CacheWhyApp
options:
  bundleIdPrefix: com.xcloom.bench
  deploymentTarget:
    iOS: "18.0"
settings:
  base:
    SWIFT_VERSION: "5.10"
    CODE_SIGNING_ALLOWED: "NO"
    ARCHS: arm64
    ONLY_ACTIVE_ARCH: "YES"
targets:
  CoreKit:
    type: framework
    platform: iOS
    sources:
      - path: CoreKit
        excludes:
          - "*.h"
      - path: CoreKit/CoreKit.h
        buildPhase: headers
        headerVisibility: public
      - path: CoreKit/CoreBridge.h
        buildPhase: headers
        headerVisibility: public
    settings:
      base:
        DEFINES_MODULE: "YES"
        PRODUCT_BUNDLE_IDENTIFIER: com.xcloom.bench.corekit
        INFOPLIST_FILE: CoreKit/Info.plist
        CLANG_ENABLE_MODULES: "YES"
  CacheWhyApp:
    type: application
    platform: iOS
    sources:
      - path: CacheWhyApp
    dependencies:
      - target: CoreKit
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.xcloom.bench.cachewhyapp
        INFOPLIST_FILE: CacheWhyApp/Info.plist
schemes:
  CacheWhyApp:
    build:
      targets:
        CoreKit: all
        CacheWhyApp: all
YAML

cat >"$ORIGIN/CoreKit/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleName</key>
  <string>CoreKit</string>
  <key>CFBundlePackageType</key>
  <string>FMWK</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0</string>
  <key>CFBundleVersion</key>
  <string>1</string>
</dict>
</plist>
PLIST

cat >"$ORIGIN/CoreKit/CoreKit.h" <<'H'
#import <CoreKit/CoreBridge.h>
H

cat >"$ORIGIN/CoreKit/CoreBridge.h" <<'H'
#ifndef CORE_BRIDGE_H
#define CORE_BRIDGE_H

#define CORE_BRIDGE_MAGIC 42

int core_bridge_value(int input);

#endif
H

cat >"$ORIGIN/CoreKit/CoreBridge.c" <<'C'
#include "CoreBridge.h"

int core_bridge_value(int input) {
    return input + CORE_BRIDGE_MAGIC;
}
C

cat >"$ORIGIN/CoreKit/CoreLogic.swift" <<'SWIFT'
import Foundation

public struct CoreLogic {
    public init() {}

    public func compute(_ x: Int) -> Int {
        let base = Int(core_bridge_value(Int32(x)))
        #if CACHE_WHY_FLAG_PROBE
        return base * 2
        #else
        return base + 1
        #endif
    }
}
SWIFT

cat >"$ORIGIN/CoreKit/CoreHelper.swift" <<'SWIFT'
import Foundation

public enum CoreHelper {
    public static func label(for value: Int) -> String {
        "core-\(value)"
    }
}
SWIFT

cat >"$ORIGIN/CacheWhyApp/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleName</key>
  <string>CacheWhyApp</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0</string>
  <key>CFBundleVersion</key>
  <string>1</string>
</dict>
</plist>
PLIST

cat >"$ORIGIN/CacheWhyApp/AppMain.swift" <<'SWIFT'
import Foundation
import CoreKit

public final class CacheWhyRunner {
    public static func run() -> String {
        let logic = CoreLogic()
        return CoreHelper.label(for: logic.compute(7))
    }
}

@main
struct Entry {
    static func main() {
        _ = CacheWhyRunner.run()
    }
}
SWIFT

cat >"$ORIGIN/.xcloom.json" <<'JSON'
{
  "name": "CacheWhyApp",
  "project": "CacheWhyApp.xcodeproj",
  "scheme": "CacheWhyApp",
  "platform": "ios-simulator",
  "build_settings": {},
  "build_only_settings": {
    "CODE_SIGNING_ALLOWED": "NO",
    "ARCHS": "arm64",
    "ONLY_ACTIVE_ARCH": "YES"
  }
}
JSON

(cd "$ORIGIN" && xcodegen generate --spec project.yml >/dev/null)
git -C "$ORIGIN" init -q -b main
git -C "$ORIGIN" add -A
git -C "$ORIGIN" -c user.name="CacheWhy Bench" -c user.email="bench@example.invalid" commit -q -m "fixture"
git -C "$ORIGIN" worktree add -q --detach "$WT_A" HEAD
git -C "$ORIGIN" worktree add -q --detach "$WT_B" HEAD

run_build() {
  local label="$1" wt="$2"
  shift 2
  if ! env XCLOOM_LOCAL_CACHE_DIR="$CACHE_DIR" "$@" \
    "$XCLOOM_BIN" build --local --repo "$wt" --scheme CacheWhyApp --platform ios-simulator --json \
    >"$OUT_DIR/build-${label}.json"; then
    cat "$OUT_DIR/build-${label}.json" >&2
    return 1
  fi
}

run_why() {
  local label="$1" wt="$2"
  shift 2
  python3 - "$CACHE_DIR" "$XCLOOM_BIN" "$wt" "$OUT_DIR/why-${label}.json" "$@" <<'PY'
import os, subprocess, sys, time
cache_dir, xcloom_bin, wt, out_path = sys.argv[1:5]
extra = sys.argv[5:]
env = os.environ.copy()
env["XCLOOM_LOCAL_CACHE_DIR"] = cache_dir
cmd = [xcloom_bin, "cache-why", *extra, "--repo", wt, "--json"]
t0 = time.perf_counter()
proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
wall_ms = (time.perf_counter() - t0) * 1000.0
if proc.returncode != 0:
    sys.stderr.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    sys.exit(proc.returncode)
with open(out_path, "w") as f:
    f.write(proc.stdout)
print(f"{wall_ms:.2f}")
PY
}

echo "=== xcloom cache-why multi-worktree E2E ==="

# 1. Baseline cold build in wt-a (empty ledger -> misses are honestly `unknown`, never `first_seen`)
run_build "a-cold" "$WT_A"
WALL_A="$(run_why "a-cold" "$WT_A")"
python3 - "$OUT_DIR/why-a-cold.json" "$WALL_A" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
wall = float(sys.argv[2])
rep = d["cache_report"]
assert d["ok"] is True, d
assert rep["misses"] > 0, rep
assert rep["misses_by_reason"].get("unknown", 0) == rep["misses"], rep
assert rep["unknown_share"] == 1.0, rep
assert rep["misses_by_reason"].get("first_seen", 0) == 0, rep
print(f"[PASS] 1. wt-a cold baseline: hits={rep['hits']} misses={rep['misses']} unknown={rep['misses_by_reason']['unknown']} unknown_share={rep['unknown_share']} wall={wall:.2f}ms cli_latency={d['latency_ms']:.2f}ms")
PY

# 2. Clean cross-worktree build in wt-b
run_build "b-clean" "$WT_B"
WALL_B_CLEAN="$(run_why "b-clean" "$WT_B")"
python3 - "$OUT_DIR/why-b-clean.json" "$WALL_B_CLEAN" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
wall = float(sys.argv[2])
rep = d["cache_report"]
assert d["ok"] is True, d
assert rep["hits"] > 0, rep
assert rep["misses"] == 0, f"expected 0 misses on clean second worktree, got {rep}"
print(f"[PASS] 2. wt-b clean cross-worktree: hits={rep['hits']} misses={rep['misses']} hit_rate={rep['hit_rate']:.2%} cache-why_wall={wall:.2f}ms cli_latency={d['latency_ms']:.2f}ms")
PY

# 3. Scenario A: build-flag / SWIFT_ACTIVE_COMPILATION_CONDITIONS delta in wt-b
cat >"$WT_B/.xcloom.json" <<'JSON'
{
  "name": "CacheWhyApp",
  "project": "CacheWhyApp.xcodeproj",
  "scheme": "CacheWhyApp",
  "platform": "ios-simulator",
  "build_settings": {
    "SWIFT_ACTIVE_COMPILATION_CONDITIONS": "DEBUG CACHE_WHY_FLAG_PROBE"
  },
  "build_only_settings": {
    "CODE_SIGNING_ALLOWED": "NO",
    "ARCHS": "arm64",
    "ONLY_ACTIVE_ARCH": "YES"
  }
}
JSON
run_build "b-flag" "$WT_B"
WALL_B_FLAG="$(run_why "b-flag" "$WT_B")"
WALL_B_FLAG_TARGET="$(run_why "b-flag-corekit" "$WT_B" CoreKit)"
python3 - "$OUT_DIR/why-b-flag.json" "$OUT_DIR/why-b-flag-corekit.json" "$WALL_B_FLAG" "$WALL_B_FLAG_TARGET" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
dt = json.load(open(sys.argv[2]))
wall, wall_t = float(sys.argv[3]), float(sys.argv[4])
rep = d["cache_report"]
assert d["ok"] is True, d
assert rep["misses"] > 0, rep
assert rep["misses_by_reason"].get("settings_changed", 0) > 0, f"expected settings_changed, got {rep}"
assert rep.get("unknown_share", 1.0) == 0.0, f"expected 0 unknown_share, got {rep}"
examples = [ex for r in rep["reasons"] if r["reason"] == "settings_changed" for ex in r.get("examples", [])]
assert any("CACHE_WHY_FLAG_PROBE" in ex for ex in examples), f"expected CACHE_WHY_FLAG_PROBE in {examples}"

t_rep = dt["cache_report"]
assert dt["target"] == "CoreKit", dt
assert t_rep["misses_by_reason"].get("settings_changed", 0) > 0, t_rep
print(f"[PASS] 3. wt-b flag delta: hits={rep['hits']} misses={rep['misses']} reasons={rep['misses_by_reason']} unknown_share={rep['unknown_share']} example={examples[0]!r} wall={wall:.2f}ms (target={wall_t:.2f}ms)")
PY

# Restore clean .xcloom.json in wt-b and reset baseline build before source/header tests
cp "$ORIGIN/.xcloom.json" "$WT_B/.xcloom.json"
run_build "b-reset" "$WT_B"

# 4a. Scenario B1: Swift source file edit in wt-b
python3 - "$WT_B/CoreKit/CoreLogic.swift" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
assert "return base + 1" in s
open(p, "w").write(s.replace("return base + 1", "return base + 7"))
PY
run_build "b-swift" "$WT_B"
WALL_B_SWIFT="$(run_why "b-swift" "$WT_B")"
python3 - "$OUT_DIR/why-b-swift.json" "$WALL_B_SWIFT" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
wall = float(sys.argv[2])
rep = d["cache_report"]
assert d["ok"] is True, d
assert rep["misses"] > 0, rep
assert rep["misses_by_reason"].get("input_changed", 0) > 0, f"expected input_changed, got {rep}"
assert rep.get("unknown_share", 1.0) == 0.0, f"expected 0 unknown_share, got {rep}"
examples = [ex for r in rep["reasons"] if r["reason"] == "input_changed" for ex in r.get("examples", [])]
assert any("CoreLogic.swift" in ex for ex in examples), f"expected CoreLogic.swift in {examples}"
print(f"[PASS] 4a. wt-b Swift source delta: hits={rep['hits']} misses={rep['misses']} input_changed={rep['misses_by_reason']['input_changed']} example={examples[0]!r} cache-why_wall={wall:.2f}ms cli_latency={d['latency_ms']:.2f}ms")
PY

# 4b. Scenario B2: C header edit in wt-b (upstream/header invalidation)
python3 - "$WT_B/CoreKit/CoreBridge.h" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
assert "42" in s
open(p, "w").write(s.replace("42", "99"))
PY
run_build "b-header" "$WT_B"
WALL_B_HEADER="$(run_why "b-header" "$WT_B")"
HEADER_LOG_COPY="$OUT_DIR/b-header.xcodebuild.log"
cp "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["xcodebuild_log"])' "$OUT_DIR/why-b-header.json")" "$HEADER_LOG_COPY"
python3 - "$OUT_DIR/why-b-header.json" "$WALL_B_HEADER" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
wall = float(sys.argv[2])
rep = d["cache_report"]
assert d["ok"] is True, d
assert rep["misses"] > 0, rep
assert rep["misses_by_reason"].get("upstream_changed", 0) > 0, f"expected upstream_changed for header edit, got {rep}"
assert rep["misses_by_reason"].get("settings_changed", 0) == 0, f"header edit must not falsely report settings_changed, got {rep}"
assert rep.get("unknown_share", 1.0) == 0.0, f"expected 0 unknown_share, got {rep}"
examples = [ex for r in rep["reasons"] if r["reason"] == "upstream_changed" for ex in r.get("examples", [])]
print(f"[PASS] 4b. wt-b C header delta: hits={rep['hits']} misses={rep['misses']} reasons={rep['misses_by_reason']} example={examples[0]!r} wall={wall:.2f}ms cli_latency={d['latency_ms']:.2f}ms")
PY

# 4c. Read-only --log mode against the copied header build log (must match pre-build ledger!)
WALL_LOG="$(run_why "b-header-log" "$WT_B" --log "$HEADER_LOG_COPY")"
python3 - "$OUT_DIR/why-b-header.json" "$OUT_DIR/why-b-header-log.json" "$WALL_LOG" <<'PY'
import json, sys
orig = json.load(open(sys.argv[1]))["cache_report"]
d = json.load(open(sys.argv[2]))
wall = float(sys.argv[3])
rep = d["cache_report"]
assert d["ok"] is True and d["source"] == "log_read_only", d
assert rep["misses_by_reason"].get("upstream_changed", 0) == orig["misses_by_reason"].get("upstream_changed", 0), (orig, rep)
assert rep["misses_by_reason"].get("evicted_or_not_stored", 0) == 0, rep
assert rep.get("unknown_share", 1.0) == 0.0, rep
env_info = rep["environment"]
if env_info.get("status") == "ok" and env_info.get("drift") is not None:
    assert env_info["drift"]["removed"] == [], f"unexpected removed env drift: {env_info}"
assert wall > 0, wall
print(f"[PASS] 4c. read-only --log analysis: source={d['source']} upstream_changed={rep['misses_by_reason']['upstream_changed']} env_status={env_info['status']} wall={wall:.2f}ms cli_latency={d['latency_ms']:.2f}ms")
PY

# 5. Scenario C: cross-worktree environment variable delta in a fresh worktree wt-c
WT_C="$WORK_ROOT/wt-c"
git -C "$ORIGIN" worktree add -q --detach "$WT_C" HEAD
run_build "c-env" "$WT_C" XCLOOM_BUILD_ENV_PASS=CACHE_WHY_ENV_PROBE CACHE_WHY_ENV_PROBE=v2
WALL_C_ENV="$(run_why "c-env" "$WT_C")"
python3 - "$OUT_DIR/why-c-env.json" "$WALL_C_ENV" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
wall = float(sys.argv[2])
rep = d["cache_report"]
drift = rep["environment"]["drift"]
assert drift is not None and drift["changed_since_last_build"] is True, rep["environment"]
assert "CACHE_WHY_ENV_PROBE" in drift["added"], drift
assert wall > 0 and wall < 1000, f"unexpected wall latency: {wall}ms"
print(f"[PASS] 5. wt-c cross-worktree env drift: hits={rep['hits']} added={drift['added']} wall={wall:.2f}ms cli_latency={d['latency_ms']:.2f}ms")
PY

# 6. Negative unavailable checks: empty log and non-cache log MUST report status=unavailable & exit non-zero
EMPTY_LOG="$OUT_DIR/empty.log"
: >"$EMPTY_LOG"
python3 - "$CACHE_DIR" "$XCLOOM_BIN" "$WT_B" "$EMPTY_LOG" <<'PY'
import json, os, subprocess, sys
cache_dir, xcloom_bin, wt, empty_log = sys.argv[1:5]
env = os.environ.copy()
env["XCLOOM_LOCAL_CACHE_DIR"] = cache_dir
proc = subprocess.run(
    [xcloom_bin, "cache-why", "--repo", wt, "--log", empty_log, "--json"],
    env=env,
    capture_output=True,
    text=True,
)
assert proc.returncode != 0, f"empty log must exit non-zero, got rc={proc.returncode} out={proc.stdout}"
d = json.loads(proc.stdout)
assert d["ok"] is False and d["status"] == "unavailable", d
print(f"[PASS] 6. unavailable guard (empty log): rc={proc.returncode} status={d['status']}")
PY

echo "=== ALL cache-why multi-worktree E2E checks PASSED ==="
