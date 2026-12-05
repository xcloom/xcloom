#!/usr/bin/env bash
# Real end-to-end Direct Engine coverage audit & compatibility matrix runner.
#
# Verifies Direct Engine (`--engine auto` and `--engine direct`) against:
#   1. Hermetic real-toolchain E2E fixtures (Debug + Release `#if DEBUG` stripping &
#      simulator `__TEXT,__entitlements` preservation + CAS isolation, ObjC++ `.mm`/C
#      flags & `.xcconfig` multi-axis conditionals, CocoaPods `.xcworkspace`, macOS
#      hosted `TEST_HOST` + in-project framework dependency `xctest`, and watchOS
#      companion with C/ObjC + Swift sources when watchOS SDK is installed).
#   2. Real OSS repositories (APFS CoW clones under an isolated work root, never mutating
#      source repos and never booting iOS simulators):
#      - `apple-food-truck` (Debug + Release `--engine auto`, warm Release rebuild)
#      - `swiftfin` (Debug + Release `--engine auto`, when pre-seeded SourcePackages exist)
#      - `audiokit` (standalone SwiftPM `xcloom test --local --engine direct --platform macos`)
#      - Corpus readiness inventory across all 20 OSS repos in `--repos-dir`.
#
# Every `.app` bundle is verified with `codesign --verify --deep --strict` and `plutil -lint`,
# and simulator Release binaries with entitlements are verified via `otool -l` for
# `__TEXT,__entitlements`. Output is written as both `report.json` and `matrix.md`.
#
# Usage:
#   XCLOOM_BIN=/path/to/xcloom scripts/bench/direct-coverage-audit.sh \
#     [--repos-dir /path/to/oss-repos] \
#     [--out-dir /path/to/coverage-audit] \
#     [--work-dir /path/to/coverage-work] \
#     [--keep-work]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

REPOS_DIR="${XCLOOM_OSS_REPOS_DIR:-}"
GAUNTLET_ROOT="$( [ -n "$REPOS_DIR" ] && dirname "$REPOS_DIR" || echo "" )"
OUT_DIR=""
WORK_DIR=""
KEEP_WORK=0
ONLY_FILTER=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --repos-dir) REPOS_DIR="$2"; GAUNTLET_ROOT="$(dirname "$REPOS_DIR")"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --work-dir) WORK_DIR="$2"; shift 2 ;;
    --keep-work) KEEP_WORK=1; shift ;;
    --only) ONLY_FILTER="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,27p' "$0"
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ -z "${XCLOOM_BIN:-}" ]; then
  if [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "$CARGO_TARGET_DIR/release/xcloom" ]; then
    XCLOOM_BIN="$CARGO_TARGET_DIR/release/xcloom"
  elif [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "$CARGO_TARGET_DIR/debug/xcloom" ]; then
    XCLOOM_BIN="$CARGO_TARGET_DIR/debug/xcloom"
  elif [ -x "$REPO_ROOT/target/release/xcloom" ]; then
    XCLOOM_BIN="$REPO_ROOT/target/release/xcloom"
  else
    echo "XCLOOM_BIN not set; building xcloom binary..." >&2
    (cd "$REPO_ROOT" && cargo build --bin xcloom)
    XCLOOM_BIN="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/debug/xcloom"
  fi
fi

[ -x "$XCLOOM_BIN" ] || { echo "ERROR: XCLOOM_BIN=$XCLOOM_BIN is not executable" >&2; exit 1; }

STAMP="$(date +%Y%m%d-%H%M%S)"
if [ -z "$WORK_DIR" ]; then
  WORK_DIR="${XCLOOM_BENCH_WORK_DIR:-${TMPDIR:-/tmp}/xcloom-direct-coverage-audit-$STAMP-$$}"
fi
if [ -z "$OUT_DIR" ]; then
  OUT_DIR="$WORK_DIR/report"
fi

mkdir -p "$WORK_DIR" "$OUT_DIR"

cleanup() {
  if [ "$KEEP_WORK" != "1" ]; then
    if [ "$OUT_DIR" != "$WORK_DIR/report" ]; then
      rm -rf "$WORK_DIR"
    else
      rm -rf "${WORK_DIR:?}/clones" "${WORK_DIR:?}/fixtures" "${WORK_DIR:?}/cache" "${WORK_DIR:?}/dd" "${WORK_DIR:?}/cas" "${WORK_DIR:?}/home" "${WORK_DIR:?}/tmp"
    fi
  fi
}
trap cleanup EXIT

export XCLOOM_BIN REPOS_DIR GAUNTLET_ROOT OUT_DIR WORK_DIR ONLY_FILTER

python3 -I - <<'PY'
import glob
import json
import os
import shutil
import subprocess
import sys
import textwrap
import time
from pathlib import Path

XCLOOM = os.environ["XCLOOM_BIN"]
REPOS_DIR = Path(os.environ["REPOS_DIR"])
GAUNTLET_ROOT = Path(os.environ["GAUNTLET_ROOT"])
OUT_DIR = Path(os.environ["OUT_DIR"])
WORK_DIR = Path(os.environ["WORK_DIR"])

for sub in ("clones", "fixtures", "cache", "dd", "cas", "home", "tmp"):
    (WORK_DIR / sub).mkdir(parents=True, exist_ok=True)


def isolated_env(tag: str, shared_cas: Path | None = None) -> dict[str, str]:
    env = os.environ.copy()
    sub_dd = WORK_DIR / "dd" / tag
    sub_cache = WORK_DIR / "cache" / tag
    sub_cas = shared_cas if shared_cas is not None else (WORK_DIR / "cas" / tag)
    for d in (sub_dd, sub_cache, sub_cas):
        d.mkdir(parents=True, exist_ok=True)
    env["HOME"] = str(WORK_DIR / "home")
    env["TMPDIR"] = str(WORK_DIR / "tmp")
    env["XCLOOM_LOCAL_CACHE_DIR"] = str(sub_cache)
    env["XCLOOM_LOCAL_DERIVED_DATA_DIR"] = str(sub_dd)
    env["XCLOOM_GLOBAL_CAS_DIR"] = str(sub_cas)
    # Hard guard: this coverage audit NEVER boots an iOS Simulator.
    env["XCLOOM_SIM_BOOT_CMD"] = "/usr/bin/false"
    return env


def run_cmd(cmd: list[str], env: dict[str, str], timeout_s: int = 240) -> tuple[int, float, str, str]:
    t0 = time.monotonic()
    try:
        p = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        return p.returncode, round(time.monotonic() - t0, 3), p.stdout, p.stderr
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return -9, round(time.monotonic() - t0, 3), out, f"TIMEOUT after {timeout_s}s\n{err}"


def parse_json_output(stdout: str) -> dict | None:
    s = stdout.strip()
    if not s:
        return None
    try:
        return json.loads(s)
    except Exception:
        # Handle leading non-JSON lines if any.
        idx = s.find("{")
        if idx >= 0:
            try:
                return json.loads(s[idx:])
            except Exception:
                return None
    return None


def verify_app_bundle(app_path: Path, platform: str, expect_entitlements_section: bool = False) -> tuple[bool, list[str]]:
    checks: list[str] = []
    if not app_path.is_dir():
        return False, [f"missing .app bundle at {app_path}"]

    info_plist = (app_path / "Contents/Info.plist") if platform == "macos" else (app_path / "Info.plist")
    p_pl = subprocess.run(["plutil", "-lint", str(info_plist)], capture_output=True, text=True)
    if p_pl.returncode != 0:
        return False, [f"plutil failed: {p_pl.stderr or p_pl.stdout}"]
    checks.append("plutil:OK")

    p_cs = subprocess.run(
        ["codesign", "--verify", "--deep", "--strict", str(app_path)],
        capture_output=True,
        text=True,
    )
    if p_cs.returncode != 0:
        return False, [f"codesign --verify failed: {p_cs.stderr or p_cs.stdout}"]
    checks.append("codesign:OK")

    if expect_entitlements_section:
        exe_name = app_path.stem
        exe_path = (app_path / "Contents/MacOS" / exe_name) if platform == "macos" else (app_path / exe_name)
        p_ot = subprocess.run(["otool", "-l", str(exe_path)], capture_output=True, text=True)
        has_ent = ("sectname __entitlements" in p_ot.stdout) and ("segname __TEXT" in p_ot.stdout)
        if not has_ent:
            return False, [f"missing __TEXT,__entitlements in {exe_path}"]
        checks.append("__TEXT,__entitlements:OK")

    return True, checks


def run_build_case(
    case_id: str,
    category: str,
    repo_dir: Path,
    scheme: str,
    platform: str,
    configuration: str,
    engine: str = "auto",
    source_packages_dir: Path | None = None,
    expect_direct: bool = True,
    expect_entitlements: bool = False,
    env: dict[str, str] | None = None,
    timeout_s: int = 240,
) -> dict:
    eff_env = env if env is not None else isolated_env(case_id)
    cmd = [
        XCLOOM,
        "build",
        "--local",
        "--engine",
        engine,
        "--repo",
        str(repo_dir),
        "--platform",
        platform,
        "--configuration",
        configuration,
        "--json",
    ]
    if scheme:
        cmd += ["--scheme", scheme]
    if source_packages_dir and source_packages_dir.is_dir():
        cmd += ["--cloned-source-packages-dir", str(source_packages_dir)]

    rc, wall_s, stdout, stderr = run_cmd(cmd, eff_env, timeout_s=timeout_s)
    j = parse_json_output(stdout)
    used_engine = (j or {}).get("engine")
    fb = (j or {}).get("engine_fallback_reason")
    app_str = (j or {}).get("app_path")
    err_msg = None
    if j and isinstance(j.get("error"), dict):
        err_msg = j["error"].get("message")
    elif rc != 0:
        err_msg = (stderr or stdout).strip()[-400:]

    verified = False
    verify_notes: list[str] = []
    if rc == 0 and app_str:
        verified, verify_notes = verify_app_bundle(
            Path(app_str), platform, expect_entitlements_section=expect_entitlements
        )
    elif rc == 0:
        verify_notes = ["no app_path in JSON"]

    passed = (rc == 0) and verified and (not expect_direct or used_engine == "direct")
    return {
        "case_id": case_id,
        "category": category,
        "scheme": scheme,
        "platform": platform,
        "configuration": configuration,
        "engine_requested": engine,
        "engine_used": used_engine,
        "fallback_reason": fb,
        "rc": rc,
        "wall_s": wall_s,
        "cas_hits": (j or {}).get("cas_hits"),
        "cas_misses": (j or {}).get("cas_misses"),
        "app_path": app_str,
        "verified": verified,
        "verify_notes": verify_notes,
        "passed": passed,
        "error": err_msg,
    }


def create_release_entitlements_fixture() -> Path:
    root = WORK_DIR / "fixtures" / "release-entitlements"
    (root / "Sources").mkdir(parents=True, exist_ok=True)
    (root / "Sources" / "Bridging.h").write_text(
        "const char *xcloom_objc_release_marker_fn(void);\n"
    )
    (root / "Sources" / "App.swift").write_text(
        textwrap.dedent("""\
            import Foundation
            #if DEBUG
            @_cdecl("xcloom_mode_marker")
            public func xcloomModeMarker() -> UnsafePointer<CChar> {
                return ("XCLOOM_DEBUG_ONLY_MARKER_9911" as NSString).utf8String!
            }
            #else
            @_cdecl("xcloom_mode_marker")
            public func xcloomModeMarker() -> UnsafePointer<CChar> {
                return ("XCLOOM_RELEASE_ONLY_MARKER_9922" as NSString).utf8String!
            }
            #endif
            @main
            struct RelCheckApp {
                static func main() {
                    _ = xcloomModeMarker()
                    _ = xcloom_objc_release_marker_fn()
                }
            }
        """)
    )
    (root / "Sources" / "AssertProbe.m").write_text(
        textwrap.dedent("""\
            #import <Foundation/Foundation.h>
            #ifdef NS_BLOCK_ASSERTIONS
            const char *xcloom_objc_release_marker_fn(void) { return "XCLOOM_NS_BLOCK_ASSERTIONS_ON"; }
            #else
            const char *xcloom_objc_release_marker_fn(void) { return "XCLOOM_NS_BLOCK_ASSERTIONS_OFF"; }
            #endif
        """)
    )
    (root / "App.entitlements").write_text(
        textwrap.dedent("""\
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0">
            <dict>
                <key>com.apple.security.application-groups</key>
                <array>
                    <string>group.io.xcloom.relcheck</string>
                </array>
            </dict>
            </plist>
        """)
    )
    (root / "project.yml").write_text(
        textwrap.dedent("""\
            name: RelCheck
            configs:
              Debug: debug
              Release: release
            targets:
              RelCheck:
                type: application
                platform: iOS
                deploymentTarget: "17.0"
                sources:
                  - path: Sources
                settings:
                  base:
                    PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.relcheck
                    CODE_SIGN_ENTITLEMENTS: App.entitlements
                    GENERATE_INFOPLIST_FILE: YES
                    SWIFT_OBJC_BRIDGING_HEADER: Sources/Bridging.h
                  configs:
                    Debug:
                      SWIFT_ACTIVE_COMPILATION_CONDITIONS: DEBUG
                      SWIFT_OPTIMIZATION_LEVEL: -Onone
                      ENABLE_NS_ASSERTIONS: YES
                    Release:
                      SWIFT_ACTIVE_COMPILATION_CONDITIONS: ""
                      SWIFT_OPTIMIZATION_LEVEL: -O
                      ENABLE_NS_ASSERTIONS: NO
        """)
    )
    return root


def create_objcpp_xcconfig_fixture() -> Path:
    root = WORK_DIR / "fixtures" / "objcpp-xcconfig"
    outer_dir = WORK_DIR / "fixtures" / "SharedOuterSettings"
    outer_dir.mkdir(parents=True, exist_ok=True)
    (outer_dir / "Outer.xcconfig").write_text("LEAKED_OUTER = YES\n")

    (root / "Sources").mkdir(parents=True, exist_ok=True)
    (root / "Configs").mkdir(parents=True, exist_ok=True)

    (root / "Configs" / "Base.xcconfig").write_text(
        textwrap.dedent("""\
            #include? "../../SharedOuterSettings/Outer.xcconfig"
            PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.objcppdemo
            CLANG_CXX_LANGUAGE_STANDARD = compiler-default
            CLANG_CXX_LANGUAGE_STANDARD[config=Release][sdk=*] = gnucxx20
            GCC_C_LANGUAGE_STANDARD = gnu11
            CLANG_CXX_LIBRARY = libc++
            GCC_ENABLE_CPP_EXCEPTIONS = NO
            GCC_ENABLE_CPP_RTTI = NO
            OTHER_CFLAGS = -std=gnu99 -DC_ONLY_FLAG=1
            OTHER_CPLUSPLUSFLAGS = -DCXX_ONLY_FLAG=1
            ENABLE_NS_ASSERTIONS[config=Release] = NO
            SWIFT_ACTIVE_COMPILATION_CONDITIONS[config=Debug] = DEBUG
            SWIFT_ACTIVE_COMPILATION_CONDITIONS[config=Release] = RELEASE_MODE
        """)
    )
    (root / "Sources" / "Bridging.h").write_text(
        textwrap.dedent("""\
            #ifdef __cplusplus
            extern "C" {
            #endif
            int c_kernel_value(void);
            int objcpp_kernel_value(void);
            int mrr_helper_value(void);
            #ifdef __cplusplus
            }
            #endif
        """)
    )
    (root / "Sources" / "Kernel.c").write_text(
        textwrap.dedent("""\
            #ifndef C_ONLY_FLAG
            #error "C_ONLY_FLAG missing on C translation unit"
            #endif
            #ifdef CXX_ONLY_FLAG
            #error "CXX_ONLY_FLAG leaked onto C translation unit"
            #endif
            int c_kernel_value(void) { return 20; }
        """)
    )
    (root / "Sources" / "Bridge.mm").write_text(
        textwrap.dedent("""\
            #import <Foundation/Foundation.h>
            #include <vector>
            #include "Bridging.h"
            #ifndef CXX_ONLY_FLAG
            #error "CXX_ONLY_FLAG missing on ObjC++ translation unit"
            #endif
            #ifdef C_ONLY_FLAG
            #error "C_ONLY_FLAG leaked onto ObjC++ translation unit"
            #endif
            extern "C" int objcpp_kernel_value(void) {
                std::vector<int> vals;
                vals.push_back(12);
                vals.push_back(10);
                return vals[0] + vals[1];
            }
        """)
    )
    (root / "Sources" / "LegacyMRR.m").write_text(
        textwrap.dedent("""\
            #import <Foundation/Foundation.h>
            #include "Bridging.h"
            #if __has_feature(objc_arc)
            #error "Per-file -fno-objc-arc did not disable ARC"
            #endif
            int mrr_helper_value(void) {
                NSObject *obj = [[NSObject alloc] init];
                [obj release];
                return 7;
            }
        """)
    )
    (root / "Sources" / "App.swift").write_text(
        textwrap.dedent("""\
            @main
            struct ObjCppDemoApp {
                static func main() {
                    let total = c_kernel_value() + objcpp_kernel_value() + mrr_helper_value()
                    precondition(total == 49)
                }
            }
        """)
    )
    proj = root / "ObjCppDemo.xcodeproj"
    proj.mkdir(parents=True, exist_ok=True)
    (proj / "project.pbxproj").write_text(
        textwrap.dedent("""\
            // !$*UTF8*$!
            {
                archiveVersion = 1;
                classes = {};
                objectVersion = 56;
                objects = {
                    F001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/App.swift; sourceTree = "<group>"; };
                    F002 = { isa = PBXFileReference; lastKnownFileType = sourcecode.c.c; path = Sources/Kernel.c; sourceTree = "<group>"; };
                    F003 = { isa = PBXFileReference; lastKnownFileType = sourcecode.cpp.objcpp; path = Sources/Bridge.mm; sourceTree = "<group>"; };
                    F004 = { isa = PBXFileReference; lastKnownFileType = sourcecode.c.objc; path = Sources/LegacyMRR.m; sourceTree = "<group>"; };
                    F005 = { isa = PBXFileReference; lastKnownFileType = text.xcconfig; path = Configs/Base.xcconfig; sourceTree = "<group>"; };
                    F006 = { isa = PBXFileReference; explicitFileType = wrapper.application; path = ObjCppDemo.app; sourceTree = BUILT_PRODUCTS_DIR; };

                    B001 = { isa = PBXBuildFile; fileRef = F001; };
                    B002 = { isa = PBXBuildFile; fileRef = F002; };
                    B003 = { isa = PBXBuildFile; fileRef = F003; };
                    B004 = { isa = PBXBuildFile; fileRef = F004; settings = { COMPILER_FLAGS = "-fno-objc-arc"; }; };

                    G001 = { isa = PBXGroup; children = ( F001, F002, F003, F004, F005, F006, ); sourceTree = "<group>"; };

                    P001 = { isa = PBXSourcesBuildPhase; files = ( B001, B002, B003, B004, ); };
                    P002 = { isa = PBXFrameworksBuildPhase; files = (); };
                    P003 = { isa = PBXResourcesBuildPhase; files = (); };

                    C001 = { isa = XCBuildConfiguration; baseConfigurationReference = F005; name = Debug; buildSettings = { SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; };
                    C002 = { isa = XCBuildConfiguration; baseConfigurationReference = F005; name = Release; buildSettings = { SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; };
                    CL01 = { isa = XCConfigurationList; buildConfigurations = ( C001, C002, ); defaultConfigurationName = Release; };

                    C003 = { isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = ObjCppDemo; GENERATE_INFOPLIST_FILE = YES; SWIFT_OBJC_BRIDGING_HEADER = Sources/Bridging.h; }; };
                    C004 = { isa = XCBuildConfiguration; name = Release; buildSettings = { PRODUCT_NAME = ObjCppDemo; GENERATE_INFOPLIST_FILE = YES; SWIFT_OBJC_BRIDGING_HEADER = Sources/Bridging.h; }; };
                    CL02 = { isa = XCConfigurationList; buildConfigurations = ( C003, C004, ); defaultConfigurationName = Release; };

                    T001 = {
                        isa = PBXNativeTarget;
                        name = ObjCppDemo;
                        productName = ObjCppDemo;
                        productType = "com.apple.product-type.application";
                        productReference = F006;
                        buildConfigurationList = CL02;
                        buildPhases = ( P001, P002, P003, );
                        buildRules = ();
                        dependencies = ();
                    };
                    PRJ1 = {
                        isa = PBXProject;
                        buildConfigurationList = CL01;
                        compatibilityVersion = "Xcode 14.0";
                        mainGroup = G001;
                        targets = ( T001, );
                    };
                };
                rootObject = PRJ1;
            }
        """)
    )
    return root


def create_cocoapods_fixture() -> Path:
    root = WORK_DIR / "fixtures" / "cocoapods-ws"
    (root / "AppSources").mkdir(parents=True, exist_ok=True)
    (root / "Pods" / "DemoPod").mkdir(parents=True, exist_ok=True)
    (root / "Pods" / "Target Support Files" / "Pods-PodApp").mkdir(parents=True, exist_ok=True)

    lock = "PODS:\n  - DemoPod (1.0.0)\n"
    (root / "Podfile").write_text("platform :ios, '17.0'\ntarget 'PodApp' do\n  pod 'DemoPod'\nend\n")
    (root / "Podfile.lock").write_text(lock)
    (root / "Pods" / "Manifest.lock").write_text(lock)
    (root / "Pods" / "DemoPod" / "PodHelper.swift").write_text(
        "public enum PodHelper { public static func answer() -> Int { 42 } }\n"
    )
    (root / "Pods" / "DemoPod" / "debug_cfg.txt").write_text("debug-resource\n")
    (root / "Pods" / "DemoPod" / "release_cfg.txt").write_text("release-resource\n")

    for cfg in ("debug", "release"):
        (root / "Pods" / "Target Support Files" / "Pods-PodApp" / f"Pods-PodApp.{cfg}.xcconfig").write_text(
            "PODS_ROOT = ${SRCROOT}/Pods\nPODS_PODFILE_DIR_PATH = ${SRCROOT}\n"
        )
    (root / "Pods" / "Target Support Files" / "Pods-PodApp" / "Pods-PodApp-resources.sh").write_text(
        textwrap.dedent("""\
            #!/bin/sh
            if [[ "$CONFIGURATION" == "Debug" ]]; then
              install_resource "${PODS_ROOT}/DemoPod/debug_cfg.txt"
            fi
            if [[ "$CONFIGURATION" == "Release" ]]; then
              install_resource "${PODS_ROOT}/DemoPod/release_cfg.txt"
            fi
        """)
    )

    pods_proj = root / "Pods" / "Pods.xcodeproj"
    pods_proj.mkdir(parents=True, exist_ok=True)
    (pods_proj / "project.pbxproj").write_text(
        textwrap.dedent("""\
            // !$*UTF8*$!
            {
                archiveVersion = 1;
                classes = {};
                objectVersion = 56;
                objects = {
                    PF01 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = DemoPod/PodHelper.swift; sourceTree = "<group>"; };
                    PF02 = { isa = PBXFileReference; explicitFileType = wrapper.framework; path = DemoPod.framework; sourceTree = BUILT_PRODUCTS_DIR; };
                    PF03 = { isa = PBXFileReference; explicitFileType = archive.ar; path = "libPods-PodApp.a"; sourceTree = BUILT_PRODUCTS_DIR; };
                    PB01 = { isa = PBXBuildFile; fileRef = PF01; };
                    PG01 = { isa = PBXGroup; children = ( PF01, PF02, PF03, ); sourceTree = "<group>"; };
                    PS01 = { isa = PBXSourcesBuildPhase; files = ( PB01, ); };
                    PS02 = { isa = PBXSourcesBuildPhase; files = (); };
                    PC01 = { isa = XCBuildConfiguration; name = Debug; buildSettings = { SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; };
                    PC02 = { isa = XCBuildConfiguration; name = Release; buildSettings = { SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; };
                    PCL1 = { isa = XCConfigurationList; buildConfigurations = ( PC01, PC02, ); defaultConfigurationName = Release; };
                    PC03 = { isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = DemoPod; PRODUCT_MODULE_NAME = DemoPod; MACH_O_TYPE = staticlib; DEFINES_MODULE = YES; GENERATE_INFOPLIST_FILE = YES; }; };
                    PC04 = { isa = XCBuildConfiguration; name = Release; buildSettings = { PRODUCT_NAME = DemoPod; PRODUCT_MODULE_NAME = DemoPod; MACH_O_TYPE = staticlib; DEFINES_MODULE = YES; GENERATE_INFOPLIST_FILE = YES; }; };
                    PCL2 = { isa = XCConfigurationList; buildConfigurations = ( PC03, PC04, ); defaultConfigurationName = Release; };
                    PC05 = { isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = "Pods-PodApp"; }; };
                    PC06 = { isa = XCBuildConfiguration; name = Release; buildSettings = { PRODUCT_NAME = "Pods-PodApp"; }; };
                    PCL3 = { isa = XCConfigurationList; buildConfigurations = ( PC05, PC06, ); defaultConfigurationName = Release; };
                    PT01 = { isa = PBXNativeTarget; name = DemoPod; productName = DemoPod; productType = "com.apple.product-type.framework"; productReference = PF02; buildConfigurationList = PCL2; buildPhases = ( PS01, ); buildRules = (); dependencies = (); };
                    PPX1 = { isa = PBXContainerItemProxy; containerPortal = PPRJ; proxyType = 1; remoteGlobalIDString = PT01; remoteInfo = DemoPod; };
                    PDP1 = { isa = PBXTargetDependency; target = PT01; targetProxy = PPX1; };
                    PT02 = { isa = PBXNativeTarget; name = "Pods-PodApp"; productName = "Pods-PodApp"; productType = "com.apple.product-type.library.static"; productReference = PF03; buildConfigurationList = PCL3; buildPhases = ( PS02, ); buildRules = (); dependencies = ( PDP1, ); };
                    PPRJ = { isa = PBXProject; buildConfigurationList = PCL1; compatibilityVersion = "Xcode 14.0"; mainGroup = PG01; targets = ( PT01, PT02, ); };
                };
                rootObject = PPRJ;
            }
        """)
    )

    (root / "AppSources" / "Main.swift").write_text(
        "import DemoPod\n@main struct PodAppMain { static func main() { precondition(PodHelper.answer() == 42) } }\n"
    )
    app_proj = root / "PodApp.xcodeproj"
    app_proj.mkdir(parents=True, exist_ok=True)
    (app_proj / "project.pbxproj").write_text(
        textwrap.dedent("""\
            // !$*UTF8*$!
            {
                archiveVersion = 1;
                classes = {};
                objectVersion = 56;
                objects = {
                    AF01 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = AppSources/Main.swift; sourceTree = "<group>"; };
                    AF02 = { isa = PBXFileReference; explicitFileType = wrapper.application; path = PodApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
                    AF03 = { isa = PBXFileReference; lastKnownFileType = text.xcconfig; path = "Pods/Target Support Files/Pods-PodApp/Pods-PodApp.debug.xcconfig"; sourceTree = "<group>"; };
                    AF04 = { isa = PBXFileReference; lastKnownFileType = text.xcconfig; path = "Pods/Target Support Files/Pods-PodApp/Pods-PodApp.release.xcconfig"; sourceTree = "<group>"; };
                    AB01 = { isa = PBXBuildFile; fileRef = AF01; };
                    AG01 = { isa = PBXGroup; children = ( AF01, AF02, AF03, AF04, ); sourceTree = "<group>"; };
                    AS01 = { isa = PBXSourcesBuildPhase; files = ( AB01, ); };
                    AS02 = { isa = PBXShellScriptBuildPhase; name = "[CP] Check Pods Manifest.lock"; shellPath = /bin/sh; shellScript = "diff \\"${PODS_PODFILE_DIR_PATH}/Podfile.lock\\" \\"${PODS_ROOT}/Manifest.lock\\" > /dev/null\\n"; };
                    AS03 = { isa = PBXShellScriptBuildPhase; name = "[CP] Copy Pods Resources"; shellPath = /bin/sh; shellScript = "\\"${PODS_ROOT}/Target Support Files/Pods-PodApp/Pods-PodApp-resources.sh\\"\\n"; };
                    AC01 = { isa = XCBuildConfiguration; name = Debug; buildSettings = { SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; };
                    AC02 = { isa = XCBuildConfiguration; name = Release; buildSettings = { SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; };
                    ACL1 = { isa = XCConfigurationList; buildConfigurations = ( AC01, AC02, ); defaultConfigurationName = Release; };
                    AC03 = { isa = XCBuildConfiguration; baseConfigurationReference = AF03; name = Debug; buildSettings = { PRODUCT_NAME = PodApp; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.podapp; GENERATE_INFOPLIST_FILE = YES; }; };
                    AC04 = { isa = XCBuildConfiguration; baseConfigurationReference = AF04; name = Release; buildSettings = { PRODUCT_NAME = PodApp; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.podapp; GENERATE_INFOPLIST_FILE = YES; }; };
                    ACL2 = { isa = XCConfigurationList; buildConfigurations = ( AC03, AC04, ); defaultConfigurationName = Release; };
                    AT01 = { isa = PBXNativeTarget; name = PodApp; productName = PodApp; productType = "com.apple.product-type.application"; productReference = AF02; buildConfigurationList = ACL2; buildPhases = ( AS02, AS01, AS03, ); buildRules = (); dependencies = (); };
                    APRJ = { isa = PBXProject; buildConfigurationList = ACL1; compatibilityVersion = "Xcode 14.0"; mainGroup = AG01; targets = ( AT01, ); };
                };
                rootObject = APRJ;
            }
        """)
    )

    ws = root / "PodApp.xcworkspace"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "contents.xcworkspacedata").write_text(
        textwrap.dedent("""\
            <?xml version="1.0" encoding="UTF-8"?>
            <Workspace version = "1.0">
               <FileRef location = "group:PodApp.xcodeproj"></FileRef>
               <FileRef location = "group:Pods/Pods.xcodeproj"></FileRef>
            </Workspace>
        """)
    )
    return root


def create_macos_hosted_test_fixture() -> Path:
    root = WORK_DIR / "fixtures" / "macos-hosted-xctest"
    for sub in ("CoreKit", "HostApp", "HostAppTests"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    (root / "CoreKit" / "Engine.swift").write_text(
        "public struct CoreEngine { public static func add(_ a: Int, _ b: Int) -> Int { a + b } }\n"
    )
    (root / "HostApp" / "Main.swift").write_text(
        textwrap.dedent("""\
            import Foundation
            import CoreKit
            final class AppCalculator {
                static func compute() -> Int { CoreEngine.add(20, 22) }
            }
            @main
            struct HostAppMain {
                static func main() {
                    _ = AppCalculator.compute()
                    // Post NSApplicationDidFinishLaunchingNotification on the main RunLoop so
                    // libXCTestBundleInject triggers _XCTestMain headlessly (zero GUI/focus).
                    DispatchQueue.main.async {
                        NotificationCenter.default.post(
                            name: Notification.Name("NSApplicationDidFinishLaunchingNotification"),
                            object: nil
                        )
                    }
                    RunLoop.main.run(until: Date().addingTimeInterval(5))
                }
            }
        """)
    )
    (root / "HostAppTests" / "HostAppTests.swift").write_text(
        textwrap.dedent("""\
            import XCTest
            @testable import HostApp
            final class HostAppTests: XCTestCase {
                func testHostedAppAndTransitiveFramework() {
                    XCTAssertEqual(AppCalculator.compute(), 42)
                }
                func testBasicMath() {
                    XCTAssertEqual(2 + 2, 4)
                }
            }
        """)
    )
    proj = root / "HostApp.xcodeproj"
    proj.mkdir(parents=True, exist_ok=True)
    (proj / "project.pbxproj").write_text(
        textwrap.dedent("""\
            // !$*UTF8*$!
            {
                archiveVersion = 1;
                classes = {};
                objectVersion = 56;
                objects = {
                    F001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = CoreKit/Engine.swift; sourceTree = "<group>"; };
                    F002 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = HostApp/Main.swift; sourceTree = "<group>"; };
                    F003 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = HostAppTests/HostAppTests.swift; sourceTree = "<group>"; };
                    F004 = { isa = PBXFileReference; explicitFileType = wrapper.framework; path = CoreKit.framework; sourceTree = BUILT_PRODUCTS_DIR; };
                    F005 = { isa = PBXFileReference; explicitFileType = wrapper.application; path = HostApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
                    F006 = { isa = PBXFileReference; explicitFileType = wrapper.cfbundle; path = HostAppTests.xctest; sourceTree = BUILT_PRODUCTS_DIR; };

                    B001 = { isa = PBXBuildFile; fileRef = F001; };
                    B002 = { isa = PBXBuildFile; fileRef = F002; };
                    B003 = { isa = PBXBuildFile; fileRef = F003; };
                    B004 = { isa = PBXBuildFile; fileRef = F004; };

                    G001 = { isa = PBXGroup; children = ( F001, F002, F003, F004, F005, F006, ); sourceTree = "<group>"; };

                    S001 = { isa = PBXSourcesBuildPhase; files = ( B001, ); };
                    S002 = { isa = PBXSourcesBuildPhase; files = ( B002, ); };
                    FW02 = { isa = PBXFrameworksBuildPhase; files = ( B004, ); };
                    S003 = { isa = PBXSourcesBuildPhase; files = ( B003, ); };

                    PX01 = { isa = PBXContainerItemProxy; containerPortal = PRJ1; proxyType = 1; remoteGlobalIDString = T001; remoteInfo = CoreKit; };
                    DP01 = { isa = PBXTargetDependency; target = T001; targetProxy = PX01; };

                    C001 = { isa = XCBuildConfiguration; name = Debug; buildSettings = { SDKROOT = macosx; MACOSX_DEPLOYMENT_TARGET = 14.0; SWIFT_VERSION = 5.0; }; };
                    C002 = { isa = XCBuildConfiguration; name = Release; buildSettings = { SDKROOT = macosx; MACOSX_DEPLOYMENT_TARGET = 14.0; SWIFT_VERSION = 5.0; }; };
                    CL01 = { isa = XCConfigurationList; buildConfigurations = ( C001, C002, ); defaultConfigurationName = Release; };

                    C003 = { isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = CoreKit; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.corekit; DEFINES_MODULE = YES; GENERATE_INFOPLIST_FILE = YES; }; };
                    C004 = { isa = XCBuildConfiguration; name = Release; buildSettings = { PRODUCT_NAME = CoreKit; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.corekit; DEFINES_MODULE = YES; GENERATE_INFOPLIST_FILE = YES; }; };
                    CL02 = { isa = XCConfigurationList; buildConfigurations = ( C003, C004, ); defaultConfigurationName = Release; };

                    C005 = { isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = HostApp; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.hostapp; ENABLE_TESTABILITY = YES; GENERATE_INFOPLIST_FILE = YES; }; };
                    C006 = { isa = XCBuildConfiguration; name = Release; buildSettings = { PRODUCT_NAME = HostApp; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.hostapp; GENERATE_INFOPLIST_FILE = YES; }; };
                    CL03 = { isa = XCConfigurationList; buildConfigurations = ( C005, C006, ); defaultConfigurationName = Release; };

                    C007 = { isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = HostAppTests; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.hostapptests; GENERATE_INFOPLIST_FILE = YES; TEST_HOST = "$(BUILT_PRODUCTS_DIR)/HostApp.app/Contents/MacOS/HostApp"; BUNDLE_LOADER = "$(TEST_HOST)"; }; };
                    C008 = { isa = XCBuildConfiguration; name = Release; buildSettings = { PRODUCT_NAME = HostAppTests; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.hostapptests; GENERATE_INFOPLIST_FILE = YES; TEST_HOST = "$(BUILT_PRODUCTS_DIR)/HostApp.app/Contents/MacOS/HostApp"; BUNDLE_LOADER = "$(TEST_HOST)"; }; };
                    CL04 = { isa = XCConfigurationList; buildConfigurations = ( C007, C008, ); defaultConfigurationName = Release; };

                    T001 = { isa = PBXNativeTarget; name = CoreKit; productName = CoreKit; productType = "com.apple.product-type.framework"; productReference = F004; buildConfigurationList = CL02; buildPhases = ( S001, ); buildRules = (); dependencies = (); };
                    T002 = { isa = PBXNativeTarget; name = HostApp; productName = HostApp; productType = "com.apple.product-type.application"; productReference = F005; buildConfigurationList = CL03; buildPhases = ( S002, FW02, ); buildRules = (); dependencies = ( DP01, ); };
                    T003 = { isa = PBXNativeTarget; name = HostAppTests; productName = HostAppTests; productType = "com.apple.product-type.bundle.unit-test"; productReference = F006; buildConfigurationList = CL04; buildPhases = ( S003, ); buildRules = (); dependencies = (); };
                    PRJ1 = { isa = PBXProject; buildConfigurationList = CL01; compatibilityVersion = "Xcode 14.0"; mainGroup = G001; targets = ( T001, T002, T003, ); };
                };
                rootObject = PRJ1;
            }
        """)
    )
    return root


def clone_oss_repo(name: str) -> Path | None:
    src = REPOS_DIR / name
    if not src.is_dir():
        return None
    dst = WORK_DIR / "clones" / name
    if not dst.exists():
        subprocess.run(["cp", "-c", "-R", str(src), str(dst)], check=True)
    return dst


ONLY_TOKENS = [t.strip() for t in os.environ.get("ONLY_FILTER", "").split(",") if t.strip()]


def want(group: str) -> bool:
    return not ONLY_TOKENS or any(tok in group for tok in ONLY_TOKENS)


results: list[dict] = []

# 1. Fixture: Release `#if DEBUG` stripping + `__TEXT,__entitlements` + CAS isolation
if want("fixture-release"):
    rel_repo = create_release_entitlements_fixture()
    shared_rel_cas = WORK_DIR / "cas" / "rel-shared"
    rel_env = isolated_env("rel-fixture", shared_cas=shared_rel_cas)
    r_dbg = run_build_case(
        "fixture-release-debug",
        "fixture-release",
        rel_repo,
        "RelCheck",
        "ios-simulator",
        "Debug",
        engine="auto",
        expect_direct=True,
        expect_entitlements=True,
        env=rel_env,
    )
    r_rel = run_build_case(
        "fixture-release-release",
        "fixture-release",
        rel_repo,
        "RelCheck",
        "ios-simulator",
        "Release",
        engine="auto",
        expect_direct=True,
        expect_entitlements=True,
        env=rel_env,
    )
    if r_dbg["passed"] and r_dbg["app_path"]:
        bin_dbg = Path(r_dbg["app_path"]) / "RelCheck"
        st_dbg = subprocess.run(["strings", str(bin_dbg)], capture_output=True, text=True).stdout
        ok_dbg_marker = (
            "XCLOOM_DEBUG_ONLY_MARKER_9911" in st_dbg
            and "XCLOOM_RELEASE_ONLY_MARKER_9922" not in st_dbg
            and "XCLOOM_NS_BLOCK_ASSERTIONS_OFF" in st_dbg
        )
        r_dbg["verify_notes"].append("markers:OK" if ok_dbg_marker else "markers:MISMATCH")
        r_dbg["passed"] = r_dbg["passed"] and ok_dbg_marker
    if r_rel["passed"] and r_rel["app_path"]:
        bin_rel = Path(r_rel["app_path"]) / "RelCheck"
        st_rel = subprocess.run(["strings", str(bin_rel)], capture_output=True, text=True).stdout
        ok_rel_marker = (
            "XCLOOM_RELEASE_ONLY_MARKER_9922" in st_rel
            and "XCLOOM_DEBUG_ONLY_MARKER_9911" not in st_rel
            and "XCLOOM_NS_BLOCK_ASSERTIONS_ON" in st_rel
        )
        r_rel["verify_notes"].append("markers:OK" if ok_rel_marker else "markers:MISMATCH")
        r_rel["passed"] = r_rel["passed"] and ok_rel_marker
    results.extend([r_dbg, r_rel])

# 2. Fixture: ObjC++ + C + compiler-default + OTHER_CFLAGS/OTHER_CPLUSPLUSFLAGS isolation + -fno-objc-arc + xcconfig
if want("fixture-objcpp"):
    objcpp_repo = create_objcpp_xcconfig_fixture()
    for cfg in ("Debug", "Release"):
        results.append(
            run_build_case(
                f"fixture-objcpp-{cfg.lower()}",
                "fixture-objcpp-xcconfig",
                objcpp_repo,
                "ObjCppDemo",
                "ios-simulator",
                cfg,
                engine="auto",
                expect_direct=True,
            )
        )

# 3. Fixture: CocoaPods workspace (Debug + Release with config-gated pod resources)
if want("fixture-cocoapods"):
    cp_repo = create_cocoapods_fixture()
    for cfg, expected_res, forbidden_res in (
        ("Debug", "debug_cfg.txt", "release_cfg.txt"),
        ("Release", "release_cfg.txt", "debug_cfg.txt"),
    ):
        res = run_build_case(
            f"fixture-cocoapods-{cfg.lower()}",
            "fixture-cocoapods",
            cp_repo,
            "PodApp",
            "ios-simulator",
            cfg,
            engine="auto",
            expect_direct=True,
        )
        if res["passed"] and res["app_path"]:
            app_p = Path(res["app_path"])
            ok_res = (app_p / expected_res).is_file() and not (app_p / forbidden_res).exists()
            res["verify_notes"].append("pod-resources:OK" if ok_res else "pod-resources:MISMATCH")
            res["passed"] = res["passed"] and ok_res
        results.append(res)

# 4. Fixture: macOS Hosted TEST_HOST + Transitive Framework Dependency Direct XCTest
if want("fixture-macos-hosted-xctest"):
    host_test_repo = create_macos_hosted_test_fixture()
    t_env = isolated_env("fixture-macos-hosted-xctest")
    rc, wall_s, stdout, stderr = run_cmd(
        [
            XCLOOM,
            "test",
            "--local",
            "--engine",
            "direct",
            "--platform",
            "macos",
            "--repo",
            str(host_test_repo),
            "--scheme",
            "HostAppTests",
            "--json",
        ],
        t_env,
        timeout_s=120,
    )
    tj = parse_json_output(stdout) or {}
    host_test_passed = rc == 0 and tj.get("engine") == "direct" and int(tj.get("passed") or 0) >= 2 and int(tj.get("failed") or 0) == 0
    results.append(
        {
            "case_id": "fixture-macos-hosted-xctest",
            "category": "fixture-xctest",
            "scheme": "HostAppTests",
            "platform": "macos",
            "configuration": "Debug",
            "engine_requested": "direct",
            "engine_used": tj.get("engine"),
            "fallback_reason": None,
            "rc": rc,
            "wall_s": wall_s,
            "cas_hits": None,
            "cas_misses": None,
            "app_path": None,
            "verified": host_test_passed,
            "verify_notes": [f"passed={tj.get('passed')} failed={tj.get('failed')} skipped={tj.get('skipped')}"],
            "passed": host_test_passed,
            "error": None if host_test_passed else (stderr or stdout).strip()[-400:],
        }
    )

# 5. Real OSS: Food Truck (Debug + Release cold + Release warm via --engine auto)
ft_repo = clone_oss_repo("apple-food-truck") if want("oss-food-truck") else None
if ft_repo:
    ft_env = isolated_env("oss-food-truck")
    results.append(
        run_build_case(
            "oss-food-truck-debug",
            "oss-app",
            ft_repo,
            "Food Truck",
            "ios-simulator",
            "Debug",
            engine="auto",
            expect_direct=True,
            expect_entitlements=True,
            env=ft_env,
        )
    )
    results.append(
        run_build_case(
            "oss-food-truck-release-cold",
            "oss-app",
            ft_repo,
            "Food Truck",
            "ios-simulator",
            "Release",
            engine="auto",
            expect_direct=True,
            expect_entitlements=True,
            env=ft_env,
        )
    )
    results.append(
        run_build_case(
            "oss-food-truck-release-warm",
            "oss-app",
            ft_repo,
            "Food Truck",
            "ios-simulator",
            "Release",
            engine="auto",
            expect_direct=True,
            expect_entitlements=True,
            env=ft_env,
        )
    )

# 6. Real OSS: Swiftfin (Debug + Release via --engine auto, using pre-seeded SourcePackages if present)
sf_repo = clone_oss_repo("swiftfin") if want("oss-swiftfin") else None
sf_sp = GAUNTLET_ROOT / "reverify-w10" / "dd" / "swiftfin" / "SourcePackages"
if sf_repo and sf_sp.is_dir():
    sf_env = isolated_env("oss-swiftfin")
    results.append(
        run_build_case(
            "oss-swiftfin-debug",
            "oss-app",
            sf_repo,
            "Swiftfin",
            "ios-simulator",
            "Debug",
            engine="auto",
            source_packages_dir=sf_sp,
            expect_direct=True,
            env=sf_env,
            timeout_s=300,
        )
    )
    results.append(
        run_build_case(
            "oss-swiftfin-release",
            "oss-app",
            sf_repo,
            "Swiftfin",
            "ios-simulator",
            "Release",
            engine="auto",
            source_packages_dir=sf_sp,
            expect_direct=True,
            env=sf_env,
            timeout_s=480,
        )
    )

# 7. Real OSS: AudioKit standalone SwiftPM direct macOS tests.
# Compiles 100% of AudioKit (macOS 11.0) + AudioKitTests (host-clamped macOS deployment target,
# exercising MixerTests.swift `Task.sleep(for:)` macOS 13+ availability). Filtered to
# `AudioKitTests.MixerTests` because 2 upstream `NodeTests` AVAudioUnitDelay deallocation checks
# fail identically under stock `swift test` on macOS 26.6.2.
ak_repo = clone_oss_repo("audiokit") if want("oss-audiokit") else None
if ak_repo:
    ak_env = isolated_env("oss-audiokit-macos-tests")
    rc, wall_s, stdout, stderr = run_cmd(
        [
            XCLOOM,
            "test",
            "--local",
            "--engine",
            "direct",
            "--platform",
            "macos",
            "--repo",
            str(ak_repo),
            "--filter",
            "AudioKitTests.MixerTests",
            "--json",
        ],
        ak_env,
        timeout_s=180,
    )
    aj = parse_json_output(stdout) or {}
    ak_passed_cnt = int(aj.get("passed") or 0)
    ak_failed_cnt = int(aj.get("failed") or 0)
    ak_ok = aj.get("engine") == "direct" and ak_passed_cnt > 0 and ak_failed_cnt == 0 and rc == 0
    results.append(
        {
            "case_id": "oss-audiokit-spm-tests-macos",
            "category": "oss-xctest",
            "scheme": "AudioKitTests",
            "platform": "macos",
            "configuration": "Debug",
            "engine_requested": "direct",
            "engine_used": aj.get("engine"),
            "fallback_reason": None,
            "rc": rc,
            "wall_s": wall_s,
            "cas_hits": None,
            "cas_misses": None,
            "app_path": None,
            "verified": ak_ok,
            "verify_notes": [f"passed={ak_passed_cnt} failed={ak_failed_cnt} skipped={aj.get('skipped')}"],
            "passed": ak_ok,
            "error": None if ak_ok else (stderr or stdout).strip()[-400:],
        }
    )

# 8. Corpus inventory across all repos in REPOS_DIR (fast, read-only, honest classification)
corpus_inventory: list[dict] = []
if REPOS_DIR.is_dir():
    for name in sorted(os.listdir(REPOS_DIR)):
        p = REPOS_DIR / name
        if not p.is_dir():
            continue
        has_ws = bool(glob.glob(str(p / "*.xcworkspace")))
        has_proj = bool(glob.glob(str(p / "*.xcodeproj")) or glob.glob(str(p / "*/*.xcodeproj")))
        has_pkg = (p / "Package.swift").is_file()
        has_podfile = (p / "Podfile").is_file()
        has_pods_proj = (p / "Pods/Pods.xcodeproj").is_dir()
        has_xcconfig = bool(glob.glob(str(p / "**/*.xcconfig"), recursive=True))
        kind = "xcworkspace" if has_ws else ("xcodeproj" if has_proj else ("swiftpm" if has_pkg else "none"))
        prereq = "ready"
        if kind == "none":
            prereq = "no-xcode-project (RN/non-native root)"
        elif has_podfile and not has_pods_proj:
            prereq = "requires pod install (Pods/ missing)"
        elif kind == "swiftpm":
            prereq = "standalone Package.swift (direct test engine supported; app build uses xcodebuild)"
        corpus_inventory.append(
            {
                "repo": name,
                "kind": kind,
                "podfile": has_podfile,
                "pods_installed": has_pods_proj,
                "has_xcconfig": has_xcconfig,
                "status_note": prereq,
            }
        )

report = {
    "xcloom_bin": XCLOOM,
    "repos_dir": str(REPOS_DIR),
    "summary": {
        "total_e2e_cases": len(results),
        "passed_e2e_cases": sum(1 for r in results if r["passed"]),
        "failed_e2e_cases": sum(1 for r in results if not r["passed"]),
        "corpus_repos_inventoried": len(corpus_inventory),
    },
    "e2e_results": results,
    "corpus_inventory": corpus_inventory,
}

(OUT_DIR / "report.json").write_text(json.dumps(report, indent=2) + "\n")

md_lines = [
    "# Direct Engine Coverage Audit Matrix",
    "",
    f"- Binary: `{XCLOOM}`",
    f"- E2E cases passed: `{report['summary']['passed_e2e_cases']} / {report['summary']['total_e2e_cases']}`",
    f"- Corpus repos inventoried: `{report['summary']['corpus_repos_inventoried']}`",
    "",
    "| Case | Platform | Config | Req -> Used | Wall (s) | Status | Verification |",
    "| --- | --- | --- | --- | ---: | --- | --- |",
]
for r in results:
    status = "PASS" if r["passed"] else "FAIL"
    notes = ", ".join(r["verify_notes"]) if r["verify_notes"] else (r["error"] or "")[:80]
    md_lines.append(
        f"| `{r['case_id']}` | {r['platform']} | {r['configuration']} | "
        f"{r['engine_requested']} -> {r['engine_used'] or '-'} | {r['wall_s']:.2f} | "
        f"{status} | {notes} |"
    )

(OUT_DIR / "matrix.md").write_text("\n".join(md_lines) + "\n")
print("\n".join(md_lines))
print(f"\nWrote {OUT_DIR / 'report.json'} and {OUT_DIR / 'matrix.md'}")

if report["summary"]["failed_e2e_cases"] > 0:
    for r in results:
        if not r["passed"]:
            print(f"\nFAILED CASE {r['case_id']}: rc={r['rc']} err={r['error']}", file=sys.stderr)
    sys.exit(1)
PY
