#!/usr/bin/env bash
# Differential suite entry point (pre-commit / nightly tier, never part of `cargo test`).
#
#   tests/differential/run-all.sh [options]
#
# Options:
#   --out DIR             work + log directory (default: ${TMPDIR:-/tmp}/xcloom-differential)
#   --fixtures DIR        reuse fixtures generated earlier by fixtures/gen-fixtures.sh
#   --no-fixtures         do not generate/use the self-test fixtures (only the paths below)
#   --only LIST           comma list of: sign,pack,car,sym,settings,preflight,swap,engine
#   --engine-run          engine check: also install and launch the Direct build on a private simulator
#   --app PATH            extra .app for sign (repeatable)
#   --archive PATH        extra .xcarchive for pack + preflight (repeatable)
#   --xcassets PATH       extra .xcassets for car (repeatable)
#   --dsym PATH           extra .dSYM for sym (repeatable)
#   --project PATH        extra .xcodeproj for settings (repeatable)
#   --artifact PATH       extra .app/.xcarchive/.ipa for preflight (repeatable)
# Env: XCLOOM_BIN (prebuilt xcloom), XCLOOM_SETTINGS_PROBE (prebuilt build_settings_probe),
#      CARGO_TARGET_DIR (used when building them).
#
# Terminal output: one line per failing check (`ERROR <check> ...: <reason> log=<file>`), then a
# summary. Everything else goes to <out>/logs. Exit: 0 all passed (SKIPs allowed), 1 otherwise.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="${TMPDIR:-/tmp}"
OUT="${OUT%/}/xcloom-differential"
FIXTURES=""
NO_FIXTURES=0
ONLY="sign,pack,car,sym,settings,preflight,swap,engine"
ENGINE_RUN=0
APPS=() ARCHIVES=() XCASSETS=() DSYMS=() PROJECTS=() ARTIFACTS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --fixtures) FIXTURES="$2"; shift 2 ;;
    --no-fixtures) NO_FIXTURES=1; shift ;;
    --only) ONLY="$2"; shift 2 ;;
    --engine-run) ENGINE_RUN=1; shift ;;
    --app) APPS+=("$2"); shift 2 ;;
    --archive) ARCHIVES+=("$2"); shift 2 ;;
    --xcassets) XCASSETS+=("$2"); shift 2 ;;
    --dsym) DSYMS+=("$2"); shift 2 ;;
    --project) PROJECTS+=("$2"); shift 2 ;;
    --artifact) ARTIFACTS+=("$2"); shift 2 ;;
    -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
    *) echo "ERROR run-all: unknown option $1"; exit 2 ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "SKIP differential: every oracle (codesign, actool, CoreUI, atos, xcodebuild) is macOS-only"
  echo "differential: 0 passed, 0 failed, 1 skipped"
  exit 0
fi

mkdir -p "$OUT/logs" "$OUT/work"
OUT="$(cd "$OUT" && pwd)"
LOGS="$OUT/logs"
SUMMARY="$LOGS/summary.txt"
: >"$SUMMARY"
want() { [[ ",$ONLY," == *",$1,"* ]]; }

# Oracle tools are mandatory on macOS: missing ones fail the run instead of passing silently.
missing=()
for t in xcrun xcodebuild /usr/bin/codesign /usr/bin/ditto atos python3 /usr/bin/plutil; do
  command -v "$t" >/dev/null 2>&1 || [[ -x "$t" ]] || missing+=("$t")
done
for t in actool assetutil dwarfdump dsymutil lipo clang; do
  xcrun -f "$t" >/dev/null 2>&1 || missing+=("xcrun $t")
done
if want engine; then command -v xcodegen >/dev/null 2>&1 || missing+=("xcodegen"); fi
if (( ${#missing[@]} )); then
  echo "ERROR run-all: oracle tools missing: ${missing[*]} (install Xcode + command line tools)"
  exit 1
fi

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$OUT/target}"
if [[ -z "${XCLOOM_BIN:-}" ]]; then
  if ! (cd "$ROOT" && cargo build -q -p xcloom-cli) >"$LOGS/build-xcloom.log" 2>&1; then
    echo "ERROR run-all: cargo build -p xcloom-cli failed log=$LOGS/build-xcloom.log"
    exit 1
  fi
  export XCLOOM_BIN="$CARGO_TARGET_DIR/debug/xcloom"
fi
HAS_SETTINGS_PROBE=0
if want settings; then
  if [[ -n "${XCLOOM_SETTINGS_PROBE:-}" ]]; then
    HAS_SETTINGS_PROBE=1
  elif [[ -d "$ROOT/crates/xcloom-linux" ]]; then
    if ! (cd "$ROOT" && cargo build -q -p xcloom-linux --example build_settings_probe) \
        >"$LOGS/build-probe.log" 2>&1; then
      echo "ERROR run-all: building build_settings_probe failed log=$LOGS/build-probe.log"
      exit 1
    fi
    export XCLOOM_SETTINGS_PROBE="$CARGO_TARGET_DIR/debug/examples/build_settings_probe"
    HAS_SETTINGS_PROBE=1
  fi
fi

FX=""
if (( ! NO_FIXTURES )); then
  if [[ -n "$FIXTURES" ]]; then
    FX="$(cd "$FIXTURES" && pwd)"
  else
    FX="$OUT/fixtures"
    if ! "$HERE/fixtures/gen-fixtures.sh" "$FX" >"$LOGS/gen-fixtures.out" 2>&1; then
      echo "ERROR run-all: fixture generation failed log=$FX/gen-fixtures.log"
      exit 1
    fi
  fi
fi

PASS=0 FAIL=0 SKIP=0
if want settings && (( ! HAS_SETTINGS_PROBE )); then
  line="SKIP settings: crates/xcloom-linux is not present in this checkout (set XCLOOM_SETTINGS_PROBE to run)"
  echo "$line" >>"$SUMMARY"
  echo "$line"
  SKIP=$((SKIP + 1))
fi
run_check() { # <check-name> <python script> <args...>
  local name="$1"; shift
  local line rc
  line="$(python3 "$@" 2>>"$LOGS/python-stderr.log" | tail -n 1)"
  rc=${PIPESTATUS[0]}
  [[ -n "$line" ]] || line="ERROR $name: produced no result line (see $LOGS/python-stderr.log)"
  echo "$line" >>"$SUMMARY"
  case "$rc" in
    0) PASS=$((PASS + 1)) ;;
    3) SKIP=$((SKIP + 1)); echo "$line" ;;
    *) FAIL=$((FAIL + 1)); echo "$line" ;;
  esac
}
W="$OUT/work"
C="$HERE/checks"

if want car; then
  if python3 -I -m unittest discover -s "$HERE" -p "test_car_check.py" >"$LOGS/car-unit.log" 2>&1; then
    PASS=$((PASS + 1))
    echo "PASS car[unit] $HERE/test_car_check.py log=$LOGS/car-unit.log" >>"$SUMMARY"
  else
    FAIL=$((FAIL + 1))
    line="ERROR car[unit] $HERE/test_car_check.py: unit tests failed log=$LOGS/car-unit.log"
    echo "$line" >>"$SUMMARY"
    echo "$line"
  fi
fi

if [[ -n "$FX" ]]; then
  IOS_ARCHIVE="$FX/ios/DiffApp.xcarchive"
  IOS_APP="$IOS_ARCHIVE/Products/Applications/DiffApp.app"
  IOS_ENT=(--entitlements ".=$FX/ios/entitlements/DiffApp.app.entitlements"
           --entitlements "PlugIns/DiffShare.appex=$FX/ios/entitlements/DiffShare.appex.entitlements")
  if want sign; then
    run_check sign "$C/sign.py" "$IOS_APP" --work "$W/sign-ios" --log-dir "$LOGS" --tag DiffApp-ios "${IOS_ENT[@]}"
    run_check sign "$C/sign.py" "$FX/mac/DiffMac.xcarchive/Products/Applications/DiffMac.app" \
      --work "$W/sign-mac" --log-dir "$LOGS" --tag DiffMac-universal
    run_check sign "$C/sign.py" "$FX/mac/DiffMac-arm64.xcarchive/Products/Applications/DiffMac.app" \
      --work "$W/sign-mac64" --log-dir "$LOGS" --tag DiffMac-arm64
    run_check sign "$C/sign.py" "$FX/sign-extra/DiffStaticAndRes.app" \
      --work "$W/sign-static-mac" --log-dir "$LOGS" --tag DiffStaticAndRes-mac
    run_check sign "$C/sign.py" "$FX/sign-extra/DiffStaticFlat.app" \
      --work "$W/sign-static-flat" --log-dir "$LOGS" --tag DiffStaticFlat-flat
  fi
  if want pack; then
    for a in "$IOS_ARCHIVE" "$FX/mac/DiffMac.xcarchive"; do
      run_check pack "$C/pack.py" "$a" --work "$W/pack-$(basename "$a")" --log-dir "$LOGS"
    done
  fi
  if want car; then
    run_check car "$C/car.py" "$FX/assets/Assets.xcassets" --work "$W/car-matrix" --log-dir "$LOGS" --tag feature-matrix
    MAC_CAR_BASE="$FX/mac/Resources/Assets.xcassets"
    [[ -d "$MAC_CAR_BASE" ]] || MAC_CAR_BASE="$FX/assets/Assets.xcassets"
    MAC_CAR_SRC="$W/car-matrix-macos-src/Assets.xcassets"
    rm -rf "$W/car-matrix-macos-src"
    mkdir -p "$W/car-matrix-macos-src"
    cp -R "$MAC_CAR_BASE" "$MAC_CAR_SRC"
    # AppIcon.appiconset is covered separately in swap-mac (DiffMac-car) and macos_vector_oracle.rs;
    # compiling it alongside small images makes actool emit loose AppIcon.icns and a second
    # ZZZZPackedAsset atlas (Dimension1=1) that car.py does not normalize in header Key Format.
    rm -rf "$MAC_CAR_SRC/AppIcon.appiconset"
    run_check car "$C/car.py" "$MAC_CAR_SRC" --work "$W/car-matrix-macos" --log-dir "$LOGS" \
      --platform macos --min 14.0 --tag feature-matrix-macos
  fi
  if want sym; then
    for v in c-default/inlinec c-dwarf5/inlinec c-dwarf4/inlinec swift/inlineswift; do
      run_check sym "$C/sym.py" "$FX/sym/$v.dSYM" --work "$W/sym-${v%%/*}" --log-dir "$LOGS" --tag "${v%%/*}"
    done
    run_check sym "$C/sym.py" "$IOS_ARCHIVE/dSYMs/DiffApp.app.dSYM" --work "$W/sym-ios" --log-dir "$LOGS" \
      --tag DiffApp-xcode-archive
  fi
  if want settings && (( HAS_SETTINGS_PROBE )); then
    run_check settings "$C/settings.py" "$FX/settings/DiffSettings.xcodeproj" --work "$W/settings-fx" \
      --log-dir "$LOGS"
    run_check settings "$C/settings.py" "$FX/ios/DiffApp.xcodeproj" --work "$W/settings-ios" --log-dir "$LOGS"
  fi
  if want preflight; then
    for a in "$IOS_ARCHIVE" "$IOS_APP" "$FX/mac/DiffMac.xcarchive" "$FX/mac/DiffMac-arm64.xcarchive"; do
      tag="$(basename "$(dirname "$(dirname "$a")")")-$(basename "$a")"
      [[ "$a" == *.xcarchive ]] && tag="$(basename "$a")"
      run_check preflight "$C/preflight.py" "$a" --work "$W/preflight-$tag" --log-dir "$LOGS" --tag "$tag"
    done
  fi
  if want swap; then
    line="$(python3 "$HERE/pipeline/swap.py" --archive "$IOS_ARCHIVE" --xcassets "$FX/ios/Resources/Assets.xcassets" \
      --work "$W/swap-ios" --log-dir "$LOGS" "${IOS_ENT[@]}" 2>>"$LOGS/python-stderr.log")"
    while IFS= read -r l; do
      [[ -z "$l" ]] && continue
      echo "$l" >>"$SUMMARY"
      case "$l" in PASS*) PASS=$((PASS + 1)) ;; SKIP*) SKIP=$((SKIP + 1)); echo "$l" ;; *) FAIL=$((FAIL + 1)); echo "$l" ;; esac
    done <<<"$line"
    line="$(python3 "$HERE/pipeline/swap.py" --archive "$FX/mac/DiffMac.xcarchive" \
      --xcassets "$FX/mac/Resources/Assets.xcassets" --work "$W/swap-mac" --log-dir "$LOGS" \
      --combos baseline,car,sign,arch,pack 2>>"$LOGS/python-stderr.log")"
    while IFS= read -r l; do
      [[ -z "$l" ]] && continue
      echo "$l" >>"$SUMMARY"
      case "$l" in PASS*) PASS=$((PASS + 1)) ;; SKIP*) SKIP=$((SKIP + 1)); echo "$l" ;; *) FAIL=$((FAIL + 1)); echo "$l" ;; esac
    done <<<"$line"
  fi
fi

i=0
# Direct engine vs xcodebuild on the checked-in fixtures (needs xcodegen).
if want engine; then
  for fx in "$HERE"/fixtures/engine/*/; do
    fx="${fx%/}"
    run_check engine "$C/engine.py" "$fx" --scheme "$(python3 -c 'import re,sys; print(re.search(r"^name: (\S+)", open(sys.argv[1]).read(), re.M).group(1))' "$fx/project.yml")" \
      --work "$W/engine-$(basename "$fx")" --log-dir "$LOGS" $( (( ENGINE_RUN )) && echo --run )
  done
fi
for p in "${APPS[@]+"${APPS[@]}"}"; do i=$((i + 1)); want sign && run_check sign "$C/sign.py" "$p" --work "$W/user-sign-$i" --log-dir "$LOGS"; done
for p in "${ARCHIVES[@]+"${ARCHIVES[@]}"}"; do
  i=$((i + 1))
  want pack && run_check pack "$C/pack.py" "$p" --work "$W/user-pack-$i" --log-dir "$LOGS"
  want preflight && run_check preflight "$C/preflight.py" "$p" --work "$W/user-pf-$i" --log-dir "$LOGS"
done
for p in "${ARTIFACTS[@]+"${ARTIFACTS[@]}"}"; do i=$((i + 1)); want preflight && run_check preflight "$C/preflight.py" "$p" --work "$W/user-pfa-$i" --log-dir "$LOGS"; done
for p in "${XCASSETS[@]+"${XCASSETS[@]}"}"; do i=$((i + 1)); want car && run_check car "$C/car.py" "$p" --work "$W/user-car-$i" --log-dir "$LOGS" --tag "user-$i"; done
for p in "${DSYMS[@]+"${DSYMS[@]}"}"; do i=$((i + 1)); want sym && run_check sym "$C/sym.py" "$p" --work "$W/user-sym-$i" --log-dir "$LOGS"; done
for p in "${PROJECTS[@]+"${PROJECTS[@]}"}"; do i=$((i + 1)); want settings && (( HAS_SETTINGS_PROBE )) && run_check settings "$C/settings.py" "$p" --work "$W/user-settings-$i" --log-dir "$LOGS"; done

python3 "$HERE/lib/summarize.py" "$LOGS" >"$LOGS/differences.md" 2>>"$LOGS/python-stderr.log" || true
echo "differential: $PASS passed, $FAIL failed, $SKIP skipped; summary=$SUMMARY differences=$LOGS/differences.md"
(( FAIL == 0 ))
