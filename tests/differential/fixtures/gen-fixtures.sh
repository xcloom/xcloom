#!/usr/bin/env bash
# Generate and build the self-test fixtures for the differential suite.
#
#   gen-fixtures.sh <out-dir> [ios] [mac] [assets] [sym] [settings]   (default: all)
#
# Produces under <out-dir>:
#   assets/Assets.xcassets                feature-matrix catalog (car check)
#   ios/DiffApp.xcarchive                 Release iphoneos archive: app + framework + share extension
#   mac/DiffMac.xcarchive                 Release macOS archive: app + framework + helper executables
#   sym/<variant>/<prog>(.dSYM)           inline-heavy programs: clang DWARF 5, clang -gdwarf-4, swiftc
#   settings/DiffSettings.xcodeproj       xcconfig / conditional build-setting project
#
# No signing identity is ever used: device builds are unsigned or ad-hoc ("-"), there is no
# DEVELOPMENT_TEAM, and -allowProvisioningUpdates is never passed.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:?usage: gen-fixtures.sh <out-dir> [parts...]}"
shift || true
PARTS="${*:-assets ios mac sym settings sign-extra}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
LOG="$OUT/gen-fixtures.log"
: >"$LOG"

want() { [[ " $PARTS " == *" $1 "* ]]; }
step() { printf '%s\n' "$*" >>"$LOG"; }
run() {
  step "\$ $*"
  if ! "$@" >>"$LOG" 2>&1; then
    echo "ERROR gen-fixtures: '$1' failed (see $LOG)" >&2
    exit 1
  fi
}

for t in xcrun xcodebuild python3; do
  command -v "$t" >/dev/null || { echo "ERROR gen-fixtures: required tool missing: $t" >&2; exit 1; }
done
XCODEGEN="${XCODEGEN:-$(command -v xcodegen || true)}"

COMMON_XCB=(
  CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual DEVELOPMENT_TEAM= PROVISIONING_PROFILE_SPECIFIER=
  AD_HOC_CODE_SIGNING_ALLOWED=YES CODE_SIGNING_REQUIRED=NO
  COMPILER_INDEX_STORE_ENABLE=NO
)

if want assets; then
  run python3 "$HERE/gen_xcassets.py" "$OUT/assets"
fi

copy_src() { # <src-subdir> <dest-dir>
  rm -rf "$2"
  mkdir -p "$2"
  cp -R "$HERE/$1/." "$2/"
}
xcodegen_project() { # <dest-dir>
  [[ -n "$XCODEGEN" ]] || { echo "ERROR gen-fixtures: xcodegen not found (set XCODEGEN=)" >&2; exit 1; }
  run "$XCODEGEN" generate --quiet --spec "$1/project.yml" --project "$1"
}

if want ios; then
  copy_src ios "$OUT/ios"
  run python3 "$HERE/gen_xcassets.py" "$OUT/ios/Resources"
  xcodegen_project "$OUT/ios"
  rm -rf "$OUT/ios/DiffApp.xcarchive"
  run xcodebuild -project "$OUT/ios/DiffApp.xcodeproj" -scheme DiffApp -configuration Release \
    -destination generic/platform=iOS -derivedDataPath "$OUT/ios/dd" \
    -archivePath "$OUT/ios/DiffApp.xcarchive" archive "${COMMON_XCB[@]}" CODE_SIGNING_ALLOWED=NO
  # iOS device signing with entitlements needs a provisioning profile, so the archive is left
  # unsigned; the sign check gets the entitlements from the source files instead.
  mkdir -p "$OUT/ios/entitlements"
  cp "$OUT/ios/App/DiffApp.entitlements" "$OUT/ios/entitlements/DiffApp.app.entitlements"
  cp "$OUT/ios/Share/DiffShare.entitlements" "$OUT/ios/entitlements/DiffShare.appex.entitlements"
fi

if want mac; then
  copy_src mac "$OUT/mac"
  # macOS catalogs take a mac-style icon set instead of the iOS one.
  run python3 "$HERE/gen_xcassets.py" "$OUT/mac/Resources" --mac-icon
  xcodegen_project "$OUT/mac"
  rm -rf "$OUT/mac/DiffMac.xcarchive"
  run xcodebuild -project "$OUT/mac/DiffMac.xcodeproj" -scheme DiffMac -configuration Release \
    -destination generic/platform=macOS -derivedDataPath "$OUT/mac/dd" \
    -archivePath "$OUT/mac/DiffMac.xcarchive" archive "${COMMON_XCB[@]}"
  # Single-architecture twin: separates universal-binary effects from helper-executable effects.
  rm -rf "$OUT/mac/DiffMac-arm64.xcarchive"
  run xcodebuild -project "$OUT/mac/DiffMac.xcodeproj" -scheme DiffMac -configuration Release \
    -destination generic/platform=macOS -derivedDataPath "$OUT/mac/dd-arm64" \
    -archivePath "$OUT/mac/DiffMac-arm64.xcarchive" archive "${COMMON_XCB[@]}" ARCHS=arm64
fi

if want sym; then
  run "$HERE/sym/build.sh" "$OUT/sym"
fi

if want settings; then
  copy_src settings "$OUT/settings"
  xcodegen_project "$OUT/settings"
fi

if want sign-extra; then
  rm -rf "$OUT/sign-extra"
  mkdir -p "$OUT/sign-extra"
  run python3 - "$OUT/sign-extra" <<'PY'
import os, plistlib, subprocess, sys

out = sys.argv[1]
work = os.path.join(out, "_build")
os.makedirs(work, exist_ok=True)

def wfile(p, data, mode=None):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as fh:
        fh.write(data)
    if mode is not None:
        os.chmod(p, mode)

def wplist(p, d):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as fh:
        plistlib.dump(d, fh, fmt=plistlib.FMT_XML)

main_c = os.path.join(work, "main.c")
lib_c = os.path.join(work, "static_lib.c")
wfile(main_c, b"int main(void) { return 0; }\n")
wfile(lib_c, b"const unsigned char blob[6000] = {1,2,3,4};\nint static_val(void) { return blob[0]; }\n")

main_bin = os.path.join(work, "main_bin")
o_arm = os.path.join(work, "lib_arm64.o")
o_x86 = os.path.join(work, "lib_x86_64.o")
a_arm = os.path.join(work, "lib_arm64.a")
a_x86 = os.path.join(work, "lib_x86_64.a")
a_fat = os.path.join(work, "lib_fat.a")

for cmd in [
    ["xcrun", "clang", "-O1", "-arch", "arm64", "-arch", "x86_64", "-mmacosx-version-min=13.0", main_c, "-o", main_bin],
    ["xcrun", "clang", "-O1", "-arch", "arm64", "-mmacosx-version-min=13.0", "-c", lib_c, "-o", o_arm],
    ["xcrun", "clang", "-O1", "-arch", "x86_64", "-mmacosx-version-min=13.0", "-c", lib_c, "-o", o_x86],
    ["/usr/bin/ar", "rcs", a_arm, o_arm],
    ["/usr/bin/ar", "rcs", a_x86, o_x86],
    ["/usr/bin/lipo", "-create", a_arm, a_x86, "-output", a_fat],
]:
    subprocess.run(cmd, check=True)

main_bytes = open(main_bin, "rb").read()
ar_thin = open(a_arm, "rb").read()
ar_fat = open(a_fat, "rb").read()

# 1) macOS Contents/ app with thin ar framework, universal FAT ar framework, versioned FAT ar framework,
#    and a resource-only .bundle (no CFBundleExecutable).
mac_app = os.path.join(out, "DiffStaticAndRes.app")
c = os.path.join(mac_app, "Contents")
wfile(os.path.join(c, "MacOS/DiffStaticAndRes"), main_bytes, 0o755)
wplist(os.path.join(c, "Info.plist"), {
    "CFBundleExecutable": "DiffStaticAndRes",
    "CFBundleIdentifier": "com.example.diffstaticandres",
    "CFBundlePackageType": "APPL",
    "CFBundleVersion": "1",
})

for fw_name, fw_bytes in [("StaticThin", ar_thin), ("StaticFat", ar_fat)]:
    fw = os.path.join(c, "Frameworks", f"{fw_name}.framework")
    wfile(os.path.join(fw, fw_name), fw_bytes, 0o755)
    wfile(os.path.join(fw, "module.txt"), b"static-framework-resource\n")
    wplist(os.path.join(fw, "Info.plist"), {
        "CFBundleExecutable": fw_name,
        "CFBundleIdentifier": f"com.example.{fw_name.lower()}",
        "CFBundlePackageType": "FMWK",
        "CFBundleVersion": "1",
    })

ver_fw = os.path.join(c, "Frameworks/StaticVer.framework")
va = os.path.join(ver_fw, "Versions/A")
wfile(os.path.join(va, "StaticVer"), ar_fat, 0o755)
wplist(os.path.join(va, "Resources/Info.plist"), {
    "CFBundleExecutable": "StaticVer",
    "CFBundleIdentifier": "com.example.staticver",
    "CFBundlePackageType": "FMWK",
    "CFBundleVersion": "1",
})
wfile(os.path.join(va, "Resources/module.txt"), b"versioned-static-resource\n")
os.symlink("A", os.path.join(ver_fw, "Versions/Current"))
os.symlink("Versions/Current/StaticVer", os.path.join(ver_fw, "StaticVer"))
os.symlink("Versions/Current/Resources", os.path.join(ver_fw, "Resources"))

res_b = os.path.join(c, "Resources/AssetsOnly.bundle")
wplist(os.path.join(res_b, "Info.plist"), {
    "CFBundleIdentifier": "com.example.diffstaticandres.assets",
    "CFBundlePackageType": "BNDL",
    "CFBundleVersion": "1",
})
wfile(os.path.join(res_b, "strings.json"), b'{"ok":true}\n')

res_b_contents = os.path.join(c, "Resources/MacAssetsContents.bundle/Contents")
wplist(os.path.join(res_b_contents, "Info.plist"), {
    "CFBundleIdentifier": "com.example.diffstaticandres.maccontents",
    "CFBundlePackageType": "BNDL",
    "CFBundleVersion": "1",
})
wfile(os.path.join(res_b_contents, "Resources/strings.json"), b'{"layout":"contents"}\n')

# 2) Flat layout app with universal FAT ar framework + resource-only .bundle
flat_app = os.path.join(out, "DiffStaticFlat.app")
wfile(os.path.join(flat_app, "DiffStaticFlat"), main_bytes, 0o755)
wplist(os.path.join(flat_app, "Info.plist"), {
    "CFBundleExecutable": "DiffStaticFlat",
    "CFBundleIdentifier": "com.example.diffstaticflat",
    "CFBundlePackageType": "APPL",
    "CFBundleVersion": "1",
})
flat_fw = os.path.join(flat_app, "Frameworks/StaticFat.framework")
wfile(os.path.join(flat_fw, "StaticFat"), ar_fat, 0o755)
wfile(os.path.join(flat_fw, "module.txt"), b"flat-static-resource\n")
wplist(os.path.join(flat_fw, "Info.plist"), {
    "CFBundleExecutable": "StaticFat",
    "CFBundleIdentifier": "com.example.staticfat",
    "CFBundlePackageType": "FMWK",
    "CFBundleVersion": "1",
})
flat_res = os.path.join(flat_app, "AssetsOnly.bundle")
wplist(os.path.join(flat_res, "Info.plist"), {
    "CFBundleIdentifier": "com.example.diffstaticflat.assets",
    "CFBundlePackageType": "BNDL",
    "CFBundleVersion": "1",
})
wfile(os.path.join(flat_res, "strings.json"), b'{"ok":true}\n')
PY
fi

echo "fixtures ready in $OUT (log: $LOG)"
