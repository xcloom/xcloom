#!/usr/bin/env bash
# Regenerate the 5 genuine `pod install --no-repo-update` fixtures under
# tests/fixtures/cocoapods-real/ using a real CocoaPods installation.
#
# Recorded baseline tool versions (see METADATA.txt):
#   CocoaPods: 1.17.0
#   XcodeGen:  2.46.0
#   Xcode:     27.2 (27B52)
#
# Usage:
#   bash tests/fixtures/cocoapods-real/regenerate.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_YML="$HERE/PodApp/project.yml"

for tool in pod xcodegen xcrun clang; do
  command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: required tool not found: $tool" >&2; exit 1; }
done

POD_VERSION="$(pod --version | tr -d '\r\n')"
XCODEGEN_VERSION="$(xcodegen --version | tr -d '\r\n')"
XCODE_VERSION="$(xcodebuild -version | tr '\n' ' ' | sed 's/  */ /g; s/[[:space:]]*$//')"

TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/cocoapods_regen.XXXXXX")"
trap 'rm -rf "$TMP_WORK"' EXIT

echo "Regenerating CocoaPods 5-shape fixtures with CocoaPods ${POD_VERSION}, ${XCODEGEN_VERSION}, ${XCODE_VERSION}"

regen_shape() {
  local shape="$1"
  local dir="$HERE/$shape"
  [ -d "$dir" ] || { echo "ERROR: missing shape directory: $dir" >&2; exit 1; }

  rm -rf "$dir/Pods" "$dir/PodApp.xcworkspace" "$dir/PodApp.xcodeproj" "$dir/Podfile.lock"
  cp "$PROJECT_YML" "$dir/project.yml"
  (
    cd "$dir"
    xcodegen generate --quiet
    rm -f project.yml
    if [ "$shape" = "04-vendored-xcframework" ]; then
      local sdk fw_dir xcf_dir tmp_c
      sdk="$(xcrun --sdk iphonesimulator --show-sdk-path)"
      xcf_dir="$dir/LocalPods/VendorPod/VendorSDK.xcframework"
      fw_dir="$xcf_dir/ios-arm64-simulator/VendorSDK.framework"
      tmp_c="$TMP_WORK/vendor_sdk.c"
      printf 'int vendor_sdk_version(void) { return 42; }\n' > "$tmp_c"
      mkdir -p "$fw_dir/Headers" "$fw_dir/Modules"
      clang -target arm64-apple-ios17.0-simulator -isysroot "$sdk" \
        -dynamiclib -install_name "@rpath/VendorSDK.framework/VendorSDK" \
        -o "$fw_dir/VendorSDK" "$tmp_c"
    fi
    pod install --no-repo-update
    find "$dir" -name xcuserdata -type d -prune -exec rm -rf {} +
  )
}

for shape in \
  01-dynamic-framework \
  02-static-linkage \
  03-modular-headers \
  04-vendored-xcframework \
  05-resource-bundles-and-cp-user; do
  regen_shape "$shape"
done

cat > "$HERE/METADATA.txt" <<EOF
generator: pod install --no-repo-update
cocoapods_version: ${POD_VERSION}
xcodegen_version: ${XCODEGEN_VERSION}
xcode_version: ${XCODE_VERSION}
recorded_on: $(date -u +%Y-%m-%d)
shapes:
  - 01-dynamic-framework: use_frameworks! + Swift dynamic framework pod (DynKit)
  - 02-static-linkage: use_frameworks! :linkage => :static + Swift static framework pod (StatKit)
  - 03-modular-headers: use_modular_headers! + ObjC static library pod with umbrella/modulemap (ObjCModKit)
  - 04-vendored-xcframework: vendored_frameworks + compiled ios-arm64-simulator VendorSDK.xcframework
  - 05-resource-bundles-and-cp-user: resource_bundles (ResKitAssets.bundle) + podspec script_phase ([CP-User] GenerateResStamp)
EOF

echo "Done. Re-run: cargo test -p xcloom-direct --features oracle-tests --test cocoapods_real_5shapes"
