#!/bin/bash
# Real end-to-end verification harness for XCLoom's 7 non-Apple-SDK Linux capabilities:
#   1. `xcloom car`         (compile .xcassets -> Assets.car + inspect compiled renditions)
#   2. `xcloom sign`        (Keychain-less Mach-O + .app bundle signing & --verify-only)
#   3. `xcloom preflight`   (offline .ipa binary/arch/plist/2.5.2 inspection)
#   4. `xcloom xray`        (.ipa size/file breakdown report)
#   5. `xcloom symbolicate` (raw address + .ips crash report symbolication against arm64 dSYM)
#   6. `xcloom upload-asc --dry-run` (offline IPA metadata + Guideline 2.5.2 + signing gate plan)
#   7. `xcloom cas serve` & `xcloom cas-serve` (live loopback HTTP Direct-CAS PUT+GET roundtrip
#      via `cas sync-direct --push/--pull`, plus Unix-socket `cas-serve` bind/accept check)
#
# Never fabricates a Linux pass on macOS:
#   - On Linux: runs directly against `--binary` (or auto-discovered `xcloom`).
#   - On macOS/other OS with `--docker`: runs inside a real Linux container (fails non-zero
#     if Docker/Lima daemon is not running).
#   - On macOS/other OS without `--docker`: exits non-zero UNLESS `--host-smoke` is explicitly
#     passed to validate the fixture harness itself on the current host (clearly labeled with
#     `uname -s`, never claiming Linux verification).
#
# Usage:
#   scripts/verify-linux-nonsdk.sh [--binary PATH] [--docker [--image IMAGE]] [--host-smoke]
set -euo pipefail

script_path="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

binary_path=""
use_docker=0
docker_image=""
host_smoke=0

usage() {
  cat <<'EOF'
Usage: scripts/verify-linux-nonsdk.sh [OPTIONS]

Verifies XCLoom's 7 non-Apple-SDK CLI capabilities using generated minimal fixtures.

Options:
  --binary PATH    Path to xcloom executable (default: target/release/xcloom, target/debug/xcloom, or PATH).
  --docker         Execute the verification inside a real Linux container via Docker.
  --image IMAGE    Pre-built Linux OCI image containing /usr/local/bin/xcloom to use with --docker.
  --host-smoke     Explicitly validate the fixture harness on a non-Linux host (labeled with host OS; NOT a Linux pass).
  -h, --help       Show this help message.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary)
      [[ $# -ge 2 ]] || { echo "verify-linux-nonsdk: --binary requires a path" >&2; exit 2; }
      binary_path="$2"
      shift 2
      ;;
    --docker)
      use_docker=1
      shift
      ;;
    --image)
      [[ $# -ge 2 ]] || { echo "verify-linux-nonsdk: --image requires an image tag" >&2; exit 2; }
      docker_image="$2"
      shift 2
      ;;
    --host-smoke)
      host_smoke=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "verify-linux-nonsdk: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

host_os="$(uname -s)"
host_arch="$(uname -m)"

if [[ "$use_docker" -eq 1 ]]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "verify-linux-nonsdk: --docker requested, but 'docker' CLI is not installed" >&2
    exit 1
  fi
  if ! docker info >/dev/null 2>&1; then
    echo "verify-linux-nonsdk: --docker requested, but Docker/Lima daemon is not running; cannot verify on Linux" >&2
    exit 1
  fi

  target_image="$docker_image"
  if [[ -z "$target_image" ]]; then
    echo "verify-linux-nonsdk: --docker requires --image <linux-image-with-xcloom> in this repository (or run directly on a Linux host without --docker)" >&2
    exit 2
  fi

  verify_image="xcloom-linux-nonsdk:verify-runner"
  echo "verify-linux-nonsdk: building ephemeral test runner layer (adds python3 + openssl for fixtures, keeps base image minimal)..."
  docker build -t "$verify_image" - <<EOF
FROM ${target_image}
USER root
RUN apt-get update && apt-get install -y --no-install-recommends python3 openssl && rm -rf /var/lib/apt/lists/*
USER 10001:10001
EOF

  echo "verify-linux-nonsdk: running verification inside Linux container (${verify_image})..."
  docker run --rm \
    --entrypoint /bin/bash \
    -v "${script_path}:/tmp/verify-linux-nonsdk.sh:ro" \
    "$verify_image" \
    /tmp/verify-linux-nonsdk.sh --binary /usr/local/bin/xcloom
  exit $?
fi

if [[ "$host_os" != "Linux" ]]; then
  if [[ "$host_smoke" -ne 1 ]]; then
    echo "verify-linux-nonsdk: current host OS is '${host_os}' (${host_arch}), NOT Linux." >&2
    echo "verify-linux-nonsdk: refusing to claim Linux verification on a non-Linux host." >&2
    echo "  - Run on a real Linux host, or" >&2
    echo "  - Re-run with --docker (requires a running Docker/Lima Linux runtime), or" >&2
    echo "  - Pass --host-smoke to validate only the fixture harness on ${host_os}." >&2
    exit 1
  fi
  echo "============================================================================"
  echo "WARNING: HOST_OS=${host_os} (${host_arch}) — RUNNING --host-smoke HARNESS CHECK ONLY"
  echo "WARNING: THIS DOES NOT SUBSTITUTE FOR REAL LINUX RUNTIME VERIFICATION."
  echo "============================================================================"
else
  echo "verify-linux-nonsdk: native Linux verification (HOST_OS=Linux, ARCH=${host_arch})"
fi

if [[ -z "$binary_path" ]]; then
  if [[ -x "${repo_root}/target/release/xcloom" ]]; then
    binary_path="${repo_root}/target/release/xcloom"
  elif [[ -x "${repo_root}/target/debug/xcloom" ]]; then
    binary_path="${repo_root}/target/debug/xcloom"
  elif command -v xcloom >/dev/null 2>&1; then
    binary_path="$(command -v xcloom)"
  else
    echo "verify-linux-nonsdk: xcloom binary not found (pass --binary PATH)" >&2
    exit 2
  fi
fi
if [[ ! -x "$binary_path" ]]; then
  echo "verify-linux-nonsdk: xcloom binary is not executable: $binary_path" >&2
  exit 2
fi

for bin in python3 openssl curl cmp; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "verify-linux-nonsdk: required tool not found: $bin" >&2
    exit 2
  fi
done

tmp_root="$(umask 077; mktemp -d "${TMPDIR:-/tmp}/xcloom-nonsdk-verify.XXXXXX")"
cas_http_pid=""
cas_uds_pid=""
uds_dir=""
uds_sock=""

cleanup() {
  local rc=$?
  set +e
  if [[ -n "$cas_http_pid" ]]; then
    kill -TERM "$cas_http_pid" >/dev/null 2>&1 || true
    wait "$cas_http_pid" >/dev/null 2>&1 || true
  fi
  if [[ -n "$cas_uds_pid" ]]; then
    kill -TERM "$cas_uds_pid" >/dev/null 2>&1 || true
    wait "$cas_uds_pid" >/dev/null 2>&1 || true
  fi
  if [[ -n "$uds_sock" ]]; then
    rm -f "$uds_sock"
  fi
  if [[ -n "$uds_dir" ]]; then
    rm -rf "$uds_dir"
  fi
  rm -rf "$tmp_root"
  exit "$rc"
}
trap cleanup EXIT INT TERM

pass_count=0
fail() {
  echo "FAIL: $*" >&2
  exit 1
}
pass() {
  pass_count=$(( pass_count + 1 ))
  echo "PASS [${pass_count}/7] (${host_os}): $*"
}

echo "verify-linux-nonsdk: binary=${binary_path}"

# ---------------------------------------------------------------------------
# Generate minimal valid fixtures (xcassets PNGs, arm64 Mach-O, dSYM, .ips)
# ---------------------------------------------------------------------------
python3 - "$tmp_root" <<'PY'
import json, os, struct, sys, zlib

root = sys.argv[1]

def make_png(width, height, rgb):
    r, g, b = rgb
    raw = bytearray()
    row = bytes([0] + [r, g, b, 255] * width)
    for _ in range(height):
        raw.extend(row)
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")

# 1. Minimal valid .xcassets catalog
xcassets = os.path.join(root, "Assets.xcassets")
os.makedirs(os.path.join(xcassets, "AppIcon.appiconset"), exist_ok=True)
os.makedirs(os.path.join(xcassets, "AccentColor.colorset"), exist_ok=True)
os.makedirs(os.path.join(xcassets, "HeroBadge.imageset"), exist_ok=True)

json.dump({"info": {"author": "xcode", "version": 1}}, open(os.path.join(xcassets, "Contents.json"), "w"))
open(os.path.join(xcassets, "AppIcon.appiconset", "icon-1024.png"), "wb").write(make_png(1024, 1024, (24, 119, 242)))
json.dump({
    "images": [{"filename": "icon-1024.png", "idiom": "universal", "platform": "ios", "size": "1024x1024"}],
    "info": {"author": "xcode", "version": 1},
}, open(os.path.join(xcassets, "AppIcon.appiconset", "Contents.json"), "w"))

json.dump({
    "colors": [{
        "color": {
            "color-space": "srgb",
            "components": {"alpha": "1.000", "blue": "0.949", "green": "0.467", "red": "0.094"},
        },
        "idiom": "universal",
    }],
    "info": {"author": "xcode", "version": 1},
}, open(os.path.join(xcassets, "AccentColor.colorset", "Contents.json"), "w"))

open(os.path.join(xcassets, "HeroBadge.imageset", "badge@2x.png"), "wb").write(make_png(64, 64, (16, 185, 129)))
json.dump({
    "images": [{"filename": "badge@2x.png", "idiom": "universal", "scale": "2x"}],
    "info": {"author": "xcode", "version": 1},
}, open(os.path.join(xcassets, "HeroBadge.imageset", "Contents.json"), "w"))

# 2. Minimal valid arm64 iOS Mach-O executable (MH_EXECUTE + __TEXT/__text + __LINKEDIT + LC_BUILD_VERSION + LC_UUID)
def build_minimal_arm64_ios_macho(uuid_bytes):
    LC_SEGMENT_64 = 0x19
    LC_UUID = 0x1B
    LC_BUILD_VERSION = 0x32
    MH_EXECUTE = 0x2
    CPU_TYPE_ARM64 = 0x0100000C
    PLATFORM_IOS = 2

    bin_buf = bytearray(0x8000)
    ncmds = 4
    sizeofcmds = 152 + 72 + 24 + 24
    struct.pack_into("<IIIIIIII", bin_buf, 0,
        0xFEEDFACF, CPU_TYPE_ARM64, 0, MH_EXECUTE, ncmds, sizeofcmds, 0x00200085, 0)

    c0 = 32
    struct.pack_into("<II16sQQQQIIII", bin_buf, c0,
        LC_SEGMENT_64, 152, b"__TEXT".ljust(16, b"\x00"),
        0x100000000, 0x4000, 0, 0x4000, 5, 5, 1, 0)
    s0 = c0 + 72
    struct.pack_into("<16s16sQQIIIIIIII", bin_buf, s0,
        b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"),
        0x100001000, 4, 0x1000, 2, 0, 0, 0x80000400, 0, 0, 0)
    struct.pack_into("<I", bin_buf, 0x1000, 0xD65F03C0)  # arm64 `ret`

    c1 = 184
    struct.pack_into("<II16sQQQQIIII", bin_buf, c1,
        LC_SEGMENT_64, 72, b"__LINKEDIT".ljust(16, b"\x00"),
        0x100004000, 0x4000, 0x4000, 0x4000, 1, 1, 0, 0)

    c2 = 256
    struct.pack_into("<IIIIII", bin_buf, c2,
        LC_BUILD_VERSION, 24, PLATFORM_IOS, 0x00110000, 0x00120000, 0)

    c3 = 280
    struct.pack_into("<II", bin_buf, c3, LC_UUID, 24)
    bin_buf[c3 + 8 : c3 + 24] = uuid_bytes
    return bytes(bin_buf)

uuid_bytes = bytes.fromhex("a1b2c3d4e5f64789abcdef0123456789")
uuid_str = "a1b2c3d4-e5f6-4789-abcd-ef0123456789"

app_dir = os.path.join(root, "VerifyApp.app")
os.makedirs(app_dir, exist_ok=True)
exe_path = os.path.join(app_dir, "VerifyApp")
open(exe_path, "wb").write(build_minimal_arm64_ios_macho(uuid_bytes))
os.chmod(exe_path, 0o755)

info_plist = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleExecutable</key><string>VerifyApp</string>
  <key>CFBundleIdentifier</key><string>dev.xcloom.nonsdkverify</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>VerifyApp</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0.0</string>
  <key>CFBundleSupportedPlatforms</key><array><string>iPhoneOS</string></array>
  <key>CFBundleVersion</key><string>1</string>
  <key>DTPlatformName</key><string>iphoneos</string>
  <key>LSRequiresIPhoneOS</key><true/>
  <key>MinimumOSVersion</key><string>17.0</string>
  <key>UIDeviceFamily</key><array><integer>1</integer></array>
</dict>
</plist>
"""
open(os.path.join(app_dir, "Info.plist"), "w", encoding="utf-8").write(info_plist)

privacy_plist = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>NSPrivacyTracking</key><false/>
  <key>NSPrivacyTrackingDomains</key><array/>
  <key>NSPrivacyCollectedDataTypes</key><array/>
  <key>NSPrivacyAccessedAPITypes</key><array/>
</dict>
</plist>
"""
open(os.path.join(app_dir, "PrivacyInfo.xcprivacy"), "w", encoding="utf-8").write(privacy_plist)

# 3. Minimal valid arm64 MH_DSYM Mach-O + matching .ips v2 crash report for symbolicate
def build_test_dsym_macho(uuid_b, symbols):
    LC_SYMTAB = 0x02
    LC_SEGMENT_64 = 0x19
    LC_UUID = 0x1B
    ncmds = 3
    sizeofcmds = 24 + 152 + 24
    data_start = (32 + sizeofcmds + 15) & ~15

    strtab = bytearray(b"\x00")
    nlist = bytearray()
    for addr, name in symbols:
        strx = len(strtab)
        strtab.extend(name.encode("utf-8") + b"\x00")
        nlist.extend(struct.pack("<IBBHQ", strx, 0x0F, 1, 0, addr))

    symoff = data_start
    stroff = symoff + len(nlist)
    buf = bytearray()
    buf.extend(struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 0x0A, ncmds, sizeofcmds, 0, 0))
    buf.extend(struct.pack("<II", LC_UUID, 24))
    buf.extend(uuid_b)
    buf.extend(struct.pack("<II16sQQQQIIII", LC_SEGMENT_64, 152, b"__TEXT".ljust(16, b"\x00"),
        0x100000000, 0x00100000, 0, 0, 5, 5, 1, 0))
    buf.extend(struct.pack("<16s16sQQIIIIIIII", b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"),
        0x100004000, 0x000FC000, 0, 2, 0, 0, 0x80000400, 0, 0, 0))
    buf.extend(struct.pack("<IIIIII", LC_SYMTAB, 24, symoff, len(symbols), stroff, len(strtab)))
    buf.extend(b"\x00" * (data_start - len(buf)))
    buf.extend(nlist)
    buf.extend(strtab)
    return bytes(buf)

dsym_dwarf_dir = os.path.join(root, "VerifyApp.app.dSYM", "Contents", "Resources", "DWARF")
os.makedirs(dsym_dwarf_dir, exist_ok=True)
open(os.path.join(dsym_dwarf_dir, "VerifyApp"), "wb").write(
    build_test_dsym_macho(uuid_bytes, [(0x100004000, "_verify_nonsdk_entry"), (0x100004100, "_verify_nonsdk_tail")])
)

ips_hdr = {
    "app_name": "VerifyApp",
    "bundleID": "dev.xcloom.nonsdkverify",
    "timestamp": "2026-11-26 12:00:00.00 +0000",
    "os_version": "iPhone OS 18.2 (22C150)",
}
ips_body = {
    "procName": "VerifyApp",
    "pid": 1234,
    "captureTime": "2026-11-26 12:00:00.1000 +0000",
    "osVersion": {"train": "iOS 18.2", "build": "22C150"},
    "exception": {"type": "EXC_BREAKPOINT", "signal": "SIGTRAP", "subtype": "ARM64_BRK_TRAP"},
    "faultingThread": 0,
    "usedImages": [
        {
            "name": "VerifyApp",
            "uuid": uuid_str,
            "base": 0x100000000,
            "path": "/private/var/containers/Bundle/Application/0000/VerifyApp.app/VerifyApp",
        }
    ],
    "threads": [
        {
            "triggered": True,
            "id": 100,
            "name": "com.apple.main-thread",
            "frames": [{"imageIndex": 0, "imageOffset": 0x4010}],
        }
    ],
}
open(os.path.join(root, "crash.ips"), "w", encoding="utf-8").write(
    json.dumps(ips_hdr) + "\n" + json.dumps(ips_body) + "\n"
)
PY

# ---------------------------------------------------------------------------
# Check 1: `xcloom car` (compile + inspect)
# ---------------------------------------------------------------------------
car_out="${tmp_root}/car-out"
mkdir -p "$car_out"
"$binary_path" car compile "${tmp_root}/Assets.xcassets" \
  --out "$car_out" \
  --platform ios \
  --min-deployment-target 17.0 \
  --json > "${tmp_root}/car_compile.json"
[[ -s "${car_out}/Assets.car" ]] || fail "xcloom car compile did not produce non-empty Assets.car"

"$binary_path" car inspect "${car_out}/Assets.car" --json > "${tmp_root}/car_inspect.json"
python3 - "${tmp_root}/car_compile.json" "${tmp_root}/car_inspect.json" <<'PY' || fail "xcloom car JSON verification failed"
import json, sys
comp = json.load(open(sys.argv[1], encoding="utf-8"))
insp = json.load(open(sys.argv[2], encoding="utf-8"))
assert comp.get("ok", True) is not False, f"car compile error: {comp}"
assert insp.get("ok", True) is not False, f"car inspect error: {insp}"
raw = json.dumps(insp)
assert "AccentColor" in raw or "HeroBadge" in raw or "AppIcon" in raw, f"expected compiled assets in inspect output: {raw[:400]}"
PY
cp "${car_out}/Assets.car" "${tmp_root}/VerifyApp.app/Assets.car"
pass "xcloom car compile + inspect produced and parsed real Assets.car"

# ---------------------------------------------------------------------------
# Check 2: `xcloom sign` (Keychain-less self-signed cert + --verify-only)
# ---------------------------------------------------------------------------
cert_pem="${tmp_root}/signer.crt.pem"
key_pem="${tmp_root}/signer.key.pem"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout "$key_pem" -out "$cert_pem" -days 30 -nodes \
  -subj "/CN=Apple Development: XCLoom NonSDK Verify (TEAMNSDK01)/OU=TEAMNSDK01/O=XCLoom maintainers/C=US" \
  >/dev/null 2>&1

"$binary_path" sign \
  --cert "$cert_pem" \
  --key "$key_pem" \
  --team-id TEAMNSDK01 \
  --json "${tmp_root}/VerifyApp.app" > "${tmp_root}/sign.json"

"$binary_path" sign \
  --verify-only \
  --json "${tmp_root}/VerifyApp.app" > "${tmp_root}/sign_verify.json"

python3 - "${tmp_root}/sign.json" "${tmp_root}/sign_verify.json" <<'PY' || fail "xcloom sign verification failed"
import json, sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
v = json.load(open(sys.argv[2], encoding="utf-8"))
assert s.get("ok", True) is not False, f"sign failed: {s}"
assert v.get("ok", True) is not False, f"sign --verify-only failed: {v}"
v_raw = json.dumps(v).lower()
assert "valid" in v_raw or "verified" in v_raw or "ok" in v_raw, f"unexpected verify output: {v}"
PY
pass "xcloom sign + --verify-only signed and verified arm64 .app bundle without Keychain"

# Package VerifyApp.app into VerifyApp.ipa for preflight, xray, and upload-asc checks.
ipa_path="${tmp_root}/VerifyApp.ipa"
python3 - "${tmp_root}/VerifyApp.app" "$ipa_path" <<'PY'
import os, sys, zipfile
app_dir, out_ipa = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out_ipa, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for dirpath, _, filenames in os.walk(app_dir):
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, os.path.dirname(app_dir))
            zf.write(full, os.path.join("Payload", rel))
PY

# ---------------------------------------------------------------------------
# Check 3: `xcloom preflight`
# ---------------------------------------------------------------------------
preflight_rc=0
"$binary_path" preflight --method app-store --json "$ipa_path" > "${tmp_root}/preflight.json" || preflight_rc=$?
python3 - "${tmp_root}/preflight.json" "$preflight_rc" <<'PY' || fail "xcloom preflight JSON inspection failed"
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
raw = json.dumps(doc)
assert "dev.xcloom.nonsdkverify" in raw, f"preflight did not extract bundle id: {raw[:400]}"
issues = doc.get("issues", [])
assert isinstance(issues, list), f"missing issues array in preflight output: {doc}"
findings_252 = [i for i in issues if str(i.get("code", "")).startswith("XCLOOM-252-")]
assert not findings_252, f"unexpected Guideline 2.5.2 findings on clean fixture: {findings_252}"
PY
pass "xcloom preflight inspected .ipa (bundle id extracted, zero 2.5.2 residue)"

# ---------------------------------------------------------------------------
# Check 4: `xcloom xray`
# ---------------------------------------------------------------------------
"$binary_path" xray --summary --json "$ipa_path" > "${tmp_root}/xray.json"
python3 - "${tmp_root}/xray.json" <<'PY' || fail "xcloom xray JSON inspection failed"
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert doc.get("ok", True) is not False, f"xray returned error: {doc}"
# Ensure real non-zero byte counts were computed from the IPA.
def find_positive_bytes(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (int, float)) and v > 0 and ("byte" in k.lower() or "size" in k.lower()):
                return True
            if find_positive_bytes(v):
                return True
    elif isinstance(obj, list):
        return any(find_positive_bytes(x) for x in obj)
    return False
assert find_positive_bytes(doc), f"xray report contained no positive size metrics: {doc}"
PY
pass "xcloom xray --summary analyzed .ipa size and assets"

# ---------------------------------------------------------------------------
# Check 5: `xcloom symbolicate` (raw address + .ips crash report)
# ---------------------------------------------------------------------------
"$binary_path" symbolicate \
  --dsym "${tmp_root}/VerifyApp.app.dSYM" \
  --addr 0x100004010 \
  --load-addr 0x100000000 \
  --json > "${tmp_root}/sym_addr.json"

"$binary_path" symbolicate \
  --dsym "${tmp_root}/VerifyApp.app.dSYM" \
  --crash "${tmp_root}/crash.ips" \
  --json > "${tmp_root}/sym_crash.json"

python3 - "${tmp_root}/sym_addr.json" "${tmp_root}/sym_crash.json" <<'PY' || fail "xcloom symbolicate verification failed"
import json, sys
addr_doc = json.load(open(sys.argv[1], encoding="utf-8"))
crash_doc = json.load(open(sys.argv[2], encoding="utf-8"))
assert "verify_nonsdk_entry" in json.dumps(addr_doc), f"address did not symbolicate to verify_nonsdk_entry: {addr_doc}"
assert "verify_nonsdk_entry" in json.dumps(crash_doc), f".ips crash did not symbolicate to verify_nonsdk_entry: {crash_doc}"
PY
pass "xcloom symbolicate resolved both raw address and .ips crash report against arm64 dSYM"

# ---------------------------------------------------------------------------
# Check 6: `xcloom upload-asc --dry-run`
# ---------------------------------------------------------------------------
# A self-signed cert without an Apple distribution provisioning profile must be
# detected as an upload blocker (fail-closed) while returning a valid dry_run plan.
upload_rc=0
"$binary_path" upload-asc --dry-run --json "$ipa_path" > "${tmp_root}/upload_dry.json" || upload_rc=$?
python3 - "${tmp_root}/upload_dry.json" "$upload_rc" <<'PY' || fail "xcloom upload-asc --dry-run verification failed"
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert doc.get("status") == "dry_run", f"expected status=dry_run: {doc}"
assert doc.get("mode") == "upload-asc", f"expected mode=upload-asc: {doc}"
assert doc.get("bundle_id") == "dev.xcloom.nonsdkverify", f"unexpected bundle_id: {doc}"
assert doc.get("short_version") == "1.0.0", f"unexpected short_version: {doc}"
assert doc.get("build_number") == "1", f"unexpected build_number: {doc}"
checks = doc.get("checks", {})
assert checks.get("guideline_2_5_2") == "passed", f"expected guideline_2_5_2=passed: {doc}"
assert checks.get("signing") == "failed", f"expected fail-closed signing gate on self-signed cert without Apple profile: {doc}"
assert doc.get("would_upload") is False, f"self-signed IPA without profile must NOT report would_upload=true: {doc}"
PY
pass "xcloom upload-asc --dry-run parsed IPA metadata, passed 2.5.2, and enforced fail-closed signing gate"

# ---------------------------------------------------------------------------
# Check 7: Live loopback `xcloom cas serve` PUT+GET roundtrip + `xcloom cas-serve` UDS check
# ---------------------------------------------------------------------------
cas_storage="${tmp_root}/cas-storage"
cas_ready="${tmp_root}/cas-ready.json"
cas_token="cas_verify_token_8a7b6c5d4e3f"
src_cas_dir="${tmp_root}/cas-src"
dst_cas_dir="${tmp_root}/cas-dst"
mkdir -p "$cas_storage" "${src_cas_dir}/clang" "$dst_cas_dir"

"$binary_path" cas serve \
  --listen 127.0.0.1:0 \
  --storage-dir "$cas_storage" \
  --token "$cas_token" \
  --ready-file "$cas_ready" \
  >"${tmp_root}/cas_http.log" 2>&1 &
cas_http_pid=$!

for _ in $(seq 1 100); do
  [[ -s "$cas_ready" ]] && break
  if ! kill -0 "$cas_http_pid" 2>/dev/null; then
    echo "verify-linux-nonsdk: cas serve exited prematurely:" >&2
    cat "${tmp_root}/cas_http.log" >&2 || true
    fail "xcloom cas serve failed to start"
  fi
  sleep 0.1
done
[[ -s "$cas_ready" ]] || fail "xcloom cas serve did not write ready file"

cas_base_url="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["base_url"])' "$cas_ready")"
curl -fsS --max-time 5 "${cas_base_url}/health" > "${tmp_root}/cas_health.json"
python3 - "${tmp_root}/cas_health.json" <<'PY' || fail "cas serve /health invalid"
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
assert doc.get("ok") is True and doc.get("service") == "xcloom-cas", f"bad /health: {doc}"
PY

scope_hex="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
blob_name="fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210.o"
printf 'xcloom-linux-nonsdk-cas-roundtrip-payload-v1\n' > "${src_cas_dir}/clang/${blob_name}"

# Unauthorized PUT must fail closed with 401.
unauth_code="$(curl -sS -o /dev/null -w '%{http_code}' -X PUT \
  -H "Content-Type: application/json" \
  --data "{\"scope_key\":\"${scope_hex}\",\"updated_at\":0,\"entries\":[]}" \
  "${cas_base_url}/v1/direct-cas/manifest/${scope_hex}")"
[[ "$unauth_code" == "401" ]] || fail "expected 401 on unauthenticated CAS PUT, got ${unauth_code}"

# Real PUT + GET roundtrip via `xcloom cas sync-direct --push` and `--pull`.
"$binary_path" cas sync-direct \
  --cas-dir "$src_cas_dir" \
  --remote-cas "$cas_base_url" \
  --token "$cas_token" \
  --namespace nonsdk-verify \
  --scope "$scope_hex" \
  --push --json > "${tmp_root}/cas_push.json"

curl -fsS --max-time 5 \
  -H "Authorization: Bearer ${cas_token}" \
  -H "X-XCLoom-Namespace: nonsdk-verify" \
  "${cas_base_url}/v1/direct-cas/manifest/${scope_hex}" > "${tmp_root}/cas_manifest.json"
python3 - "${tmp_root}/cas_manifest.json" "$blob_name" <<'PY' || fail "CAS manifest GET did not contain pushed blob key"
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
keys = [e.get("key") for e in doc.get("entries", [])]
assert sys.argv[2] in keys, f"expected {sys.argv[2]} in manifest entries, got {doc}"
PY

"$binary_path" cas sync-direct \
  --cas-dir "$dst_cas_dir" \
  --remote-cas "$cas_base_url" \
  --token "$cas_token" \
  --namespace nonsdk-verify \
  --scope "$scope_hex" \
  --pull --json > "${tmp_root}/cas_pull.json"

cmp -s "${src_cas_dir}/clang/${blob_name}" "${dst_cas_dir}/clang/${blob_name}" \
  || fail "pulled CAS blob bytes do not match pushed payload"

# Also verify `xcloom cas-serve` binds and accepts connections on a Unix domain socket
# inside a private 0700 temp directory (short path kept well under 104-byte SUN_LEN).
uds_base="${TMPDIR:-/tmp}"
uds_base="${uds_base%/}"
if [[ ${#uds_base} -gt 80 ]]; then
  uds_base="/tmp"
fi
uds_dir="$(umask 077; mktemp -d "${uds_base}/xcs.XXXXXX")"
chmod 700 "$uds_dir"
uds_sock="${uds_dir}/c.sock"
l1_dir="${tmp_root}/cas-l1"
mkdir -p "$l1_dir"
"$binary_path" cas-serve --socket-path "$uds_sock" --l1-dir "$l1_dir" >"${tmp_root}/cas_uds.log" 2>&1 &
cas_uds_pid=$!

for _ in $(seq 1 50); do
  [[ -S "$uds_sock" ]] && break
  if ! kill -0 "$cas_uds_pid" 2>/dev/null; then
    echo "verify-linux-nonsdk: cas-serve exited prematurely:" >&2
    cat "${tmp_root}/cas_uds.log" >&2 || true
    fail "xcloom cas-serve failed to bind Unix socket"
  fi
  sleep 0.1
done
[[ -S "$uds_sock" ]] || fail "xcloom cas-serve did not create Unix socket at ${uds_sock}"
python3 - "$uds_sock" <<'PY' || fail "failed to connect to xcloom cas-serve Unix socket"
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(3.0)
s.connect(sys.argv[1])
s.close()
PY
pass "xcloom cas serve (HTTP PUT+GET roundtrip + 401 auth) and cas-serve (Unix socket bind/connect) verified"

if [[ "$host_os" == "Linux" ]]; then
  echo "ALL 7 NON-SDK CAPABILITIES VERIFIED ON LINUX (${host_arch})"
else
  echo "ALL 7 HARNESS CHECKS PASSED ON ${host_os} (${host_arch}) [--host-smoke ONLY; NOT LINUX VERIFICATION]"
fi
