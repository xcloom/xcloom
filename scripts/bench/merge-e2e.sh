#!/usr/bin/env bash
# End-to-end verification for Stage 1 semantic merge (`xcloom merge pbxproj`,
# `xcloom merge xcstrings`, `xcloom merge install-git-driver`, and `xcloom merge verify`).
#
# Suite 1 (always runs, self-contained, offline):
#   1. Generates a real multi-target Xcode iOS project (CoreKit framework + MergeDemoApp app +
#      Features group + Localizable.xcstrings) in an internal-disk temp dir.
#   2. Creates 3 concurrent feature branches that simultaneously add, delete, and rename Swift
#      files in the same PBXGroup / PBXSourcesBuildPhase and edit Localizable.xcstrings.
#   3. Proves baseline raw `git merge` (without xcloom) FAILS with `.pbxproj` conflicts.
#   4. Installs xcloom's git merge drivers (`xcloom merge install-git-driver`) and merges all
#      3 branches -> proves 0 conflicts in `.pbxproj` and `.xcstrings`.
#   5. Runs `xcloom merge verify --json` (0 integrity violations) and Apple `plutil -lint`.
#   6. Runs real `xcodebuild build` under a scrubbed environment (`CODE_SIGNING_ALLOWED=NO`,
#      `generic/platform=iOS Simulator`, 0 simulators booted) and verifies the resulting arm64
#      Mach-O binaries contain compiled symbols from all 3 merged branches.
#
# Suite 2 (optional, real open-source Xcode project: `--with-oss` or `--oss-repo DIR`):
#   Repeats the baseline-conflict -> xcloom-semantic-merge -> merge-verify -> real-xcodebuild
#   Mach-O check on a pinned open-source Xcode project (default: apple/sample-food-truck at
#   3954a769e99f3cc53297d94f2b960ceb2665b3d6) under untrusted-build isolation.
#
# Usage:
#   bash scripts/bench/merge-e2e.sh [options]
#
# Options:
#   --xcloom BIN            xcloom binary (default: $XCLOOM_BIN or build release xcloom-cli)
#   --with-oss              also run Suite 2 on apple/sample-food-truck @ 3954a769e99f...
#   --oss-repo DIR          also run Suite 2 on an existing local git checkout of an OSS repo
#   --oss-url URL           git URL for Suite 2 (default: https://github.com/apple/sample-food-truck)
#   --oss-commit SHA        pinned commit SHA for Suite 2 (default: 3954a769e99f3cc53297d94f2b960ceb2665b3d6)
#   --oss-xcodeproj NAME    .xcodeproj path relative to OSS repo root (default: Food Truck.xcodeproj)
#   --oss-scheme NAME       Xcode scheme for OSS repo (default: Food Truck)
#   --keep                  keep temporary workspace on exit for inspection
#
# Cleanup behavior: on exit 0 (without --keep), the /tmp/xcloom-merge-e2e.* workspace is deleted
# automatically. On non-zero exit, the workspace (including any Suite 2 checkout, DerivedData, and
# failing merge logs) is intentionally preserved and its path is printed to stderr for debugging;
# delete that printed /tmp/xcloom-merge-e2e.* directory manually after inspection.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

XCLOOM_BIN="${XCLOOM_BIN:-}"
WITH_OSS=0
OSS_REPO=""
OSS_URL="https://github.com/apple/sample-food-truck"
OSS_COMMIT="3954a769e99f3cc53297d94f2b960ceb2665b3d6"
OSS_XCODEPROJ="Food Truck.xcodeproj"
OSS_SCHEME="Food Truck"
KEEP=0

while [ $# -gt 0 ]; do
  case "$1" in
    --xcloom) XCLOOM_BIN="$2"; shift 2 ;;
    --with-oss) WITH_OSS=1; shift ;;
    --oss-repo) WITH_OSS=1; OSS_REPO="$2"; shift 2 ;;
    --oss-url) WITH_OSS=1; OSS_URL="$2"; shift 2 ;;
    --oss-commit) WITH_OSS=1; OSS_COMMIT="$2"; shift 2 ;;
    --oss-xcodeproj) OSS_XCODEPROJ="$2"; shift 2 ;;
    --oss-scheme) OSS_SCHEME="$2"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    -h|--help) sed -n '2,36p' "$0"; exit 0 ;;
    *) echo "merge-e2e: unknown option: $1" >&2; exit 2 ;;
  esac
done

for tool in git xcodegen xcodebuild plutil python3 file nm; do
  command -v "$tool" >/dev/null || { echo "merge-e2e: missing required tool: $tool" >&2; exit 1; }
done

if [ -z "$XCLOOM_BIN" ]; then
  DEFAULT_BIN="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/release/xcloom"
  if [ -x "$DEFAULT_BIN" ]; then
    XCLOOM_BIN="$DEFAULT_BIN"
  else
    echo "[merge-e2e] building release xcloom (cargo build --release -p xcloom-cli --jobs 4)..." >&2
    (cd "$REPO_ROOT" && cargo build --release -p xcloom-cli --jobs 4)
    XCLOOM_BIN="$DEFAULT_BIN"
  fi
fi

[ -x "$XCLOOM_BIN" ] || { echo "merge-e2e: xcloom binary not executable: $XCLOOM_BIN" >&2; exit 1; }
XCLOOM_BIN="$(cd "$(dirname "$XCLOOM_BIN")" && pwd -P)/$(basename "$XCLOOM_BIN")"

# Keep all temporary repos, merges, and DerivedData on the internal disk under /tmp.
WORK_ROOT="$(mktemp -d "/tmp/xcloom-merge-e2e.XXXXXX")"
WORK_ROOT="$(cd "$WORK_ROOT" && pwd -P)"
cleanup() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "ERROR: merge-e2e.sh failed (rc=$rc); preserving workspace and logs at: $WORK_ROOT" >&2
  elif [ "$KEEP" = 0 ]; then
    rm -rf "$WORK_ROOT"
  else
    echo "[merge-e2e] kept temp workspace: $WORK_ROOT" >&2
  fi
}
trap cleanup EXIT

# Put a dedicated bin shim on PATH for git merge driver invocations so git executes our exact binary.
SHIM_BIN="$WORK_ROOT/bin"
GIT_HOME="$WORK_ROOT/git-home"
mkdir -p "$SHIM_BIN" "$GIT_HOME"
ln -sf "$XCLOOM_BIN" "$SHIM_BIN/xcloom"

# Scrubbed git invocation for untrusted repositories: no GH_TOKEN, ~/.netrc, credential helpers, or repo hooks.
untrusted_git() {
  env -i PATH="/usr/bin:/bin:/usr/sbin:/sbin" HOME="$GIT_HOME" GIT_TERMINAL_PROMPT=0 \
    git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.sshCommand=false "$@"
}
untrusted_git_with_shim() {
  env -i PATH="$SHIM_BIN:/usr/bin:/bin:/usr/sbin:/sbin" HOME="$GIT_HOME" GIT_TERMINAL_PROMPT=0 \
    git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.sshCommand=false "$@"
}

XCODE_VER="$(xcodebuild -version | tr '\n' ' ' | sed 's/ *$//')"
MODEL="$(sysctl -n hw.model 2>/dev/null || echo unknown)"
CHIP="$(sysctl -n machdep.cpu.brand_string 2>/dev/null || echo unknown)"
MACOS_VER="$(sw_vers -productVersion 2>/dev/null || echo unknown) ($(sw_vers -buildVersion 2>/dev/null || echo unknown))"

echo "=== xcloom Stage 1 semantic merge E2E ==="
echo "xcloom:  $("$XCLOOM_BIN" --version)"
echo "machine: $MODEL ($CHIP), macOS $MACOS_VER, $XCODE_VER"
echo "uptime (start): $(uptime)"

# ---------------------------------------------------------------------------
# Python helper: authentic Xcode-style `.pbxproj` file add / delete / rename.
# Works on both generated projects and real open-source `.xcodeproj` bundles.
# ---------------------------------------------------------------------------
PBX_MUTATE="$WORK_ROOT/pbx_mutate.py"
cat >"$PBX_MUTATE" <<'PY'
import hashlib
import os
import re
import sys

def hex24(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24].upper()

def read_text(p: str) -> str:
    with open(p, "r", encoding="utf-8") as f:
        return f.read()

def write_text(p: str, s: str) -> None:
    with open(p, "w", encoding="utf-8") as f:
        f.write(s)

def find_section_insert_pos(text: str, section: str, at_top: bool = True) -> int:
    marker = f"/* Begin {section} section */\n"
    idx = text.find(marker)
    if idx < 0:
        raise RuntimeError(f"missing section: {section}")
    if at_top:
        return idx + len(marker)
    end_marker = f"/* End {section} section */"
    end_idx = text.find(end_marker, idx)
    if end_idx < 0:
        raise RuntimeError(f"missing end of section: {section}")
    return end_idx

def find_group_children_open(text: str, group_name: str) -> int:
    # Match a PBXGroup whose path or name equals group_name (quoted or unquoted).
    sec_start = text.find("/* Begin PBXGroup section */")
    sec_end = text.find("/* End PBXGroup section */", sec_start)
    if sec_start < 0 or sec_end < 0:
        raise RuntimeError("missing PBXGroup section")
    sec = text[sec_start:sec_end]
    # Find each group block: <24hex> /* ... */ = { ... };
    pat = re.compile(r"([0-9A-F]{24})\s*(?:/\*[^*]*\*/\s*)?=\s*\{(.*?)\n\t\t\};", re.S)
    for m in pat.finditer(sec):
        body = m.group(2)
        if "isa = PBXGroup;" not in body:
            continue
        p_match = re.search(r'(?:path|name)\s*=\s*(?:"([^"]+)"|([^;\s]+));', body)
        comment_hit = f"/* {group_name} */" in m.group(0).split("=", 1)[0]
        attr_hit = False
        if p_match:
            val = p_match.group(1) or p_match.group(2)
            if val == group_name or os.path.basename(val) == group_name:
                attr_hit = True
        if attr_hit or comment_hit:
            cm = re.search(r"children\s*=\s*\(\n", body)
            if cm:
                return sec_start + m.start(2) + cm.end()
    raise RuntimeError(f"PBXGroup not found: {group_name}")

def find_sources_phase_files_open(text: str, target_name: str) -> int:
    # Locate target's PBXNativeTarget -> buildPhases -> PBXSourcesBuildPhase ID -> files = (\n
    nt_start = text.find("/* Begin PBXNativeTarget section */")
    nt_end = text.find("/* End PBXNativeTarget section */", nt_start)
    if nt_start < 0 or nt_end < 0:
        raise RuntimeError("missing PBXNativeTarget section")
    nt_sec = text[nt_start:nt_end]
    pat = re.compile(r"([0-9A-F]{24})\s*(?:/\*[^*]*\*/\s*)?=\s*\{(.*?)\n\t\t\};", re.S)
    sources_phase_id = None
    for m in pat.finditer(nt_sec):
        body = m.group(2)
        nm = re.search(r'name\s*=\s*(?:"([^"]+)"|([^;\s]+));', body)
        if not nm:
            continue
        name = nm.group(1) or nm.group(2)
        if name != target_name:
            continue
        bm = re.search(r"buildPhases\s*=\s*\((.*?)\);", body, re.S)
        if not bm:
            raise RuntimeError(f"no buildPhases in target {target_name}")
        for pm in re.finditer(r"([0-9A-F]{24})\s*/\*\s*Sources\s*\*/", bm.group(1)):
            sources_phase_id = pm.group(1)
            break
        if not sources_phase_id:
            # Fallback: check which phase IDs exist in PBXSourcesBuildPhase section
            sp_start = text.find("/* Begin PBXSourcesBuildPhase section */")
            sp_end = text.find("/* End PBXSourcesBuildPhase section */", sp_start)
            sp_sec = text[sp_start:sp_end]
            for pm in re.finditer(r"([0-9A-F]{24})", bm.group(1)):
                if f"{pm.group(1)} " in sp_sec or f"{pm.group(1)}\t" in sp_sec:
                    sources_phase_id = pm.group(1)
                    break
        break
    if not sources_phase_id:
        raise RuntimeError(f"Sources build phase not found for target: {target_name}")

    sp_start = text.find("/* Begin PBXSourcesBuildPhase section */")
    sp_end = text.find("/* End PBXSourcesBuildPhase section */", sp_start)
    sp_sec = text[sp_start:sp_end]
    m = re.search(rf"{sources_phase_id}\b.*?files\s*=\s*\(\n", sp_sec, re.S)
    if not m:
        raise RuntimeError(f"files list not found in PBXSourcesBuildPhase {sources_phase_id}")
    return sp_start + m.end()

def add_swift(pbx_path: str, target_name: str, group_name: str, filename: str, rel_path: str, seed: str) -> None:
    text = read_text(pbx_path)
    fr_id = hex24(f"fileref:{seed}:{rel_path}")
    bf_id = hex24(f"buildfile:{seed}:{rel_path}")

    bf_line = f"\t\t{bf_id} /* {filename} in Sources */ = {{isa = PBXBuildFile; fileRef = {fr_id} /* {filename} */; }};\n"
    fr_line = f"\t\t{fr_id} /* {filename} */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = {rel_path}; sourceTree = \"<group>\"; }};\n"
    child_line = f"\t\t\t\t{fr_id} /* {filename} */,\n"
    phase_line = f"\t\t\t\t{bf_id} /* {filename} in Sources */,\n"

    # Insert in reverse-offset order? Re-locate each time so offsets stay exact.
    pos = find_section_insert_pos(text, "PBXBuildFile", at_top=True)
    text = text[:pos] + bf_line + text[pos:]

    pos = find_section_insert_pos(text, "PBXFileReference", at_top=True)
    text = text[:pos] + fr_line + text[pos:]

    pos = find_group_children_open(text, group_name)
    text = text[:pos] + child_line + text[pos:]

    pos = find_sources_phase_files_open(text, target_name)
    text = text[:pos] + phase_line + text[pos:]

    write_text(pbx_path, text)

def find_fileref_id(text: str, filename: str) -> str:
    sec_start = text.find("/* Begin PBXFileReference section */")
    sec_end = text.find("/* End PBXFileReference section */", sec_start)
    sec = text[sec_start:sec_end]
    # Match line containing path = filename or path = ".../filename"
    for line in sec.splitlines():
        if f"path = {filename};" in line or f'path = "{filename}";' in line or f"/{filename};" in line or f'/{filename}";' in line:
            m = re.match(r"\s*([0-9A-F]{24})\b", line)
            if m:
                return m.group(1)
    raise RuntimeError(f"PBXFileReference not found for: {filename}")

def delete_swift(pbx_path: str, filename: str) -> None:
    text = read_text(pbx_path)
    fr_id = find_fileref_id(text, filename)
    # Find all PBXBuildFile IDs referencing fr_id
    bf_ids = re.findall(rf"^\s*([0-9A-F]{{24}})\b[^\n]*fileRef\s*=\s*{fr_id}\b", text, re.M)
    ids_to_drop = set([fr_id] + bf_ids)
    out_lines = []
    for line in text.splitlines(keepends=True):
        if any(oid in line for oid in ids_to_drop):
            continue
        out_lines.append(line)
    write_text(pbx_path, "".join(out_lines))

def rename_swift(pbx_path: str, old_filename: str, new_filename: str) -> None:
    text = read_text(pbx_path)
    fr_id = find_fileref_id(text, old_filename)
    # Update path/name and inline comments on lines referencing fr_id or its build files
    bf_ids = re.findall(rf"^\s*([0-9A-F]{{24}})\b[^\n]*fileRef\s*=\s*{fr_id}\b", text, re.M)
    target_ids = set([fr_id] + bf_ids)
    out_lines = []
    for line in text.splitlines(keepends=True):
        if any(oid in line for oid in target_ids):
            line = line.replace(old_filename, new_filename)
        out_lines.append(line)
    write_text(pbx_path, "".join(out_lines))

if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "add":
        add_swift(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6], sys.argv[7])
    elif cmd == "delete":
        delete_swift(sys.argv[2], sys.argv[3])
    elif cmd == "rename":
        rename_swift(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        raise SystemExit(f"unknown subcommand: {cmd}")
PY

# ---------------------------------------------------------------------------
# Suite 1: Self-contained multi-target Xcode project (3 concurrent branches)
# ---------------------------------------------------------------------------
echo ""
echo "--- Suite 1: Self-contained multi-target Xcode project (3 concurrent branches) ---"

S1_ORIGIN="$WORK_ROOT/s1-origin"
mkdir -p "$S1_ORIGIN/CoreKit" "$S1_ORIGIN/MergeDemoApp/Features"

cat >"$S1_ORIGIN/project.yml" <<'YAML'
name: MergeDemoApp
options:
  bundleIdPrefix: com.xcloom.mergee2e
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
    settings:
      base:
        DEFINES_MODULE: "YES"
        PRODUCT_BUNDLE_IDENTIFIER: com.xcloom.mergee2e.corekit
        INFOPLIST_FILE: CoreKit/Info.plist
  MergeDemoApp:
    type: application
    platform: iOS
    sources:
      - path: MergeDemoApp
    dependencies:
      - target: CoreKit
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.xcloom.mergee2e.app
        INFOPLIST_FILE: MergeDemoApp/Info.plist
schemes:
  MergeDemoApp:
    build:
      targets:
        CoreKit: all
        MergeDemoApp: all
YAML

cat >"$S1_ORIGIN/CoreKit/Info.plist" <<'PLIST'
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

cat >"$S1_ORIGIN/MergeDemoApp/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleName</key>
  <string>MergeDemoApp</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0</string>
  <key>CFBundleVersion</key>
  <string>1</string>
</dict>
</plist>
PLIST

cat >"$S1_ORIGIN/CoreKit/CoreBase.swift" <<'SWIFT'
import Foundation

public enum CoreBase {
    public static func version() -> String { "1.0" }
}
SWIFT

cat >"$S1_ORIGIN/MergeDemoApp/AppMain.swift" <<'SWIFT'
import Foundation
import CoreKit

@main
struct MergeDemoEntry {
    static func main() {
        _ = CoreBase.version()
    }
}
SWIFT

cat >"$S1_ORIGIN/MergeDemoApp/Features/LegacyOne.swift" <<'SWIFT'
public enum LegacyOne { public static let id = 1 }
SWIFT
cat >"$S1_ORIGIN/MergeDemoApp/Features/LegacyTwo.swift" <<'SWIFT'
public enum LegacyTwo { public static let id = 2 }
SWIFT
cat >"$S1_ORIGIN/MergeDemoApp/Features/LegacyThree.swift" <<'SWIFT'
public enum LegacyThree { public static let id = 3 }
SWIFT
cat >"$S1_ORIGIN/MergeDemoApp/Features/RenameTargetA.swift" <<'SWIFT'
public enum RenameTargetA { public static func tag() -> String { "rename-a" } }
SWIFT
cat >"$S1_ORIGIN/MergeDemoApp/Features/RenameTargetB.swift" <<'SWIFT'
public enum RenameTargetB { public static func tag() -> String { "rename-b" } }
SWIFT

cat >"$S1_ORIGIN/MergeDemoApp/Localizable.xcstrings" <<'JSON'
{
  "sourceLanguage": "en",
  "strings": {
    "app.title": {
      "localizations": {
        "en": {
          "stringUnit": {
            "state": "translated",
            "value": "MergeDemo"
          }
        }
      }
    }
  },
  "version": "1.0"
}
JSON

(cd "$S1_ORIGIN" && xcodegen generate --spec project.yml >/dev/null)
git -C "$S1_ORIGIN" init -q -b main
git -C "$S1_ORIGIN" config user.name "Merge E2E"
git -C "$S1_ORIGIN" config user.email "merge-e2e@example.invalid"
git -C "$S1_ORIGIN" add -A
git -C "$S1_ORIGIN" commit -q -m "base project"

# Branch A: add AlphaFeature + CoreAlpha, delete LegacyOne, rename RenameTargetA -> RenamedByA, edit xcstrings
git -C "$S1_ORIGIN" checkout -q -b branch-a main
cat >"$S1_ORIGIN/MergeDemoApp/Features/AlphaFeature.swift" <<'SWIFT'
import CoreKit
public enum AlphaFeature { public static func marker() -> String { CoreAlpha.marker() + ":alpha" } }
SWIFT
cat >"$S1_ORIGIN/CoreKit/CoreAlpha.swift" <<'SWIFT'
public enum CoreAlpha { public static func marker() -> String { "core-alpha" } }
SWIFT
rm -f "$S1_ORIGIN/MergeDemoApp/Features/LegacyOne.swift"
mv "$S1_ORIGIN/MergeDemoApp/Features/RenameTargetA.swift" "$S1_ORIGIN/MergeDemoApp/Features/RenamedByA.swift"
cat >"$S1_ORIGIN/MergeDemoApp/Features/RenamedByA.swift" <<'SWIFT'
public enum RenamedByA { public static func tag() -> String { "renamed-by-a" } }
SWIFT
python3 -I "$PBX_MUTATE" add "$S1_ORIGIN/MergeDemoApp.xcodeproj/project.pbxproj" MergeDemoApp Features AlphaFeature.swift AlphaFeature.swift branch-a
python3 -I "$PBX_MUTATE" add "$S1_ORIGIN/MergeDemoApp.xcodeproj/project.pbxproj" CoreKit CoreKit CoreAlpha.swift CoreAlpha.swift branch-a
python3 -I "$PBX_MUTATE" delete "$S1_ORIGIN/MergeDemoApp.xcodeproj/project.pbxproj" LegacyOne.swift
python3 -I "$PBX_MUTATE" rename "$S1_ORIGIN/MergeDemoApp.xcodeproj/project.pbxproj" RenameTargetA.swift RenamedByA.swift
python3 -I - "$S1_ORIGIN/MergeDemoApp/Localizable.xcstrings" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d["strings"]["app.title"]["localizations"]["zh-Hans"] = {"stringUnit": {"state": "translated", "value": "合并演示"}}
d["strings"]["feature.alpha"] = {"localizations": {"en": {"stringUnit": {"state": "translated", "value": "Alpha"}}}}
json.dump(d, open(p, "w"), indent=2, sort_keys=True, ensure_ascii=False)
open(p, "a").write("\n")
PY
git -C "$S1_ORIGIN" add -A
git -C "$S1_ORIGIN" commit -q -m "branch-a: add alpha, delete legacy1, rename A"

# Branch B: add BetaFeature + CoreBeta, delete LegacyTwo, rename RenameTargetB -> RenamedByB, edit xcstrings
git -C "$S1_ORIGIN" checkout -q -b branch-b main
cat >"$S1_ORIGIN/MergeDemoApp/Features/BetaFeature.swift" <<'SWIFT'
import CoreKit
public enum BetaFeature { public static func marker() -> String { CoreBeta.marker() + ":beta" } }
SWIFT
cat >"$S1_ORIGIN/CoreKit/CoreBeta.swift" <<'SWIFT'
public enum CoreBeta { public static func marker() -> String { "core-beta" } }
SWIFT
rm -f "$S1_ORIGIN/MergeDemoApp/Features/LegacyTwo.swift"
mv "$S1_ORIGIN/MergeDemoApp/Features/RenameTargetB.swift" "$S1_ORIGIN/MergeDemoApp/Features/RenamedByB.swift"
cat >"$S1_ORIGIN/MergeDemoApp/Features/RenamedByB.swift" <<'SWIFT'
public enum RenamedByB { public static func tag() -> String { "renamed-by-b" } }
SWIFT
python3 -I "$PBX_MUTATE" add "$S1_ORIGIN/MergeDemoApp.xcodeproj/project.pbxproj" MergeDemoApp Features BetaFeature.swift BetaFeature.swift branch-b
python3 -I "$PBX_MUTATE" add "$S1_ORIGIN/MergeDemoApp.xcodeproj/project.pbxproj" CoreKit CoreKit CoreBeta.swift CoreBeta.swift branch-b
python3 -I "$PBX_MUTATE" delete "$S1_ORIGIN/MergeDemoApp.xcodeproj/project.pbxproj" LegacyTwo.swift
python3 -I "$PBX_MUTATE" rename "$S1_ORIGIN/MergeDemoApp.xcodeproj/project.pbxproj" RenameTargetB.swift RenamedByB.swift
python3 -I - "$S1_ORIGIN/MergeDemoApp/Localizable.xcstrings" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d["strings"]["app.title"]["localizations"]["ja"] = {"stringUnit": {"state": "translated", "value": "マージデモ"}}
d["strings"]["feature.beta"] = {"localizations": {"en": {"stringUnit": {"state": "translated", "value": "Beta"}}}}
json.dump(d, open(p, "w"), indent=2, sort_keys=True, ensure_ascii=False)
open(p, "a").write("\n")
PY
git -C "$S1_ORIGIN" add -A
git -C "$S1_ORIGIN" commit -q -m "branch-b: add beta, delete legacy2, rename B"

# Branch C: add GammaFeature, delete LegacyThree, edit xcstrings
git -C "$S1_ORIGIN" checkout -q -b branch-c main
cat >"$S1_ORIGIN/MergeDemoApp/Features/GammaFeature.swift" <<'SWIFT'
public enum GammaFeature { public static func marker() -> String { "gamma" } }
SWIFT
rm -f "$S1_ORIGIN/MergeDemoApp/Features/LegacyThree.swift"
python3 -I "$PBX_MUTATE" add "$S1_ORIGIN/MergeDemoApp.xcodeproj/project.pbxproj" MergeDemoApp Features GammaFeature.swift GammaFeature.swift branch-c
python3 -I "$PBX_MUTATE" delete "$S1_ORIGIN/MergeDemoApp.xcodeproj/project.pbxproj" LegacyThree.swift
python3 -I - "$S1_ORIGIN/MergeDemoApp/Localizable.xcstrings" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d["strings"]["app.title"]["localizations"]["fr"] = {"stringUnit": {"state": "translated", "value": "Demo Fusion"}}
d["strings"]["feature.gamma"] = {"localizations": {"en": {"stringUnit": {"state": "translated", "value": "Gamma"}}}}
json.dump(d, open(p, "w"), indent=2, sort_keys=True, ensure_ascii=False)
open(p, "a").write("\n")
PY
git -C "$S1_ORIGIN" add -A
git -C "$S1_ORIGIN" commit -q -m "branch-c: add gamma, delete legacy3"

git -C "$S1_ORIGIN" checkout -q main

# Step 1.1: Baseline raw git merge WITHOUT xcloom MUST FAIL with .pbxproj conflicts
S1_RAW="$WORK_ROOT/s1-raw"
git clone -q --no-hardlinks "$S1_ORIGIN" "$S1_RAW"
git -C "$S1_RAW" config user.name "Merge E2E"
git -C "$S1_RAW" config user.email "merge-e2e@example.invalid"
git -C "$S1_RAW" merge --no-edit origin/branch-a >/dev/null
RAW_RC=0
git -C "$S1_RAW" merge --no-edit origin/branch-b >"$WORK_ROOT/s1-raw-merge.log" 2>&1 || RAW_RC=$?
if [ "$RAW_RC" -eq 0 ]; then
  echo "ERROR: baseline raw git merge unexpectedly succeeded (must conflict on .pbxproj)" >&2
  exit 1
fi
PBX_CONFLICTS="$(grep -c '^<<<<<<<' "$S1_RAW/MergeDemoApp.xcodeproj/project.pbxproj" || true)"
XCS_CONFLICTS="$(grep -c '^<<<<<<<' "$S1_RAW/MergeDemoApp/Localizable.xcstrings" || true)"
if [ "$PBX_CONFLICTS" -eq 0 ]; then
  echo "ERROR: baseline raw git merge failed without .pbxproj conflict markers" >&2
  cat "$WORK_ROOT/s1-raw-merge.log" >&2
  exit 1
fi
echo "[PASS] 1.1 baseline raw git merge failed as expected (rc=$RAW_RC, pbxproj_conflict_hunks=$PBX_CONFLICTS, xcstrings_conflict_hunks=$XCS_CONFLICTS)"

# Step 1.2: Semantic merge WITH xcloom merge drivers -> 0 conflicts across all 3 branches
S1_XCLOOM="$WORK_ROOT/s1-xcloom"
git clone -q --no-hardlinks "$S1_ORIGIN" "$S1_XCLOOM"
git -C "$S1_XCLOOM" config user.name "Merge E2E"
git -C "$S1_XCLOOM" config user.email "merge-e2e@example.invalid"
"$XCLOOM_BIN" merge install-git-driver --repo "$S1_XCLOOM" --json >"$WORK_ROOT/s1-install-driver.json" 2>"$WORK_ROOT/s1-install-driver.stderr" || {
  echo "ERROR: xcloom merge install-git-driver failed in Suite 1 (see $WORK_ROOT/s1-install-driver.stderr)" >&2
  cat "$WORK_ROOT/s1-install-driver.stderr" >&2
  exit 1
}
git -C "$S1_XCLOOM" add .gitattributes
git -C "$S1_XCLOOM" commit -q -m "install xcloom git merge drivers"

PATH="$SHIM_BIN:$PATH" git -C "$S1_XCLOOM" merge --no-edit origin/branch-a >"$WORK_ROOT/s1-merge-a.log" 2>&1 || {
  echo "ERROR: Suite 1 semantic git merge origin/branch-a failed (log: $WORK_ROOT/s1-merge-a.log):" >&2
  cat "$WORK_ROOT/s1-merge-a.log" >&2
  exit 1
}
PATH="$SHIM_BIN:$PATH" git -C "$S1_XCLOOM" merge --no-edit origin/branch-b >"$WORK_ROOT/s1-merge-b.log" 2>&1 || {
  echo "ERROR: Suite 1 semantic git merge origin/branch-b failed (log: $WORK_ROOT/s1-merge-b.log):" >&2
  cat "$WORK_ROOT/s1-merge-b.log" >&2
  exit 1
}
PATH="$SHIM_BIN:$PATH" git -C "$S1_XCLOOM" merge --no-edit origin/branch-c >"$WORK_ROOT/s1-merge-c.log" 2>&1 || {
  echo "ERROR: Suite 1 semantic git merge origin/branch-c failed (log: $WORK_ROOT/s1-merge-c.log):" >&2
  cat "$WORK_ROOT/s1-merge-c.log" >&2
  exit 1
}

if grep -qE '^(<<<<<<<|=======|>>>>>>>)' "$S1_XCLOOM/MergeDemoApp.xcodeproj/project.pbxproj"; then
  echo "ERROR: conflict markers remain in merged project.pbxproj" >&2
  exit 1
fi
if grep -qE '^(<<<<<<<|=======|>>>>>>>)' "$S1_XCLOOM/MergeDemoApp/Localizable.xcstrings"; then
  echo "ERROR: conflict markers remain in merged Localizable.xcstrings" >&2
  exit 1
fi

# Verify merged content completeness (adds, deletes, renames, xcstrings)
python3 -I - "$S1_XCLOOM/MergeDemoApp.xcodeproj/project.pbxproj" "$S1_XCLOOM/MergeDemoApp/Localizable.xcstrings" <<'PY'
import json, sys
pbx = open(sys.argv[1], encoding="utf-8").read()
for must_have in [
    "AlphaFeature.swift", "CoreAlpha.swift", "RenamedByA.swift",
    "BetaFeature.swift", "CoreBeta.swift", "RenamedByB.swift",
    "GammaFeature.swift",
]:
    assert must_have in pbx, f"missing expected file in merged pbxproj: {must_have}"
for must_drop in [
    "LegacyOne.swift", "LegacyTwo.swift", "LegacyThree.swift",
    "RenameTargetA.swift", "RenameTargetB.swift",
]:
    assert must_drop not in pbx, f"deleted/renamed-away file still present in merged pbxproj: {must_drop}"

xcs = json.load(open(sys.argv[2], encoding="utf-8"))
locs = xcs["strings"]["app.title"]["localizations"]
for lang in ["en", "zh-Hans", "ja", "fr"]:
    assert lang in locs, f"missing merged locale {lang}: {list(locs.keys())}"
for key in ["app.title", "feature.alpha", "feature.beta", "feature.gamma"]:
    assert key in xcs["strings"], f"missing merged xcstrings key {key}"
PY
echo "[PASS] 1.2 xcloom semantic merge resolved branch-a + branch-b + branch-c with 0 conflicts (adds/deletes/renames + 4 locales)"

# Step 1.3: Integrity verification (`xcloom merge verify` + Apple `plutil -lint`)
"$XCLOOM_BIN" merge verify --json "$S1_XCLOOM/MergeDemoApp.xcodeproj/project.pbxproj" >"$WORK_ROOT/s1-verify.json"
python3 -I - "$WORK_ROOT/s1-verify.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("valid") is True, d
assert d.get("violation_count") == 0, d
print(f"[PASS] 1.3 xcloom merge verify: valid={d['valid']} objects={d['objects_total']} violations={d['violation_count']}")
PY
plutil -lint "$S1_XCLOOM/MergeDemoApp.xcodeproj/project.pbxproj" >/dev/null
echo "[PASS] 1.3b Apple plutil -lint: OK"

# Step 1.4: Real xcodebuild compile under scrubbed env (0 simulators booted) + Mach-O symbol check
S1_HOME="$WORK_ROOT/s1-home"
S1_TMP="$WORK_ROOT/s1-tmp"
S1_DD="$WORK_ROOT/s1-dd"
mkdir -p "$S1_HOME" "$S1_TMP"
(
  cd "$S1_XCLOOM"
  env -i HOME="$S1_HOME" TMPDIR="$S1_TMP" PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C \
    xcodebuild build \
      -project MergeDemoApp.xcodeproj \
      -scheme MergeDemoApp \
      -configuration Debug \
      -destination "generic/platform=iOS Simulator" \
      -derivedDataPath "$S1_DD" \
      CODE_SIGNING_ALLOWED=NO ARCHS=arm64 ONLY_ACTIVE_ARCH=YES \
      >"$WORK_ROOT/s1-xcodebuild.log" 2>&1
) || {
  echo "ERROR: real xcodebuild build failed on merged Suite 1 project:" >&2
  tail -n 40 "$WORK_ROOT/s1-xcodebuild.log" >&2
  exit 1
}

APP_BIN="$S1_DD/Build/Products/Debug-iphonesimulator/MergeDemoApp.app/MergeDemoApp"
APP_DEBUG_DYLIB="${APP_BIN}.debug.dylib"
FMWK_BIN="$S1_DD/Build/Products/Debug-iphonesimulator/CoreKit.framework/CoreKit"
[ -f "$APP_BIN" ] || { echo "ERROR: missing compiled app binary: $APP_BIN" >&2; exit 1; }
[ -f "$FMWK_BIN" ] || { echo "ERROR: missing compiled framework binary: $FMWK_BIN" >&2; exit 1; }
file "$APP_BIN" | grep -q "Mach-O 64-bit executable arm64" || { echo "ERROR: unexpected app binary type: $(file "$APP_BIN")" >&2; exit 1; }
file "$FMWK_BIN" | grep -q "Mach-O 64-bit dynamically linked shared library arm64" || { echo "ERROR: unexpected framework binary type: $(file "$FMWK_BIN")" >&2; exit 1; }

# Verify symbols from all 3 merged branches were compiled into the Mach-O binaries
# (Xcode 16+/27+ Debug builds place app code in <App>.debug.dylib when ENABLE_DEBUG_DYLIB=YES.)
APP_SYM_TARGET="$APP_BIN"
if [ -f "$APP_DEBUG_DYLIB" ]; then
  file "$APP_DEBUG_DYLIB" | grep -q "Mach-O 64-bit dynamically linked shared library arm64" || { echo "ERROR: unexpected debug dylib type: $(file "$APP_DEBUG_DYLIB")" >&2; exit 1; }
  APP_SYM_TARGET="$APP_DEBUG_DYLIB"
fi
nm -g "$APP_SYM_TARGET" 2>/dev/null | xcrun swift-demangle >"$WORK_ROOT/s1-app-syms.txt"
nm -g "$FMWK_BIN" 2>/dev/null | xcrun swift-demangle >"$WORK_ROOT/s1-fmwk-syms.txt"
for sym in AlphaFeature BetaFeature GammaFeature RenamedByA RenamedByB; do
  grep -q "$sym" "$WORK_ROOT/s1-app-syms.txt" || { echo "ERROR: symbol $sym missing from compiled MergeDemoApp Mach-O ($APP_SYM_TARGET)" >&2; exit 1; }
done
for sym in CoreAlpha CoreBeta; do
  grep -q "$sym" "$WORK_ROOT/s1-fmwk-syms.txt" || { echo "ERROR: symbol $sym missing from compiled CoreKit Mach-O" >&2; exit 1; }
done
echo "[PASS] 1.4 real xcodebuild build succeeded (rc=0) and arm64 Mach-O binaries link symbols from all 3 branches"

# ---------------------------------------------------------------------------
# Suite 2 (optional): Real open-source Xcode project (untrusted-build hygiene)
# ---------------------------------------------------------------------------
if [ "$WITH_OSS" = 1 ]; then
  echo ""
  echo "--- Suite 2: Real OSS Xcode project ($OSS_XCODEPROJ / $OSS_SCHEME) ---"
  S2_ORIGIN="$WORK_ROOT/s2-origin"
  if [ -n "$OSS_REPO" ]; then
    [ -d "$OSS_REPO/.git" ] || { echo "ERROR: --oss-repo is not a git repo: $OSS_REPO" >&2; exit 1; }
    untrusted_git clone -q --no-hardlinks "$OSS_REPO" "$S2_ORIGIN"
    OSS_PINNED_SHA="$(untrusted_git -C "$S2_ORIGIN" rev-parse HEAD)"
    echo "oss_source: local=$OSS_REPO commit=$OSS_PINNED_SHA"
  else
    untrusted_git clone -q "$OSS_URL" "$S2_ORIGIN"
    untrusted_git -C "$S2_ORIGIN" checkout -q "$OSS_COMMIT"
    OSS_PINNED_SHA="$(untrusted_git -C "$S2_ORIGIN" rev-parse HEAD)"
    echo "oss_source: url=$OSS_URL commit=$OSS_PINNED_SHA"
  fi
  untrusted_git -C "$S2_ORIGIN" checkout -q -B main
  untrusted_git -C "$S2_ORIGIN" config user.name "Merge E2E"
  untrusted_git -C "$S2_ORIGIN" config user.email "merge-e2e@example.invalid"

  S2_PBX="$S2_ORIGIN/$OSS_XCODEPROJ/project.pbxproj"
  [ -f "$S2_PBX" ] || { echo "ERROR: missing $S2_PBX" >&2; exit 1; }

  # Discover the first top-level Swift source PBXGroup whose directory exists at repo root
  S2_META="$(python3 -I - "$S2_PBX" "$OSS_SCHEME" "$S2_ORIGIN" <<'PY'
import os, re, sys
text = open(sys.argv[1], encoding="utf-8").read()
scheme = sys.argv[2]
repo_root = sys.argv[3]
# Find native target matching scheme (or first application target)
nt_start = text.find("/* Begin PBXNativeTarget section */")
nt_end = text.find("/* End PBXNativeTarget section */", nt_start)
nt_sec = text[nt_start:nt_end]
pat = re.compile(r"([0-9A-F]{24})\s*(?:/\*[^*]*\*/\s*)?=\s*\{(.*?)\n\t\t\};", re.S)
target_name = None
for m in pat.finditer(nt_sec):
    body = m.group(2)
    nm = re.search(r'name\s*=\s*(?:"([^"]+)"|([^;\s]+));', body)
    if not nm:
        continue
    name = nm.group(1) or nm.group(2)
    if name == scheme:
        target_name = name
        break
    if 'com.apple.product-type.application' in body and target_name is None:
        target_name = name
assert target_name, "no application target found"

# Find a PBXGroup that contains at least one .swift file and whose path exists at repo_root
g_start = text.find("/* Begin PBXGroup section */")
g_end = text.find("/* End PBXGroup section */", g_start)
g_sec = text[g_start:g_end]
group_name = None
group_path = None
for m in pat.finditer(g_sec):
    body = m.group(2)
    if "isa = PBXGroup;" not in body or ".swift" not in body:
        continue
    pm = re.search(r'path\s*=\s*(?:"([^"]+)"|([^;\s]+));', body)
    if pm:
        p = pm.group(1) or pm.group(2)
        if not p.startswith("..") and "/" not in p and os.path.isdir(os.path.join(repo_root, p)):
            group_name = p
            group_path = p
            break
assert group_name, "no top-level Swift PBXGroup found"
print(f"{target_name}\t{group_name}\t{group_path}")
PY
)"
  S2_TARGET="$(printf '%s' "$S2_META" | cut -f1)"
  S2_GROUP="$(printf '%s' "$S2_META" | cut -f2)"
  S2_GPATH="$(printf '%s' "$S2_META" | cut -f3)"
  echo "oss_target: target='$S2_TARGET' group='$S2_GROUP' dir='$S2_GPATH'"

  # Add two helper files on main so branch-a and branch-b can also test concurrent delete & rename on the real OSS pbxproj
  cat >"$S2_ORIGIN/$S2_GPATH/XCLoomOssLegacyA.swift" <<'SWIFT'
public enum XCLoomOssLegacyA { public static let v = 1 }
SWIFT
  cat >"$S2_ORIGIN/$S2_GPATH/XCLoomOssRenameB.swift" <<'SWIFT'
public enum XCLoomOssRenameB { public static func id() -> String { "orig" } }
SWIFT
  python3 -I "$PBX_MUTATE" add "$S2_PBX" "$S2_TARGET" "$S2_GROUP" XCLoomOssLegacyA.swift XCLoomOssLegacyA.swift oss-base-a
  python3 -I "$PBX_MUTATE" add "$S2_PBX" "$S2_TARGET" "$S2_GROUP" XCLoomOssRenameB.swift XCLoomOssRenameB.swift oss-base-b
  untrusted_git -C "$S2_ORIGIN" add -A
  untrusted_git -C "$S2_ORIGIN" commit -q -m "oss base fixtures"

  # oss-branch-a: add XCLoomOssAlpha.swift, delete XCLoomOssLegacyA.swift
  untrusted_git -C "$S2_ORIGIN" checkout -q -b oss-branch-a main
  cat >"$S2_ORIGIN/$S2_GPATH/XCLoomOssAlpha.swift" <<'SWIFT'
public enum XCLoomOssAlpha { public static func marker() -> String { "oss-alpha" } }
SWIFT
  rm -f "$S2_ORIGIN/$S2_GPATH/XCLoomOssLegacyA.swift"
  python3 -I "$PBX_MUTATE" add "$S2_PBX" "$S2_TARGET" "$S2_GROUP" XCLoomOssAlpha.swift XCLoomOssAlpha.swift oss-branch-a
  python3 -I "$PBX_MUTATE" delete "$S2_PBX" XCLoomOssLegacyA.swift
  untrusted_git -C "$S2_ORIGIN" add -A
  untrusted_git -C "$S2_ORIGIN" commit -q -m "oss-branch-a: add alpha, delete legacy"

  # oss-branch-b: add XCLoomOssBeta.swift, rename XCLoomOssRenameB.swift -> XCLoomOssRenamedByB.swift
  untrusted_git -C "$S2_ORIGIN" checkout -q -b oss-branch-b main
  cat >"$S2_ORIGIN/$S2_GPATH/XCLoomOssBeta.swift" <<'SWIFT'
public enum XCLoomOssBeta { public static func marker() -> String { "oss-beta" } }
SWIFT
  mv "$S2_ORIGIN/$S2_GPATH/XCLoomOssRenameB.swift" "$S2_ORIGIN/$S2_GPATH/XCLoomOssRenamedByB.swift"
  cat >"$S2_ORIGIN/$S2_GPATH/XCLoomOssRenamedByB.swift" <<'SWIFT'
public enum XCLoomOssRenamedByB { public static func id() -> String { "oss-renamed-b" } }
SWIFT
  python3 -I "$PBX_MUTATE" add "$S2_PBX" "$S2_TARGET" "$S2_GROUP" XCLoomOssBeta.swift XCLoomOssBeta.swift oss-branch-b
  python3 -I "$PBX_MUTATE" rename "$S2_PBX" XCLoomOssRenameB.swift XCLoomOssRenamedByB.swift
  untrusted_git -C "$S2_ORIGIN" add -A
  untrusted_git -C "$S2_ORIGIN" commit -q -m "oss-branch-b: add beta, rename B"
  untrusted_git -C "$S2_ORIGIN" checkout -q main

  # 2.1 Raw baseline merge MUST conflict on the OSS project.pbxproj
  S2_RAW="$WORK_ROOT/s2-raw"
  untrusted_git clone -q --no-hardlinks "$S2_ORIGIN" "$S2_RAW"
  untrusted_git -C "$S2_RAW" config user.name "Merge E2E"
  untrusted_git -C "$S2_RAW" config user.email "merge-e2e@example.invalid"
  untrusted_git -C "$S2_RAW" merge --no-edit origin/oss-branch-a >/dev/null
  S2_RAW_RC=0
  untrusted_git -C "$S2_RAW" merge --no-edit origin/oss-branch-b >"$WORK_ROOT/s2-raw-merge.log" 2>&1 || S2_RAW_RC=$?
  if [ "$S2_RAW_RC" -eq 0 ]; then
    echo "ERROR: OSS baseline raw git merge unexpectedly succeeded" >&2
    exit 1
  fi
  S2_CONFLICTS="$(grep -c '^<<<<<<<' "$S2_RAW/$OSS_XCODEPROJ/project.pbxproj" || true)"
  if [ "$S2_CONFLICTS" -eq 0 ]; then
    echo "ERROR: OSS baseline raw git merge failed without .pbxproj conflict markers" >&2
    exit 1
  fi
  echo "[PASS] 2.1 OSS baseline raw git merge failed as expected (rc=$S2_RAW_RC, pbxproj_conflict_hunks=$S2_CONFLICTS)"

  # 2.2 xcloom semantic merge -> 0 conflicts
  S2_XCLOOM="$WORK_ROOT/s2-xcloom"
  untrusted_git clone -q --no-hardlinks "$S2_ORIGIN" "$S2_XCLOOM"
  untrusted_git -C "$S2_XCLOOM" config user.name "Merge E2E"
  untrusted_git -C "$S2_XCLOOM" config user.email "merge-e2e@example.invalid"
  "$XCLOOM_BIN" merge install-git-driver --repo "$S2_XCLOOM" --json >"$WORK_ROOT/s2-install-driver.json" 2>"$WORK_ROOT/s2-install-driver.stderr" || {
    echo "ERROR: xcloom merge install-git-driver failed in Suite 2 (see $WORK_ROOT/s2-install-driver.stderr)" >&2
    cat "$WORK_ROOT/s2-install-driver.stderr" >&2
    exit 1
  }
  untrusted_git -C "$S2_XCLOOM" add .gitattributes
  untrusted_git -C "$S2_XCLOOM" commit -q -m "install xcloom git merge drivers"

  untrusted_git_with_shim -C "$S2_XCLOOM" merge --no-edit origin/oss-branch-a >"$WORK_ROOT/s2-merge-a.log" 2>&1 || {
    echo "ERROR: Suite 2 semantic git merge origin/oss-branch-a failed (log: $WORK_ROOT/s2-merge-a.log):" >&2
    cat "$WORK_ROOT/s2-merge-a.log" >&2
    exit 1
  }
  untrusted_git_with_shim -C "$S2_XCLOOM" merge --no-edit origin/oss-branch-b >"$WORK_ROOT/s2-merge-b.log" 2>&1 || {
    echo "ERROR: Suite 2 semantic git merge origin/oss-branch-b failed (log: $WORK_ROOT/s2-merge-b.log):" >&2
    cat "$WORK_ROOT/s2-merge-b.log" >&2
    exit 1
  }

  if grep -qE '^(<<<<<<<|=======|>>>>>>>)' "$S2_XCLOOM/$OSS_XCODEPROJ/project.pbxproj"; then
    echo "ERROR: conflict markers remain in merged OSS project.pbxproj" >&2
    exit 1
  fi
  "$XCLOOM_BIN" merge verify --json "$S2_XCLOOM/$OSS_XCODEPROJ/project.pbxproj" >"$WORK_ROOT/s2-verify.json"
  python3 -I - "$WORK_ROOT/s2-verify.json" "$S2_XCLOOM/$OSS_XCODEPROJ/project.pbxproj" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("valid") is True, d
assert d.get("violation_count") == 0, d
pbx = open(sys.argv[2], encoding="utf-8").read()
for s in ["XCLoomOssAlpha.swift", "XCLoomOssBeta.swift", "XCLoomOssRenamedByB.swift"]:
    assert s in pbx, f"missing {s}"
for s in ["XCLoomOssLegacyA.swift", "XCLoomOssRenameB.swift"]:
    assert s not in pbx, f"unexpected {s}"
print(f"[PASS] 2.2 OSS xcloom semantic merge + verify: valid={d['valid']} objects={d['objects_total']} violations={d['violation_count']}")
PY
  plutil -lint "$S2_XCLOOM/$OSS_XCODEPROJ/project.pbxproj" >/dev/null
  echo "[PASS] 2.2b OSS Apple plutil -lint: OK"

  # 2.3 Real xcodebuild build under strict untrusted-build hygiene (scrubbed env, CODE_SIGNING_ALLOWED=NO, internal /tmp DD)
  S2_HOME="$WORK_ROOT/s2-home"
  S2_TMP="$WORK_ROOT/s2-tmp"
  S2_DD="$WORK_ROOT/s2-dd"
  mkdir -p "$S2_HOME" "$S2_TMP"
  (
    cd "$S2_XCLOOM"
    env -i HOME="$S2_HOME" TMPDIR="$S2_TMP" PATH="/usr/bin:/bin:/usr/sbin:/sbin" LANG=C \
      xcodebuild build \
        -project "$OSS_XCODEPROJ" \
        -scheme "$OSS_SCHEME" \
        -configuration Debug \
        -destination "generic/platform=iOS Simulator" \
        -derivedDataPath "$S2_DD" \
        -packageCachePath "$WORK_ROOT/s2-spm-cache" \
        CODE_SIGNING_ALLOWED=NO ARCHS=arm64 ONLY_ACTIVE_ARCH=YES \
        >"$WORK_ROOT/s2-xcodebuild.log" 2>&1
  ) || {
    echo "ERROR: real xcodebuild build failed on merged OSS project:" >&2
    tail -n 40 "$WORK_ROOT/s2-xcodebuild.log" >&2
    exit 1
  }

  OSS_APP_DIR="$(find "$S2_DD/Build/Products/Debug-iphonesimulator" -maxdepth 1 -name '*.app' -print | head -1)"
  [ -n "$OSS_APP_DIR" ] || { echo "ERROR: missing compiled OSS .app bundle" >&2; exit 1; }
  OSS_EXE="$OSS_APP_DIR/$(basename "$OSS_APP_DIR" .app)"
  OSS_DEBUG_DYLIB="${OSS_EXE}.debug.dylib"
  [ -f "$OSS_EXE" ] || { echo "ERROR: missing compiled OSS Mach-O executable: $OSS_EXE" >&2; exit 1; }
  file "$OSS_EXE" | grep -q "Mach-O 64-bit executable arm64" || { echo "ERROR: unexpected OSS Mach-O type: $(file "$OSS_EXE")" >&2; exit 1; }
  OSS_SYM_TARGET="$OSS_EXE"
  if [ -f "$OSS_DEBUG_DYLIB" ]; then
    file "$OSS_DEBUG_DYLIB" | grep -q "Mach-O 64-bit dynamically linked shared library arm64" || { echo "ERROR: unexpected OSS debug dylib type: $(file "$OSS_DEBUG_DYLIB")" >&2; exit 1; }
    OSS_SYM_TARGET="$OSS_DEBUG_DYLIB"
  fi
  nm -g "$OSS_SYM_TARGET" 2>/dev/null | xcrun swift-demangle >"$WORK_ROOT/s2-oss-syms.txt"
  for sym in XCLoomOssAlpha XCLoomOssBeta XCLoomOssRenamedByB; do
    grep -q "$sym" "$WORK_ROOT/s2-oss-syms.txt" || { echo "ERROR: symbol $sym missing from compiled OSS Mach-O ($OSS_SYM_TARGET)" >&2; exit 1; }
  done
  echo "[PASS] 2.3 real OSS xcodebuild build succeeded (rc=0) and arm64 Mach-O ($OSS_SYM_TARGET) links symbols from both merged branches"
fi

echo ""
echo "uptime (end):   $(uptime)"
echo "=== ALL Stage 1 semantic merge E2E checks PASSED ==="
