#!/bin/bash
# End-to-end hermetic test suite for XCLoom (Rust workspace unit/integration tests + CLI/MCP/archive/doctor/init).
set -euo pipefail
test_dir="$(cd "$(dirname "$0")" && pwd)"
repo_dir="$(cd "$test_dir/.." && pwd)"
if [[ -n "${XCLOOM_BIN:-}" && -f "${XCLOOM_BIN}" && -x "${XCLOOM_BIN}" ]]; then
  XCLOOM_BIN="$(cd "$(dirname "$XCLOOM_BIN")" && pwd)/$(basename "$XCLOOM_BIN")"
fi
cd "$repo_dir"

sh -n install.sh
if [[ -f deploy/install-linux.sh ]]; then
  chmod +x deploy/install-linux.sh deploy/install-worker.sh deploy/install-ci.sh
  bash -n deploy/install-linux.sh deploy/install-worker.sh deploy/install-ci.sh
fi
echo "ok    1/11 install and deploy shell scripts syntax clean"

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:$PATH"
target_dir="${CARGO_TARGET_DIR:-$repo_dir/target}"
# CI sets XCLOOM_WORKSPACE_TESTS_DONE=1 only in the job whose verify-gate step already ran
# cargo test --workspace and failed the job on any test failure.
if [[ "${XCLOOM_WORKSPACE_TESTS_DONE:-}" == "1" ]]; then
  echo "done  2/11 cargo test --workspace already passed in verify-gate earlier in this job"
else
  CARGO_TARGET_DIR="$target_dir" cargo test --workspace --quiet
  echo "ok    2/11 cargo test --workspace passed"
fi

if [[ -n "${XCLOOM_BIN:-}" && -f "${XCLOOM_BIN}" && -x "${XCLOOM_BIN}" ]]; then
  XCLOOM_BIN="$(cd "$(dirname "$XCLOOM_BIN")" && pwd)/$(basename "$XCLOOM_BIN")"
else
  CARGO_TARGET_DIR="$target_dir" cargo build -p xcloom-cli --bin xcloom --quiet
  XCLOOM_BIN="$target_dir/debug/xcloom"
fi

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/xcloom-e2e.XXXXXX")
trap 'rm -rf "$tmp_dir"' EXIT

# 3. Verify `xcloom doctor --json` (including v0.9/v0.10 governance fields) and `xcloom mcp` JSON-RPC 2.0 handshake (37 Fair Source tools / 38 full)
doc_rc=0
"$XCLOOM_BIN" doctor --json > "$tmp_dir/doctor.json" || doc_rc=$?
[[ "$doc_rc" -le 1 ]]
python3 - "$tmp_dir/doctor.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert d["embedded_cas_ready"] is True
for key in (
    "cas_plugin_supported",
    "sim_bridge_ready",
    "devicectl_ready",
    "linux_cross_ready",
    "local_apple_distribution_key",
    "local_apple_development_key",
):
    assert isinstance(d[key], bool), f"missing or non-bool doctor field {key}: {d}"
assert isinstance(d.get("installed_xcodes"), list), f"missing installed_xcodes: {d}"
for gkey in (
    "xcode_version_lock",
    "resolved_development_xcode",
    "resolved_release_xcode",
    "sdk_manifest",
    "swift_sdk_compatibility",
):
    assert gkey in d, f"missing v0.9 doctor governance field {gkey}: {d}"
PY

mcp_in='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
'
# The default `core` profile lists the everyday tools; `--profile full` lists every tool.
printf '%s' "$mcp_in" | "$XCLOOM_BIN" mcp --profile full > "$tmp_dir/mcp.jsonl"
printf '%s' "$mcp_in" | "$XCLOOM_BIN" mcp > "$tmp_dir/mcp-core.jsonl"
python3 - "$tmp_dir/mcp.jsonl" "$XCLOOM_BIN" "$repo_dir/Cargo.toml" "$tmp_dir/mcp-core.jsonl" <<'PY'
import json, pathlib, subprocess, sys, tomllib
lines = [json.loads(x) for x in pathlib.Path(sys.argv[1]).read_text().strip().splitlines()]
core_raw = pathlib.Path(sys.argv[4]).read_text().strip().splitlines()
core_list = json.loads(core_raw[1])
core_names = {t["name"] for t in core_list["result"]["tools"]}
assert core_names == {
    "xcloom_build", "xcloom_test", "xcloom_sim", "xcloom_hot", "xcloom_explain", "xcloom_logs",
    "xcloom_crash", "xcloom_symbolicate", "xcloom_preflight", "xcloom_toolchain", "xcloom_status",
}, f"core profile tools: {sorted(core_names)}"
assert len(core_raw[1].encode()) <= 14336, f"core tools/list is {len(core_raw[1].encode())} bytes"
xcloom_bin = sys.argv[2]
ws_version = tomllib.loads(pathlib.Path(sys.argv[3]).read_text())["workspace"]["package"]["version"]
assert lines[0]["result"]["serverInfo"]["name"] == "xcloom"
assert lines[0]["result"]["serverInfo"]["version"] == ws_version, f"stale MCP serverInfo.version (expected {ws_version}): {lines[0]}"
expected = {
    "xcloom_build",
    "xcloom_hot",
    "xcloom_test",
    "xcloom_canvas",
    "xcloom_testflight",
    "xcloom_status",
    "xcloom_provision",
    "xcloom_xray",
    "xcloom_car",
    "xcloom_order_profile",
    "xcloom_symbolicate",
    "xcloom_sign",
    "xcloom_sim",
    "xcloom_device",
    "xcloom_cas_gc",
    "xcloom_preflight",
    "xcloom_toolchain",
    "xcloom_ci",
    "xcloom_ota",
    "xcloom_tunnel",
    "xcloom_skill",
    "xcloom_verify",
    "xcloom_merge",
    "xcloom_feel",
    "xcloom_repro",
    "xcloom_branch",
    "xcloom_sandbox",
    "xcloom_frameworks",
    "xcloom_matrix",
    "xcloom_disk",
    "xcloom_explain",
    "xcloom_diff_ui",
    "xcloom_crash",
    "xcloom_logs",
    "xcloom_trace",
    "xcloom_e2e",
    "xcloom_ux",
}
if subprocess.run([xcloom_bin, "linux-build", "--help"], capture_output=True).returncode == 0:
    expected.add("xcloom_linux_build")
got = {t["name"] for t in lines[1]["result"]["tools"]}
assert got == expected, f"MCP tool mismatch: missing={sorted(expected - got)}, extra={sorted(got - expected)}"
PY
echo "ok    3/11 xcloom doctor --json and xcloom mcp stdio server verified"

# 4. Verify `xcloom init --github-actions` + 0-commit .git repo `--scan-only` exclusion rules
demo_repo="$tmp_dir/DemoApp"
mkdir -p "$demo_repo/App/refs" "$demo_repo/App/worktrees" "$demo_repo/.claude/worktrees/wt1" "$demo_repo/Packages/Core/.build" "$demo_repo/DemoApp.xcodeproj" "$demo_repo/refs"
printf 'name: DemoApp\nsettings:\n  base:\n    DEVELOPMENT_TEAM: TEAM123456\n' > "$demo_repo/project.yml"
printf 'struct Camera {}\n' > "$demo_repo/App/Camera.swift"
printf 'struct RefItem {}\n' > "$demo_repo/App/refs/RefItem.swift"
printf 'struct TreeItem {}\n' > "$demo_repo/App/worktrees/TreeItem.swift"
printf 'leak\n' > "$demo_repo/.claude/worktrees/wt1/Leak.swift"
printf 'secret\n' > "$demo_repo/App/GeneratedSecret.swift"
printf 'ignore\n' > "$demo_repo/Packages/Core/.build/big.o"
printf 'ref\n' > "$demo_repo/refs/thirdparty.txt"
printf 'App/GeneratedSecret.swift\n/refs/\n' > "$demo_repo/.gitignore"
git -C "$demo_repo" init -q

# The spec has no targets, so there is no scheme to detect: name it, and do not depend on
# XcodeGen being installed on the runner.
"$XCLOOM_BIN" init --repo "$demo_repo" --github-actions --scheme DemoApp --no-generate --skip-merge-drivers --skip-mcp --skip-skill --skip-doctor >/dev/null
[[ -f "$demo_repo/.xcloom.json" && -f "$demo_repo/.github/workflows/xcloom.yml" ]]
"$XCLOOM_BIN" build --repo "$demo_repo" --scan-only --json > "$tmp_dir/scan.json"
python3 - "$demo_repo/.xcloom.json" "$tmp_dir/scan.json" "$repo_dir/Cargo.toml" <<'PY'
import json, pathlib, sys, tomllib
cfg = json.loads(pathlib.Path(sys.argv[1]).read_text())
ws_version = tomllib.loads(pathlib.Path(sys.argv[3]).read_text())["workspace"]["package"]["version"]
assert cfg["project_generator"] == "xcodegen generate"
assert cfg["team_id"] == "TEAM123456"
wf = (pathlib.Path(sys.argv[1]).parent / ".github/workflows/xcloom.yml").read_text()
expected_uses = f"uses: xcloom/xcloom/deploy/github-actions/xcloom@v{ws_version}"
assert expected_uses in wf, f"missing {expected_uses} in:\n{wf}"
for ln in wf.splitlines():
    s = ln.lstrip()
    if s.startswith("run:"):
        assert "${{" not in s, f"untrusted GitHub expression inside run: script: {ln}"
scan = json.loads(pathlib.Path(sys.argv[2]).read_text())
# .gitignore, .xcloom.json, .github/workflows/xcloom.yml, project.yml, App/Camera.swift, App/refs/RefItem.swift, App/worktrees/TreeItem.swift = 7 files!
assert scan["files"] == 7, f"expected 7 clean source files (deep refs/worktrees kept, root .claude/worktrees & gitignored /refs/ excluded), got {scan}"
PY

# Also verify standard Xcode `.xcodeproj` layout (no project_generator) retains `project.pbxproj` in manifest!
std_repo="$tmp_dir/StandardXcodeApp"
mkdir -p "$std_repo/StandardXcodeApp.xcodeproj/xcshareddata/xcschemes" "$std_repo/Sources"
printf '// !$*UTF8*$!\n{\n  objects = {\n    AA1 = { isa = PBXNativeTarget; name = StandardXcodeApp; productType = "com.apple.product-type.application"; };\n  };\n}\n' > "$std_repo/StandardXcodeApp.xcodeproj/project.pbxproj"
printf '<Scheme></Scheme>\n' > "$std_repo/StandardXcodeApp.xcodeproj/xcshareddata/xcschemes/StandardXcodeApp.xcscheme"
printf 'struct MainApp {}\n' > "$std_repo/Sources/MainApp.swift"
git -C "$std_repo" init -q
"$XCLOOM_BIN" init --repo "$std_repo" --skip-merge-drivers --skip-mcp --skip-skill --skip-doctor >/dev/null
"$XCLOOM_BIN" build --repo "$std_repo" --scan-only --json > "$tmp_dir/std_scan.json"
python3 - "$std_repo/.xcloom.json" "$tmp_dir/std_scan.json" <<'PY'
import json, pathlib, sys
cfg = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert cfg["project"] == "StandardXcodeApp.xcodeproj", f"unexpected project: {cfg}"
assert cfg["scheme"] == "StandardXcodeApp", f"unexpected scheme: {cfg}"
scan = json.loads(pathlib.Path(sys.argv[2]).read_text())
# .gitignore (init adds `.xcloom/` to it in a git repository) + .xcloom.json + project.pbxproj
# + StandardXcodeApp.xcscheme + Sources/MainApp.swift = 5 files.
assert scan["files"] == 5, f"expected .xcodeproj files to be retained, got {scan}"
PY

# Also verify React Native / Flutter / CocoaPods layout (`ios/App.xcworkspace` + `ios/Pods.xcodeproj` ignored)
rn_repo="$tmp_dir/CrossPlatformApp"
mkdir -p "$rn_repo/ios/Runner.xcworkspace" "$rn_repo/ios/Pods.xcodeproj" "$rn_repo/.dart_tool" "$rn_repo/node_modules/pkg"
printf '<?xml version="1.0" encoding="UTF-8"?><Workspace version="1.0"></Workspace>\n' > "$rn_repo/ios/Runner.xcworkspace/contents.xcworkspacedata"
printf '// !$*UTF8*$!\n{}\n' > "$rn_repo/ios/Pods.xcodeproj/project.pbxproj"
printf 'dart\n' > "$rn_repo/.dart_tool/cache.bin"
printf 'js\n' > "$rn_repo/node_modules/pkg/index.js"
printf 'swift\n' > "$rn_repo/ios/AppDelegate.swift"
# The placeholder workspace has no schemes to list, so the scheme is given explicitly.
"$XCLOOM_BIN" init --repo "$rn_repo" --scheme Runner --skip-merge-drivers --skip-mcp --skip-skill --skip-doctor >/dev/null
python3 - "$rn_repo/.xcloom.json" <<'PY'
import json, pathlib, sys
cfg = json.loads(pathlib.Path(sys.argv[1]).read_text())
assert cfg.get("workspace") == "ios/Runner.xcworkspace", f"unexpected workspace: {cfg}"
PY
echo "ok    4/11 xcloom init (native + React Native/Flutter/CocoaPods) + scanner exclusions verified"

# 5. On macOS, verify native `xcloom stamp-archive --assemble-from` (Mach-O UUID + BA plist + ad-hoc codesign)
if [[ "$(uname -s)" == "Darwin" ]]; then
  python3 - "$XCLOOM_BIN" "$tmp_dir" <<'PY'
import plistlib, subprocess, sys
from pathlib import Path

xcloom_bin = sys.argv[1]
tmp = Path(sys.argv[2])
dd = tmp / "dd"
prod = dd / "Build/Products/Debug-iphoneos"
app = prod / "Sample.app"
ext = app / "PlugIns/WidgetExt.appex"
ba = app / "Extensions/AssetsDownloader.appex"
(app / "Models").mkdir(parents=True)
(app / "Models/weights.bin").write_bytes(b"prune")
ext.mkdir(parents=True)
ba.mkdir(parents=True)

for name, out_bin in (("app", app / "Sample"), ("ext", ext / "WidgetExt"), ("ba", ba / "AssetsDownloader")):
    c = tmp / f"{name}.c"
    o = tmp / f"{name}.o"
    c.write_text("int main(void) { return 0; }\n")
    subprocess.run(["/usr/bin/clang", "-arch", "arm64", "-g", "-c", str(c), "-o", str(o)], check=True)
    subprocess.run(["/usr/bin/clang", "-arch", "arm64", str(o), "-o", str(out_bin)], check=True)
    bundle_dir = out_bin.parent
    subprocess.run(["/usr/bin/dsymutil", str(out_bin), "-o", str(prod / f"{bundle_dir.name}.dSYM")], check=True)

(ext / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.example.sample.ext", "CFBundleExecutable": "WidgetExt", "CFBundleVersion": "1", "GitBuildCommit": "000000000"}, fmt=plistlib.FMT_XML))
(ba / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.example.sample.ba", "CFBundleExecutable": "AssetsDownloader", "CFBundleVersion": "1", "EXAppExtensionAttributes": {"EXExtensionPointIdentifier": "com.apple.background-asset-downloader-extension"}}, fmt=plistlib.FMT_BINARY))
(app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.example.sample", "CFBundleExecutable": "Sample", "CFBundleShortVersionString": "1.0", "CFBundleVersion": "1", "GitBuildCommit": "000000000"}, fmt=plistlib.FMT_BINARY))

ent = tmp / "Sample.entitlements"
ent.write_bytes(plistlib.dumps({"com.apple.security.application-groups": ["group.com.example.sample"]}, fmt=plistlib.FMT_XML))
subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", str(ext)], check=True, capture_output=True)
subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", str(ba)], check=True, capture_output=True)
subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--entitlements", str(ent), str(app)], check=True, capture_output=True)

arch = tmp / "Sample.xcarchive"
subprocess.run([xcloom_bin, "stamp-archive", str(arch), "202611171930", "deadbeef9", "--assemble-from", str(dd), "--configuration", "Debug", "--scheme", "Sample", "--resign-identity", "-"], check=True, capture_output=True)

out_app = arch / "Products/Applications/Sample.app"
pl = plistlib.loads((out_app / "Info.plist").read_bytes())
assert pl["CFBundleVersion"] == "202611171930"
assert pl["GitBuildCommit"] == "deadbeef9"
assert pl["BAUsesAppleHosting"] is True and pl["BAAppGroupID"] == "group.com.example.sample"
assert (out_app / "Models/weights.bin").is_file(), "user Models/ directory must NOT be deleted by default"
subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(out_app)], check=True, capture_output=True)

# Verify opt-in XCLOOM_PRUNE_BA_MODELS=1 prunes Models/ when explicitly requested
import os
arch_pruned = tmp / "SamplePruned.xcarchive"
env_prune = dict(os.environ, XCLOOM_PRUNE_BA_MODELS="1")
subprocess.run([xcloom_bin, "stamp-archive", str(arch_pruned), "202611171931", "deadbeef9", "--assemble-from", str(dd), "--configuration", "Debug", "--scheme", "Sample", "--resign-identity", "-"], check=True, capture_output=True, env=env_prune)
assert not (arch_pruned / "Products/Applications/Sample.app/Models").exists()

# 6. Verify pure-Rust Keychain-less Mach-O & Bundle signing (`xcloom sign` + `--rust-sign` PackIpa) against Apple /usr/bin/codesign --strict!
hermetic_home = tmp / "hermetic-home"
hermetic_home.mkdir(parents=True, exist_ok=True)
env_hermetic = dict(
    os.environ,
    HOME=str(hermetic_home),
    ASC_KEY_ID="",
    ASC_ISSUER_ID="",
    ASC_PRIVATE_KEY_PATH="",
)
ipa_p = tmp / "SamplePure.ipa"
# App-Store export without --cert/--key/ASC credentials must refuse ad-hoc signing instead of silently producing an unsigned IPA
bad_res = subprocess.run([xcloom_bin, "pack-ipa", str(arch), str(ipa_p), "--rust-sign", "--method", "app-store", "--no-fallback"], capture_output=True, text=True, env=env_hermetic)
assert bad_res.returncode != 0 and "--cert" in bad_res.stderr, f"expected app-store adhoc guard, got: {bad_res.stderr}"

subprocess.run([xcloom_bin, "pack-ipa", str(arch), str(ipa_p), "--rust-sign", "--method", "development", "--no-fallback"], check=True, capture_output=True, env=env_hermetic)
assert ipa_p.is_file() and ipa_p.stat().st_size > 1000
unp = tmp / "unp"
subprocess.run(["/usr/bin/unzip", "-q", str(ipa_p), "-d", str(unp)], check=True)
subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(unp / "Payload/Sample.app")], check=True, capture_output=True)

# Also verify RSA-2048 X.509 CMS signing (with reversed [CA, Leaf] PEM chain!) + pure-Rust verifier
key_pem = tmp / "cms.key.pem"
cert_pem = tmp / "cms.cert.pem"
ca_key = tmp / "ca.key.pem"
ca_cert = tmp / "ca.cert.pem"
rev_bundle = tmp / "reversed_chain.pem"
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(ca_key), "-out", str(ca_cert), "-days", "1", "-nodes", "-subj", "/CN=XCLoom Fake WWDR"], check=True, capture_output=True)
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(key_pem), "-out", str(cert_pem), "-days", "1", "-nodes", "-subj", "/CN=XCLoom Leaf Signer"], check=True, capture_output=True)
rev_bundle.write_text(ca_cert.read_text() + "\n" + cert_pem.read_text())
subprocess.run([xcloom_bin, "sign", str(unp / "Payload/Sample.app"), "--cert", str(rev_bundle), "--key", str(key_pem), "--entitlements", str(ent), "--team-id", "TEAM123456"], check=True, capture_output=True)
ver_json = subprocess.check_output([xcloom_bin, "sign", str(unp / "Payload/Sample.app"), "--verify-only", "--json"], text=True)
import json
vr = json.loads(ver_json)
assert vr["valid"] is True and vr["has_cms"] is True and vr["has_der_entitlements"] is True

# 7. Verify `xcloom xray` (IPA + HTML Treemap + LinkMap + Startup Order File + PR diff)
html_p = tmp / "xray.html"
order_p = tmp / "startup.order"
lm_p = tmp / "Sample-LinkMap.txt"
lm_p.write_text("# Path: /tmp/Sample\n# Arch: arm64\n# Object files:\n[  0] linker synthesized\n[  1] /tmp/Build/Intermediates.noindex/Sample.build/HomeView.o\n# Sections:\n# Address\tSize\tSegment\tSection\n0x100004000\t0x00000200\t__TEXT\t__text\n# Symbols:\n# Address\tSize\tFile\tName\n0x100004000\t0x00000200\t[  1]\t_$s6Sample8HomeViewV4bodyQrvg\n")
xray_out = json.loads(subprocess.check_output([xcloom_bin, "xray", str(ipa_p), "--linkmap", str(lm_p), "--emit-order-file", str(order_p), "--html", str(html_p), "--json"], text=True))
assert xray_out["report"]["bundle_id"] == "com.example.sample"
assert html_p.is_file() and html_p.stat().st_size > 1000
assert order_p.is_file()

# 8. Verify `xcloom symbolicate` DWARF file:line + batch `--addrs` + .ips JSON crash log symbolication + `xcloom order-profile`!
crash_c = tmp / "crash_demo.c"
crash_c.write_text("#include <stdint.h>\n__attribute__((noinline)) int boom_func(int x) {\n    return x * 42 + 7;\n}\n__attribute__((noinline, visibility(\"hidden\"))) int unused_dead_helper(int z) {\n    return z * 99 + 3;\n}\nint main(void) { return boom_func(3); }\n")
crash_o = tmp / "crash_demo.o"
crash_bin = tmp / "CrashDemo"
crash_dsym = tmp / "CrashDemo.dSYM"
subprocess.run(["/usr/bin/clang", "-arch", "arm64", "-g", "-O0", "-c", str(crash_c), "-o", str(crash_o)], check=True)
subprocess.run(["/usr/bin/clang", "-arch", "arm64", str(crash_o), "-o", str(crash_bin)], check=True)
subprocess.run(["/usr/bin/dsymutil", str(crash_bin), "-o", str(crash_dsym)], check=True)
nm_out = subprocess.check_output(["/usr/bin/nm", "-n", str(crash_bin)], text=True)
boom_addr = [int(l.split()[0], 16) for l in nm_out.splitlines() if "_boom_func" in l][0] + 4
main_addr = [int(l.split()[0], 16) for l in nm_out.splitlines() if l.endswith(" _main")][0] + 4
sym_res = json.loads(subprocess.check_output([xcloom_bin, "symbolicate", "--dsym", str(crash_dsym), "--addr", hex(boom_addr), "--load-addr", "0x100000000", "--json"], text=True))
assert sym_res["ok"] is True and len(sym_res["results"]) == 1, f"unexpected symbolicate payload: {sym_res}"
sym_first = sym_res["results"][0]
assert "boom_func" in sym_first["symbol"], f"unexpected symbol: {sym_res}"
assert sym_first["line"] in (2, 3, 4) and "crash_demo.c" in (sym_first["file"] or ""), f"missing DWARF line info: {sym_res}"
batch_res = json.loads(subprocess.check_output([xcloom_bin, "symbolicate", "--dsym", str(crash_dsym), "--addrs", f"{hex(boom_addr)},{hex(boom_addr)}", "--load-addr", "0x100000000", "--json"], text=True))
assert batch_res["ok"] is True and len(batch_res["results"]) == 2 and "boom_func" in batch_res["results"][0]["symbol"], f"unexpected batch symbolicate: {batch_res}"

# Verify `xcloom order-profile` C probe emission + `--trace-offsets` resolution & ARM64 reachability on real clang binary!
probe_c = tmp / "xcloom_order_probe.c"
trace_txt = tmp / "sancov.trace"
traced_ord = tmp / "traced.order"
trace_txt.write_text(f"# xcloom-sancov-trace v1 count=2\n{hex(main_addr - 0x100000000)}\n{hex(boom_addr - 0x100000000)}\n")
prof_res = json.loads(subprocess.check_output([xcloom_bin, "order-profile", "--emit-probe", str(probe_c), "--print-flags", "--binary", str(crash_bin), "--trace-offsets", str(trace_txt), "--out", str(traced_ord), "--json"], text=True))
assert probe_c.is_file() and "__sanitizer_cov_trace_pc_guard" in probe_c.read_text()
assert traced_ord.is_file() and prof_res["report"]["hot_symbol_count"] >= 2
assert "_main" in prof_res["report"]["ordered_symbols"] and "_boom_func" in prof_res["report"]["ordered_symbols"]

dead_app = tmp / "DeadCheck.app"
dead_app.mkdir()
(dead_app / "DeadCheck").write_bytes(crash_bin.read_bytes())
(dead_app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.example.deadcheck", "CFBundleExecutable": "DeadCheck", "CFBundleShortVersionString": "1.0", "CFBundleVersion": "1"}, fmt=plistlib.FMT_XML))
# `unused_dead_helper` is hidden: functions exported from the executable are treated as reachable
# (dlsym can reach them), so only a non-exported unreferenced function is a candidate.
dead_xray = json.loads(subprocess.check_output([xcloom_bin, "xray", str(dead_app), "--json"], text=True))
assert dead_xray["report"]["dead_strip"]["dead_function_count"] >= 1
assert any("unused_dead_helper" in df["symbol"] for df in dead_xray["report"]["dead_strip"]["dead_functions"])

ips_path = tmp / "sample.ips"
ips_header = json.dumps({"app_name": "CrashDemo", "bug_type": "309"})
ips_body = json.dumps({
    "procName": "CrashDemo",
    "exception": {"type": "EXC_BAD_ACCESS", "signal": "SIGSEGV"},
    "faultingThread": 0,
    "usedImages": [{"uuid": sym_first["uuid"], "base": 0x200000000, "name": "CrashDemo", "arch": "arm64"}],
    "threads": [{"triggered": True, "frames": [{"imageIndex": 0, "imageOffset": boom_addr - 0x100000000}]}]
})
ips_path.write_text(ips_header + "\n" + ips_body + "\n")
ips_res = json.loads(subprocess.check_output([xcloom_bin, "symbolicate", "--dsym", str(crash_dsym), "--crash", str(ips_path), "--json"], text=True))
assert "boom_func" in ips_res["threads"][0]["frames"][0] and "crash_demo.c" in ips_res["threads"][0]["frames"][0]

# 9. Verify `xcloom sdk` SE-0387 Linux Darwin Swift SDK generator (only when linux-cross feature is compiled)
if subprocess.run([xcloom_bin, "sdk", "--help"], capture_output=True).returncode == 0:
    fake_sdk = tmp / "iPhoneOS.sdk"
    fake_sdk.mkdir()
    (fake_sdk / "SDKSettings.json").write_text('{"Version":"26.0"}')
    subprocess.run([xcloom_bin, "sdk", "--iphoneos-sdk", str(fake_sdk), "--out", str(tmp), "--deployment-target", "18.0"], check=True, capture_output=True)
    assert (tmp / "darwin-ios-18.0.artifactbundle/info.json").is_file()
    assert (tmp / "darwin-ios-18.0.artifactbundle/arm64-apple-ios18.0/toolset.json").is_file()
PY
  echo "ok    5/11 macOS native archive, pure-Rust signing (Apple codesign verified), X-Ray, DWARF .ips symbolicate, and Darwin SDK verified"
else
  echo "ok    5/11 macOS archive test skipped on non-Darwin host"
fi

# 6. Cross-platform (Linux & macOS) CLI verification: `sdk extract-xip`, `bundle-spm`, `cas-gc`, and `device export-runner`
python3 - "$XCLOOM_BIN" "$tmp_dir" <<'PY'
import hashlib, json, lzma, struct, subprocess, sys, zlib
from pathlib import Path

xcloom_bin = sys.argv[1]
tmp = Path(sys.argv[2])

# A) Synthetic Xcode.xip (`xar!` + zlib XML TOC + `pbzx` XZ-compressed `070707` cpio with traversal attempt) -> `xcloom sdk extract-xip` (only when linux-cross feature is compiled)
if subprocess.run([xcloom_bin, "sdk", "--help"], capture_output=True).returncode == 0:
    def cpio_odc_entry(name: str, mode: int, data: bytes, ino: int) -> bytes:
        nb = name.encode() + b"\x00"
        hdr = (
            f"070707{0:06o}{ino:06o}{mode:06o}{0:06o}{0:06o}"
            f"{1:06o}{0:06o}{0:011o}{len(nb):06o}{len(data):011o}"
        ).encode()
        return hdr + nb + data

    cpio_stream = (
        cpio_odc_entry(
            "Xcode.app/Contents/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS26.0.sdk/SDKSettings.json",
            0o100644,
            b'{"Version":"26.0","DefaultDeploymentTarget":"18.0"}',
            1,
        )
        + cpio_odc_entry("../../evil_traversal.txt", 0o100644, b"blocked", 2)
        + cpio_odc_entry("Xcode.app/Contents/Applications/Instruments.app/bloat.bin", 0o100644, b"x" * 2048, 3)
        + cpio_odc_entry("TRAILER!!!", 0, b"", 0)
    )
    xz_chunk = lzma.compress(cpio_stream, format=lzma.FORMAT_XZ)
    pbzx_stream = b"pbzx" + struct.pack(">QQQ", 0x100000, len(cpio_stream), len(xz_chunk)) + xz_chunk
    toc_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<xar><toc><file id="1"><name>Content</name><type>file</type>
<data><offset>20</offset><length>{len(pbzx_stream)}</length><size>{len(pbzx_stream)}</size></data>
</file></toc></xar>""".encode()
    toc_zlib = zlib.compress(toc_xml)
    toc_sha1 = hashlib.sha1(toc_zlib).digest()
    xar_hdr = struct.pack(">4sHHQQI", b"xar!", 28, 1, len(toc_zlib), len(toc_xml), 1)
    xip_path = tmp / "SyntheticXcode.xip"
    xip_path.write_bytes(xar_hdr + toc_zlib + toc_sha1 + pbzx_stream)

    xip_out = tmp / "extracted-sdks"
    xip_res = json.loads(subprocess.check_output([xcloom_bin, "sdk", "extract-xip", str(xip_path), "--out", str(xip_out), "--json"], text=True))
    assert xip_res["blocked_traversal_entries"] >= 1
    assert not (tmp / "evil_traversal.txt").exists()
    assert (xip_out / "iPhoneOS26.0.sdk/SDKSettings.json").is_file()
    assert len(xip_res["artifact_bundles"]) >= 1

# B) Cross-platform `xcloom bundle-spm` + `xcloom sign --verify-only` + `xcloom xray --emit-order-file`
macho_buf = bytearray(0x8000)
macho_buf[0:4] = struct.pack("<I", 0xFEEDFACF)
macho_buf[4:8] = struct.pack("<I", 0x0100000C)
macho_buf[12:28] = struct.pack("<IIII", 2, 2, 144, 0x00200085)
macho_buf[32:46] = struct.pack("<II", 0x19, 72) + b"__TEXT"
macho_buf[56:72] = struct.pack("<QQ", 0x100000000, 0x4000)
macho_buf[80:96] = struct.pack("<QQ", 0x4000, 0)
macho_buf[88:96] = struct.pack("<II", 5, 5)
macho_buf[104:122] = struct.pack("<II", 0x19, 72) + b"__LINKEDIT"
macho_buf[128:160] = struct.pack("<QQQQ", 0x100004000, 0x4000, 0x4000, 0x4000)
macho_buf[160:168] = struct.pack("<II", 1, 1)
macho_buf[0x1000:0x1004] = struct.pack("<I", 0xD65F03C0)
spm_bin = tmp / "CloudSpmApp"
spm_bin.write_bytes(macho_buf)
spm_app = tmp / "CloudSpmApp.app"
spm_ipa = tmp / "CloudSpmApp.ipa"
b_out = json.loads(subprocess.check_output([xcloom_bin, "bundle-spm", "--binary", str(spm_bin), "--out-app", str(spm_app), "--out-ipa", str(spm_ipa), "--bundle-id", "com.example.cloudspm", "--json"], text=True))
assert b_out["verified"]["valid"] is True
assert spm_ipa.is_file()
ord_out = tmp / "cloud.order"
subprocess.run([xcloom_bin, "xray", str(spm_ipa), "--emit-order-file", str(ord_out), "--json"], check=True, capture_output=True)
assert ord_out.is_file()

# C) `xcloom cas-gc` & `xcloom device export-runner`
l1_test = tmp / "cas-gc-test"
(l1_test / "raw/0a").mkdir(parents=True)
(l1_test / "raw/0a/0a1122").write_bytes(b"payload" * 200)
gc_out = json.loads(subprocess.check_output([xcloom_bin, "cas-gc", "--l1-dir", str(l1_test), "--max-bytes", "0", "--json"], text=True))
assert gc_out["removed_files"] == 1 and gc_out["total_bytes_after"] == 0

runner_out = json.loads(subprocess.check_output([xcloom_bin, "device", "export-runner", str(tmp / "RunnerExport"), "--json"], text=True))
assert Path(runner_out["xcodeproj_path"]).is_file() and Path(runner_out["runner_swift_path"]).is_file()

# D) Direct `xcloom device tree|tap|swipe|screenshot` + MCP `xcloom_device` parity against local mock runner
import base64, http.server, threading
tiny_png = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAEElEQVR4nGP4z8AARAwQCgAf7gP9i18U1AAAAABJRU5ErkJggg=="
)
mock_tree = {
    "role": "Application",
    "label": "Demo",
    "frame": {"x": 0, "y": 0, "width": 393, "height": 852},
    "children": [
        {"role": "Button", "label": "Continue", "identifier": "continue_btn", "enabled": True, "frame": {"x": 40, "y": 400, "width": 313, "height": 48}, "children": []}
    ],
}
class MockRunner(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args): pass
    def do_GET(self):
        if self.path == "/screenshot":
            body = json.dumps({"value": base64.b64encode(tiny_png).decode()}).encode()
        else:
            body = json.dumps({"value": mock_tree}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        req_b = json.loads(self.rfile.read(length) or b"{}")
        resp = {
            "ok": True,
            "op": req_b.get("op", "tree"),
            "detail": f"mock {req_b.get('op', 'tree')}",
            "settled_ms": 4.2,
            "tree": mock_tree if req_b.get("returnTree", True) else None,
        }
        body = json.dumps(resp).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockRunner)
port = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()
try:
    dt = json.loads(subprocess.check_output([xcloom_bin, "device", "tree", "--port", str(port), "--json"], text=True))
    assert dt["ok"] is True and "[e2]" in dt["compact_tree"]
    dtap = json.loads(subprocess.check_output([xcloom_bin, "device", "tap", "@e2", "--port", str(port), "--json"], text=True))
    assert dtap["ok"] is True and dtap["op"] == "tap"
    dsw = json.loads(subprocess.check_output([xcloom_bin, "device", "swipe", "up", "--distance", "240", "--port", str(port), "--json"], text=True))
    assert dsw["ok"] is True and dsw["op"] == "swipe"
    shot_file = tmp / "dev-shot.png"
    dshot = json.loads(subprocess.check_output([xcloom_bin, "device", "screenshot", str(shot_file), "--port", str(port), "--json"], text=True))
    assert shot_file.is_file() and dshot["bytes"] > 0
finally:
    srv.shutdown()

# E) Pure-Rust `.xcassets` -> `Assets.car` (`xcloom car compile` + `xcloom car inspect` + `xcloom xray` CAR audit + macOS `assetutil`)
import os
xcassets_dir = tmp / "DemoAssets.xcassets"
for img_name in ("HeroBanner", "DupBanner"):
    iset = xcassets_dir / f"{img_name}.imageset"
    iset.mkdir(parents=True)
    (iset / "banner.png").write_bytes(tiny_png)
    (iset / "Contents.json").write_text(json.dumps({
        "images": [{"idiom": "universal", "scale": "2x", "filename": "banner.png"}],
        "info": {"version": 1, "author": "xcode"},
    }))
cset = xcassets_dir / "BrandAccent.colorset"
cset.mkdir(parents=True)
(cset / "Contents.json").write_text(json.dumps({
    "colors": [
        {"idiom": "universal", "color": {"color-space": "srgb", "components": {"red": "0.10", "green": "0.45", "blue": "0.95", "alpha": "1.0"}}},
        {"idiom": "universal", "appearances": [{"appearance": "luminosity", "value": "dark"}], "color": {"color-space": "srgb", "components": {"red": "0.35", "green": "0.65", "blue": "1.0", "alpha": "1.0"}}},
    ]
}))
dset = xcassets_dir / "ConfigBlob.dataset"
dset.mkdir(parents=True)
(dset / "config.json").write_text('{"env":"prod"}\n')
(dset / "Contents.json").write_text(json.dumps({
    "data": [{"idiom": "universal", "filename": "config.json", "universal-type-identifier": "public.json"}]
}))

car_out_dir = tmp / "car-out"
car_comp = json.loads(subprocess.check_output([xcloom_bin, "car", "compile", str(xcassets_dir), "--out", str(car_out_dir), "--platform", "ios", "--json"], text=True))
car_file = Path(car_comp["car_path"])
assert car_file.is_file() and car_comp["rendition_count"] >= 5
car_insp = json.loads(subprocess.check_output([xcloom_bin, "car", "inspect", str(car_file), "--json"], text=True))
assert set(car_insp["facet_names"]) >= {"HeroBanner", "DupBanner", "BrandAccent", "ConfigBlob"}
assert car_insp["total_duplicate_wasted_bytes"] > 0

if os.uname().sysname == "Darwin" and Path("/usr/bin/xcrun").is_file():
    au_raw = subprocess.check_output(["/usr/bin/xcrun", "assetutil", "--info", str(car_file)], text=True)
    assert len(json.loads(au_raw)) >= 2

# Verify `xcloom bundle-spm` auto-compiles `.xcassets` into `Assets.car` and `xcloom xray` surfaces CAR facets & duplicates!
spm_car_app = tmp / "CloudCarApp.app"
subprocess.run([xcloom_bin, "bundle-spm", "--binary", str(spm_bin), "--out-app", str(spm_car_app), "--bundle-id", "com.example.cloudcar", "--resource", str(xcassets_dir), "--json"], check=True, capture_output=True)
assert (spm_car_app / "Assets.car").is_file() and not (spm_car_app / "DemoAssets.xcassets").exists()
car_xray = json.loads(subprocess.check_output([xcloom_bin, "xray", str(spm_car_app), "--json"], text=True))
car_sums = list(car_xray["report"]["asset_catalogs"].values())
assert len(car_sums) == 1 and car_sums[0]["facet_count"] >= 4 and car_sums[0]["duplicate_rendition_wasted_bytes"] > 0
assert car_xray["report"]["dead_strip"]["unused_car_facet_count"] >= 1

# F) Verify `< 200ms` offline `xcloom preflight` catches ad-hoc/profileless device builds on
# `--method development`, passes once signed with a cert + development profile, and still catches
# App Store entitlement/trust redlines on `--method app-store`!
pre_adhoc = subprocess.run([xcloom_bin, "preflight", str(spm_car_app), "--method", "development", "--json"], capture_output=True, text=True)
assert pre_adhoc.returncode != 0, f"expected ad-hoc device bundle to fail development preflight: {pre_adhoc.stdout}"
pre_adhoc_json = json.loads(pre_adhoc.stdout)
pre_adhoc_codes = {i["code"] for i in pre_adhoc_json["issues"]}
assert pre_adhoc_json["ok"] is False and {"ITMS-90035", "ITMS-90174", "ITMS-90046"} <= pre_adhoc_codes, pre_adhoc_json

# Sign `CloudCarApp.app` with a synthetic self-signed cert + unexpired development provisioning
# profile so `development` preflight and downstream `xcloom ci report` / MCP checks pass while
# `--method app-store` still catches `get-task-allow`, missing `beta-reports-active`, and non-Apple CA.
dev_key = tmp / "cloudcar_dev.key.pem"
dev_cert = tmp / "cloudcar_dev.cert.pem"
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(dev_key), "-out", str(dev_cert), "-days", "1", "-nodes", "-subj", "/CN=XCLoom Test Dev Signer"], check=True, capture_output=True)
dev_ent = tmp / "cloudcar_dev.entitlements"
dev_ent.write_text("""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>application-identifier</key><string>TEAM000001.com.example.cloudcar</string>
  <key>com.apple.developer.team-identifier</key><string>TEAM000001</string>
  <key>get-task-allow</key><true/>
</dict></plist>
""")
dev_prof_plist = tmp / "cloudcar_dev.mobileprovision.plist"
dev_prof_plist.write_bytes(b"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Name</key><string>XCLoom Synthetic Dev Profile</string>
  <key>ExpirationDate</key><date>2099-01-01T00:00:00Z</date>
  <key>TeamIdentifier</key><array><string>TEAM000001</string></array>
  <key>Entitlements</key><dict>
    <key>application-identifier</key><string>TEAM000001.com.example.cloudcar</string>
    <key>com.apple.developer.team-identifier</key><string>TEAM000001</string>
    <key>get-task-allow</key><true/>
  </dict>
</dict></plist>
""")
dev_prof = tmp / "cloudcar_dev.mobileprovision"
subprocess.run([
    "openssl", "cms", "-sign", "-in", str(dev_prof_plist), "-outform", "DER",
    "-out", str(dev_prof), "-signer", str(dev_cert), "-inkey", str(dev_key),
    "-nodetach", "-binary"
], check=True, capture_output=True)
subprocess.run([
    xcloom_bin, "bundle-spm", "--binary", str(spm_bin), "--out-app", str(spm_car_app),
    "--bundle-id", "com.example.cloudcar", "--resource", str(xcassets_dir),
    "--cert", str(dev_cert), "--key", str(dev_key), "--profile", str(dev_prof),
    "--entitlements", str(dev_ent), "--team-id", "TEAM000001", "--json"
], check=True, capture_output=True)
assert (spm_car_app / "Assets.car").is_file() and (spm_car_app / "embedded.mobileprovision").is_file()

pre_dev = json.loads(subprocess.check_output([xcloom_bin, "preflight", str(spm_car_app), "--method", "development", "--json"], text=True))
assert pre_dev["ok"] is True and pre_dev["checks_passed"] >= 5, pre_dev
pre_as = subprocess.run([xcloom_bin, "preflight", str(spm_car_app), "--method", "app-store", "--json"], capture_output=True, text=True)
assert pre_as.returncode != 0
pre_as_json = json.loads(pre_as.stdout)
assert pre_as_json["ok"] is False and any(i["code"].startswith("ITMS-9004") for i in pre_as_json["issues"]), pre_as_json
PY
echo "ok    6/11 cross-platform sdk extract-xip, car compile/inspect, bundle-spm, preflight, xray, cas-gc & device runner verified"

# 7. DevUX (`init --lsp`, `mcp install`, `completions`, `clean`, `test`) + `xcloom canvas` CLI/MCP/HTTP/SSE & Hot-Reload E2E
python3 - "$XCLOOM_BIN" "$tmp_dir" <<'PY'
import json, os, shutil, socket, subprocess, sys, time, urllib.error, urllib.request
from pathlib import Path

xcloom_bin = sys.argv[1]
tmp = Path(sys.argv[2])
fake_home = tmp / "devux-home"
fake_home.mkdir(parents=True, exist_ok=True)
env_h = dict(os.environ, HOME=str(fake_home), ASC_KEY_ID="", ASC_ISSUER_ID="", ASC_PRIVATE_KEY_PATH="")

# A) `xcloom init --lsp`, `xcloom mcp install` (preserving existing MCP servers!), `xcloom completions`, and CAS-preserving `xcloom clean`
ux_repo = tmp / "UxDemo"
(ux_repo / "Sources").mkdir(parents=True)
(ux_repo / "Sources/HomeScreen.swift").write_text(
    'import Foundation\npublic struct HomeBanner {\n    public init() {}\n    public func title() -> String { return "v1-welcome" }\n}\n#Preview("Home") { EmptyView() }\n'
)
(ux_repo / ".mcp.json").write_text(json.dumps({"mcpServers": {"existing_tool": {"command": "echo", "args": ["hi"]}}}))
# `xcloom init` refuses directories without a project, so give it one with a shared scheme.
(ux_repo / "UxDemo.xcodeproj/xcshareddata/xcschemes").mkdir(parents=True)
(ux_repo / "UxDemo.xcodeproj/project.pbxproj").write_text("// !$*UTF8*$!\n{}\n")
(ux_repo / "UxDemo.xcodeproj/xcshareddata/xcschemes/UxDemo.xcscheme").write_text("<Scheme/>\n")
subprocess.run(["git", "-C", str(ux_repo), "init", "-q"], check=True)
subprocess.run(["git", "-C", str(ux_repo), "-c", "user.name=Test", "-c", "user.email=test@example.com", "add", "."], check=True)
subprocess.run(["git", "-C", str(ux_repo), "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-q", "-m", "init"], check=True)

subprocess.run([xcloom_bin, "init", "--repo", str(ux_repo), "--lsp", "--skip-merge-drivers", "--skip-mcp", "--skip-skill", "--skip-doctor"], check=True, env=env_h, capture_output=True)
assert (ux_repo / ".xcloom.json").is_file()
assert (ux_repo / "buildServer.json").is_file()
assert (ux_repo / ".sourcekit-lsp/config.json").is_file()

mcp_inst = json.loads(subprocess.check_output([xcloom_bin, "mcp", "install", "--repo", str(ux_repo), "--claude", "--cursor", "--codex", "--json"], text=True, env=env_h))
assert len(mcp_inst["installed"]) == 3
merged_mcp = json.loads((ux_repo / ".mcp.json").read_text())
assert "existing_tool" in merged_mcp["mcpServers"] and "xcloom" in merged_mcp["mcpServers"]
assert (ux_repo / ".cursor/mcp.json").is_file() and (ux_repo / ".codex/config.toml").is_file()

comp_zsh = subprocess.check_output([xcloom_bin, "completions", "zsh"], text=True, env=env_h)
assert "_xcloom" in comp_zsh and len(comp_zsh) > 500

# Seed warm L1 CAS file under fake_home and verify `xcloom clean` preserves it!
l1_marker = fake_home / ".cache/xcloom/cas-l1/raw/aa/warm_obj"
l1_marker.parent.mkdir(parents=True, exist_ok=True)
l1_marker.write_bytes(b"warm-cas-blob")
(ux_repo / ".build").mkdir(exist_ok=True)
(ux_repo / ".build/stale.o").write_bytes(b"stale")
clean_out = json.loads(subprocess.check_output([xcloom_bin, "clean", "--repo", str(ux_repo), "--derived-data", "--canvas", "--json"], text=True, env=env_h))
assert clean_out["preserved_l1_cas"] is True and l1_marker.is_file() and not (ux_repo / ".build").exists()

# B) `xcloom canvas` CLI + MCP `xcloom_canvas` + live `xcloom canvas serve` HTTP/SSE + path traversal guard (+ macOS Swift `.dylib` hot-patch!)
pop = json.loads(subprocess.check_output([xcloom_bin, "canvas", "populate", "--repo", str(ux_repo), "--json"], text=True, env=env_h))
assert len(pop) >= 1
vars_out = json.loads(subprocess.check_output([xcloom_bin, "canvas", "variants", "--repo", str(ux_repo), "--node", "root", "--count", "2", "--prompt", "Refine banner typography", "--json"], text=True, env=env_h))
assert len(vars_out) == 2
v1_id = vars_out[0]["id"]

# Patch via the MCP `xcloom_canvas` tool over JSON-RPC.
is_macos = os.uname().sysname == "Darwin"
v2_swift = 'import Foundation\npublic struct HomeBanner {\n    public init() {}\n    public func title() -> String { return "v2-hot-patched" }\n}\n'
mcp_call = json.dumps({
    "jsonrpc": "2.0",
    "id": 77,
    "method": "tools/call",
    "params": {
        "name": "xcloom_canvas",
        "arguments": {
            "action": "patch",
            "repo_dir": str(ux_repo),
            "node_id": v1_id,
            "path": "Sources/HomeScreen.swift",
            "content": v2_swift,
            "module_name": "UxDemo",
            "auto_compile": is_macos,
        },
    },
}) + "\n"
mcp_resp = json.loads(subprocess.check_output([xcloom_bin, "mcp"], input=mcp_call, text=True, env=env_h).strip())
patch_body = json.loads(mcp_resp["result"]["content"][0]["text"])
if is_macos:
    assert patch_body["succeeded"] is True and Path(patch_body["dylib_path"]).is_file()

cmp_out = json.loads(subprocess.check_output([xcloom_bin, "canvas", "compare", "--repo", str(ux_repo), "--a", "root", "--b", v1_id, "--json"], text=True, env=env_h))
assert "v2-hot-patched" in cmp_out["unified_diff"]
# No preview host has rendered these nodes, so there is no frame to put in a PR bundle: the
# command must say so and fail instead of exporting placeholder images.
pr_b = subprocess.run([xcloom_bin, "canvas", "pr-bundle", "--repo", str(ux_repo), "--node", v1_id, "--out", str(tmp / "pr-ev"), "--json"], capture_output=True, text=True, env=env_h)
assert pr_b.returncode != 0, pr_b.stdout
pr_err = json.loads(pr_b.stdout)
assert pr_err["ok"] is False and "no frame captured" in pr_err["error"]["message"], pr_err
assert not (tmp / "pr-ev").exists() or not any((tmp / "pr-ev").iterdir()), "no evidence files may be written"
prom = json.loads(subprocess.check_output([xcloom_bin, "canvas", "promote", "--repo", str(ux_repo), "--node", v1_id, "--apply-to-root", "--json"], text=True, env=env_h))
assert prom["applied_to_root"] is True and "v2-hot-patched" in (ux_repo / "Sources/HomeScreen.swift").read_text()

# Boot live `xcloom canvas serve` on an ephemeral localhost port, check Studio HTML + SSE + path-traversal block, then terminate cleanly
s = socket.socket()
s.bind(("127.0.0.1", 0))
cport = s.getsockname()[1]
s.close()
srv_proc = subprocess.Popen([xcloom_bin, "canvas", "serve", "--repo", str(ux_repo), "--port", str(cport)], env=env_h, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
try:
    base_u = f"http://127.0.0.1:{cport}"
    ready = False
    for _ in range(40):
        try:
            with urllib.request.urlopen(f"{base_u}/api/canvas/graph", timeout=0.5) as r:
                if r.status == 200:
                    ready = True
                    break
        except Exception:
            time.sleep(0.05)
    assert ready, "xcloom canvas serve did not become ready within 2s"

    html_txt = urllib.request.urlopen(f"{base_u}/", timeout=2).read().decode()
    assert "XCLoom Canvas Studio" in html_txt or "XCLoom Canvas (Headless API)" in html_txt, html_txt[:200]

    # `canvas serve` mints a per-launch session token (printed in its start URL) and rejects
    # state-changing requests without it, so read it from the banner and prove both sides.
    banner = ""
    for _ in range(20):
        banner = srv_proc.stdout.readline().decode()
        if "?token=" in banner or not banner:
            break
    assert f"http://127.0.0.1:{cport}/?token=" in banner, f"unexpected serve banner: {banner!r}"
    sess_token = banner.split("?token=", 1)[1].split()[0]
    assert len(sess_token) >= 32, f"session token too short: {sess_token!r}"
    try:
        urllib.request.urlopen(urllib.request.Request(f"{base_u}/api/canvas/layout", data=b"{}", headers={"Content-Type": "application/json"}, method="POST"), timeout=2)
        raise AssertionError("expected tokenless POST /api/canvas/layout to be rejected")
    except urllib.error.HTTPError as he:
        assert he.code == 401, f"unexpected status {he.code}"
        assert json.loads(he.read().decode())["token_required"] is True
    try:
        urllib.request.urlopen(urllib.request.Request(f"{base_u}/api/canvas/layout", data=b"{}", headers={"Content-Type": "application/json", "X-XCLoom-Token": "0" * len(sess_token)}, method="POST"), timeout=2)
        raise AssertionError("expected wrong-token POST /api/canvas/layout to be rejected")
    except urllib.error.HTTPError as he:
        assert he.code == 401, f"unexpected status {he.code}"
    auth_h = {"Content-Type": "application/json", "X-XCLoom-Token": sess_token}

    sse_sock = socket.create_connection(("127.0.0.1", cport), timeout=2)
    sse_sock.sendall(b"GET /api/canvas/events HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\n\r\n")
    # Trigger a layout event so an SSE frame arrives immediately even if subscription happens right after connect
    urllib.request.urlopen(urllib.request.Request(f"{base_u}/api/canvas/layout", data=b"{}", headers=auth_h, method="POST"), timeout=2).read()
    sse_chunk = sse_sock.recv(8192).decode(errors="ignore")
    if "event:" not in sse_chunk:
        sse_chunk += sse_sock.recv(8192).decode(errors="ignore")
    sse_sock.close()
    assert "graph_reset" in sse_chunk or "event:" in sse_chunk, f"unexpected SSE payload: {sse_chunk!r}"

    # Path traversal via `/api/canvas/nodes/root/patch` MUST return HTTP 400/403!
    # Sent with the session token so the path guard itself (not the 401 token guard) is exercised.
    evil_req = urllib.request.Request(
        f"{base_u}/api/canvas/nodes/root/patch",
        data=json.dumps({"path": "../../outside_pwn.swift", "content": "bad"}).encode(),
        headers=auth_h,
        method="POST",
    )
    try:
        urllib.request.urlopen(evil_req, timeout=2)
        raise AssertionError("expected path traversal patch to be rejected")
    except urllib.error.HTTPError as he:
        assert he.code in (400, 403), f"unexpected status {he.code}"
    assert not (tmp / "outside_pwn.swift").exists()
finally:
    srv_proc.terminate()
    try:
        srv_proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        srv_proc.kill()
        srv_proc.wait(timeout=3)

# Verify `xcloom clean --canvas` cleanly resets canvas state + prunes `.git/worktrees` so subsequent `canvas variants` succeeds!
subprocess.run([xcloom_bin, "clean", "--repo", str(ux_repo), "--canvas", "--json"], check=True, env=env_h, capture_output=True)
re_vars = json.loads(subprocess.check_output([xcloom_bin, "canvas", "variants", "--repo", str(ux_repo), "--node", "root", "--count", "1", "--prompt", "Post-clean variant", "--json"], text=True, env=env_h))
assert len(re_vars) == 1

# C) Verify `xcloom test --json` (exact pass count, ignoring Swift Testing summary lines) + live `xcloom dev` hot-compile on macOS
if shutil.which("swift"):
    spm_pkg = tmp / "TinyMathPkg"
    (spm_pkg / "Sources/TinyMath").mkdir(parents=True)
    (spm_pkg / "Tests/TinyMathTests").mkdir(parents=True)
    (spm_pkg / "Package.swift").write_text(
        '// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: "TinyMath", targets: [.target(name: "TinyMath"), .testTarget(name: "TinyMathTests", dependencies: ["TinyMath"])])\n'
    )
    (spm_pkg / "Sources/TinyMath/TinyMath.swift").write_text("public func addTwo(_ x: Int) -> Int { x + 2 }\n")
    (spm_pkg / "Tests/TinyMathTests/TinyMathTests.swift").write_text(
        "import XCTest\n@testable import TinyMath\nfinal class TinyMathTests: XCTestCase { func testAdd() { XCTAssertEqual(addTwo(40), 42) } }\n"
    )
    t_rep = json.loads(subprocess.check_output([xcloom_bin, "test", "--repo", str(spm_pkg), "--json"], text=True, env=env_h))
    assert t_rep["ok"] is True and t_rep["passed"] == 1 and t_rep["failed"] == 0, f"unexpected test report: {t_rep}"

    if is_macos:
        dev_proc = subprocess.Popen(
            [xcloom_bin, "dev", "--repo", str(spm_pkg), "--max-events", "1", "--json"],
            env=env_h,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            # `xcloom dev` runs the initial `swift build`, then creates .xcloom/dev-patches and takes
            # its baseline snapshot. A cold build on a hosted runner takes far longer than on a
            # developer machine, so wait for that directory instead of a fixed few seconds: an
            # edit made before the baseline would never be seen as a change.
            for _ in range(1800):
                if (spm_pkg / ".xcloom/dev-patches").is_dir() or dev_proc.poll() is not None:
                    break
                time.sleep(0.1)
            assert dev_proc.poll() is None, "xcloom dev exited before watching: " + "".join(dev_proc.communicate())
            time.sleep(1.0)
            (spm_pkg / "Sources/TinyMath/TinyMath.swift").write_text("public func addTwo(_ x: Int) -> Int { x + 3 }\n")
            out_s, err_s = dev_proc.communicate(timeout=120)
            # With --json the error document is on stdout, so show both streams.
            assert dev_proc.returncode == 0, f"xcloom dev failed: stdout={out_s!r} stderr={err_s!r}"
            ev = json.loads(out_s.strip())
            assert ev["event"] == "swift_hot_patch" and ev["succeeded"] is True and Path(ev["dylib_path"]).is_file(), f"unexpected dev event: {ev}"
        finally:
            if dev_proc.poll() is None:
                dev_proc.terminate()
                dev_proc.wait(timeout=3)
PY
echo "ok    7/11 DevUX (init --lsp, mcp install, completions, clean, test) + xcloom canvas (CLI, MCP, HTTP/SSE & hot-reload) verified"

# 8. v0.9.0 Governance, `xcloom toolchain`, `ITMS-*` v0.9 preflight gates, `xcloom ci report`, and Canvas 2.0 (`audit | modifiers | motion`)
python3 - "$XCLOOM_BIN" "$tmp_dir" <<'PY'
import json, os, plistlib, shutil, struct, subprocess, sys
from pathlib import Path

xcloom_bin = sys.argv[1]
tmp = Path(sys.argv[2])
spm_car_app = tmp / "CloudCarApp.app"
ux_repo = tmp / "UxDemo"
# Hermetic HOME / empty ASC credentials for every call this step adds or changes.
fake_home = tmp / "v9-home"
fake_home.mkdir(parents=True, exist_ok=True)
env_h = dict(os.environ, HOME=str(fake_home), ASC_KEY_ID="", ASC_ISSUER_ID="", ASC_PRIVATE_KEY_PATH="")

# A) `xcloom toolchain status`, `setup-script` (x86_64 & aarch64 validated via `bash -n`), and `dockerfile`
tc_status = json.loads(subprocess.check_output([xcloom_bin, "toolchain", "status", "--repo", str(ux_repo), "--json"], text=True))
assert "installed_xcodes" in tc_status and "sdk_manifest" in tc_status

for arch in ("x86_64", "aarch64"):
    setup_sh = tmp / f"setup-{arch}.sh"
    subprocess.run([xcloom_bin, "toolchain", "setup-script", "--arch", arch, "--out", str(setup_sh)], check=True, capture_output=True)
    sh_txt = setup_sh.read_text()
    assert setup_sh.is_file() and "toolset-${LLVM_ARCH}.tar.gz" in sh_txt and "ld64.lld -v" in sh_txt and "6.4.2" in sh_txt
    subprocess.run(["/bin/bash", "-n", str(setup_sh)], check=True)

df_out = tmp / "Dockerfile.ios"
subprocess.run([xcloom_bin, "toolchain", "dockerfile", "--out", str(df_out)], check=True, capture_output=True)
assert df_out.is_file() and "swift:6.4.2-noble" in df_out.read_text()

# macOS `Contents/MacOS` Hardened Runtime (`--hardened-runtime` -> CodeDirectory v0x20500 + CS_RUNTIME 0x10000)
mac_hr_app = tmp / "HardenedMac.app"
(mac_hr_app / "Contents/MacOS").mkdir(parents=True)
(mac_hr_app / "Contents/Resources").mkdir(parents=True)
mac_bin = bytearray((spm_car_app / "CloudSpmApp").read_bytes())
# Stamp LC_BUILD_VERSION platform=1 (macOS), minos=15.0, sdk=15.2
struct.pack_into("<II", mac_bin, 16, 3, 168)
struct.pack_into("<IIIIII", mac_bin, 176, 0x32, 24, 1, (15 << 16), (15 << 16) | (2 << 8), 0)
(mac_hr_app / "Contents/MacOS/HardenedMac").write_bytes(mac_bin)
(mac_hr_app / "Contents/MacOS/HardenedMac").chmod(0o755)
(mac_hr_app / "Contents/Info.plist").write_bytes(plistlib.dumps({
    "CFBundleIdentifier": "com.example.hardenedmac",
    "CFBundleExecutable": "HardenedMac",
    "CFBundleName": "HardenedMac",
    "CFBundleShortVersionString": "1.0.0",
    "CFBundleVersion": "1",
    "LSMinimumSystemVersion": "15.0",
}, fmt=plistlib.FMT_XML))
hr_res = json.loads(subprocess.check_output([xcloom_bin, "sign", str(mac_hr_app), "--hardened-runtime", "--json"], text=True))
assert hr_res["verified"]["valid"] is True and hr_res["verified"]["hardened_runtime"] is True
assert hr_res["verified"]["code_directory_version"] == 0x20500

# B) v0.9 `xcloom preflight` negative gates: Beta DTXcodeBuild (`ITMS-90111`), static `!<arch>` + leftover Headers (`ITMS-90205`), and LC_BUILD_VERSION minos mismatch (`ITMS-90208`)
beta_app = tmp / "BetaSeedApp.app"
shutil.copytree(spm_car_app, beta_app)
pl = plistlib.loads((beta_app / "Info.plist").read_bytes())
pl["DTXcode"] = "2700"
pl["DTXcodeBuild"] = "17A5241e"  # Beta seed suffix!
pl["DTSDKName"] = "iphoneos26.0"
pl["DTSDKBuild"] = "23A340"
pl["DTPlatformBuild"] = "23A340"
pl["DTPlatformVersion"] = "26.0"
pl["MinimumOSVersion"] = "19.0"
# Inject LC_BUILD_VERSION (minos 18.0 != Info.plist 19.0 -> ITMS-90208) into thin arm64 Mach-O
macho_b = bytearray((beta_app / "CloudSpmApp").read_bytes())
struct.pack_into("<II", macho_b, 16, 3, 168)  # ncmds=3, sizeofcmds=168
struct.pack_into("<IIIIII", macho_b, 176, 0x32, 24, 2, (18 << 16), (26 << 16), 0)
(beta_app / "CloudSpmApp").write_bytes(macho_b)
(beta_app / "CloudSpmApp").chmod(0o755)
(beta_app / "Info.plist").write_bytes(plistlib.dumps(pl, fmt=plistlib.FMT_XML))
fw_bad = beta_app / "Frameworks/BadStatic.framework"
(fw_bad / "Headers").mkdir(parents=True)
(fw_bad / "Headers/Bad.h").write_text("// leftover header\n")
(fw_bad / "BadStatic").write_bytes(b"!<arch>\n/               0           0     0     0       4         `\n\x00\x00\x00\x00")
(fw_bad / "Info.plist").write_bytes(plistlib.dumps({"CFBundleExecutable": "BadStatic"}, fmt=plistlib.FMT_XML))

pre_bad = subprocess.run([xcloom_bin, "preflight", str(beta_app), "--method", "app-store", "--json"], capture_output=True, text=True)
assert pre_bad.returncode != 0
bad_codes = {i["code"] for i in json.loads(pre_bad.stdout)["issues"]}
assert {"ITMS-90111", "ITMS-90205", "ITMS-90208"} <= bad_codes, f"expected v0.9 ITMS codes, got {bad_codes}"

# C) Canvas 2.0 (`audit | modifiers | motion`) + unified `xcloom ci report` + MCP `xcloom_preflight` / `xcloom_toolchain` / `xcloom_ci`
card_swift = ux_repo / "Sources/CardView.swift"
card_swift.write_text('import SwiftUI\nstruct CardView: View {\n    var body: some View {\n        Text("Hello").padding(12).opacity(0.75)\n    }\n}\n')
subprocess.run([xcloom_bin, "canvas", "init", "--repo", str(ux_repo), "--json"], check=True, capture_output=True, env=env_h)

# No preview host has captured a view tree yet: `audit` must report `evidence: "none"` and exit
# non-zero instead of scoring an invented element tree.
aud_none = subprocess.run([xcloom_bin, "canvas", "audit", "--repo", str(ux_repo), "--node", "root", "--json"], capture_output=True, text=True, env=env_h)
assert aud_none.returncode != 0, aud_none.stdout
aud_none_rep = json.loads(aud_none.stdout)
assert aud_none_rep["evidence"] == "none" and aud_none_rep["score"] == 0 and aud_none_rep["issues"] == [], aud_none_rep
assert "no layout evidence" in aud_none.stderr, aud_none.stderr
# An explicitly requested canvas node without evidence fails the CI gate instead of being skipped.
ci_none = subprocess.run([
    xcloom_bin, "ci", "report", str(spm_car_app), "--method", "development",
    "--repo", str(ux_repo), "--canvas-node", "root", "--json"
], capture_output=True, text=True, env=env_h)
assert ci_none.returncode != 0, ci_none.stdout
ci_none_err = json.loads(ci_none.stdout)
assert ci_none_err["ok"] is False and "no layout evidence" in ci_none_err["error"]["message"].lower(), ci_none_err

# Stand in for a view tree captured from a live preview host (same fixture shape as the
# crate's own ci_gate tests): one 28x28pt button, below the 44pt HIG tap-target minimum.
graph = json.loads((ux_repo / ".xcloom/canvas/canvas_graph.json").read_text())
root_tree = Path(next(n for n in graph["nodes"] if n["id"] == "root")["tree_json_path"])
root_tree.write_text(json.dumps({
    "viewport": {"w": 393.0, "h": 852.0},
    "elements": [{"id": "@e1", "role": "Button", "label": "TinyBtn", "frame": {"x": 20.0, "y": 100.0, "w": 28.0, "h": 28.0}}],
}))
aud_out = json.loads(subprocess.check_output([xcloom_bin, "canvas", "audit", "--repo", str(ux_repo), "--node", "root", "--json"], text=True, env=env_h))
assert aud_out["evidence"] == "snapshot" and 0 < aud_out["score"] < 100, aud_out
assert any(i["code"] == "HIG_TAP_TARGET_TOO_SMALL" for i in aud_out["issues"]), aud_out

mods_before = json.loads(subprocess.check_output([xcloom_bin, "canvas", "modifiers", "--repo", str(ux_repo), "--node", "root", "--file", "Sources/CardView.swift", "--json"], text=True))
assert len(mods_before["modifiers"]) == 2
mods_after = json.loads(subprocess.check_output([
    xcloom_bin, "canvas", "modifiers", "--repo", str(ux_repo), "--node", "root",
    "--file", "Sources/CardView.swift", "--rewrite-index", "0", "--value", "20", "--json"
], text=True))
assert mods_after["updated_modifier"]["raw_text"] == ".padding(20)"

# Motion bursts are only captured from a live preview host; without one `--capture` must fail
# and store no frames (it no longer synthesizes them).
mot_bad = subprocess.run([xcloom_bin, "canvas", "motion", "--repo", str(ux_repo), "--node", "root", "--capture", "4", "--json"], capture_output=True, text=True, env=env_h)
assert mot_bad.returncode != 0, mot_bad.stdout
mot_err = json.loads(mot_bad.stdout)
assert mot_err["ok"] is False and "no live preview host" in mot_err["error"]["message"], mot_err
mot_list = json.loads(subprocess.check_output([xcloom_bin, "canvas", "motion", "--repo", str(ux_repo), "--node", "root", "--json"], text=True, env=env_h))
assert mot_list["frames"] == [], mot_list

ci_json = json.loads(subprocess.check_output([
    xcloom_bin, "ci", "report", str(spm_car_app), "--method", "development",
    "--repo", str(ux_repo), "--canvas-node", "root", "--json"
], text=True, env=env_h))
assert ci_json["passed"] is True and ci_json["canvas_audit"]["evidence"] == "snapshot"
assert any(i["code"] == "HIG_TAP_TARGET_TOO_SMALL" for i in ci_json["canvas_audit"]["issues"])
ci_md = subprocess.check_output([
    xcloom_bin, "ci", "report", str(spm_car_app), "--method", "development",
    "--repo", str(ux_repo), "--canvas-node", "root", "--markdown"
], text=True, env=env_h)
assert "## XCLoom PR Gate Report" in ci_md and "HIG_TAP_TARGET_TOO_SMALL" in ci_md

mcp_batch = "\n".join([
    json.dumps({"jsonrpc": "2.0", "id": 101, "method": "tools/call", "params": {"name": "xcloom_preflight", "arguments": {"target": str(spm_car_app), "method": "development"}}}),
    json.dumps({"jsonrpc": "2.0", "id": 102, "method": "tools/call", "params": {"name": "xcloom_toolchain", "arguments": {"action": "status", "repo_dir": str(ux_repo)}}}),
    json.dumps({"jsonrpc": "2.0", "id": 103, "method": "tools/call", "params": {"name": "xcloom_ci", "arguments": {"target": str(spm_car_app), "method": "development", "repo_dir": str(ux_repo), "canvas_node": "root"}}}),
]) + "\n"
mcp_lines = [json.loads(x) for x in subprocess.check_output([xcloom_bin, "mcp"], input=mcp_batch, text=True, env=env_h).strip().splitlines()]
assert len(mcp_lines) == 3 and all(not r["result"].get("isError", False) for r in mcp_lines), f"MCP v0.9 error: {mcp_lines}"
PY
echo "ok    8/11 v0.9 toolchain, ITMS-90111/90205/90208 preflight, canvas audit/modifiers/motion & xcloom ci report verified"

# 9. v0.10.0 Side-by-Side `.dev` HTTP 206 OTA (`xcloom ota`), E2EE Edge Tunnel (`xcloom tunnel`), and Unbypassable Guideline 2.5.2 Hard Gate (`XCLOOM-252-*`)
python3 - "$XCLOOM_BIN" "$tmp_dir" <<'PY'
import json, os, plistlib, shutil, socket, subprocess, sys, time, urllib.error, urllib.request, zipfile
from pathlib import Path

xcloom_bin = sys.argv[1]
tmp = Path(sys.argv[2])
spm_ipa = tmp / "CloudSpmApp.ipa"
spm_car_app = tmp / "CloudCarApp.app"

fake_home = tmp / "v10-home"
fake_home.mkdir(parents=True, exist_ok=True)
env_h = dict(os.environ, HOME=str(fake_home), ASC_KEY_ID="", ASC_ISSUER_ID="", ASC_PRIVATE_KEY="", ASC_PRIVATE_KEY_PATH="")

# A) `xcloom ota --side-by-side --dry-run --json` + live `--once` HTTP 206 Partial Content server
# Without a signing identity + provisioning profile a side-by-side build cannot install on a
# device, so `ota` must refuse (even for --dry-run) rather than report an unusable install link.
ota_refused = subprocess.run([xcloom_bin, "ota", str(spm_ipa), "--side-by-side", "--badge", "DEV", "--dry-run", "--json"], capture_output=True, text=True, env=env_h)
assert ota_refused.returncode != 0, ota_refused.stdout
ota_refused_err = json.loads(ota_refused.stdout)
assert ota_refused_err["ok"] is False and "no signing identity" in ota_refused_err["error"]["message"] and "--adhoc-inspect" in ota_refused_err["error"]["message"], ota_refused_err
# `--adhoc-inspect` is the explicit inspection-only mode: same rewrite, reported as not installable.
# Dry-run never fabricates loopback or tunnel URLs (`null` until a live listener binds).
ota_dry = json.loads(subprocess.check_output([xcloom_bin, "ota", str(spm_ipa), "--side-by-side", "--badge", "DEV", "--dry-run", "--adhoc-inspect", "--json"], text=True, env=env_h))
assert ota_dry["bundle_id"] == "com.example.cloudspm.dev"
assert ota_dry["original_bundle_id"] == "com.example.cloudspm"
assert ota_dry["status"] == "dry_run" and ota_dry["dry_run"] is True, ota_dry
assert ota_dry["url_assigned_at_runtime"] is True, ota_dry
assert ota_dry["itms_services_url"] is None and ota_dry["install_url"] is None, ota_dry
assert ota_dry["installable"] is False and ota_dry["installability"]["installable"] is False, ota_dry
assert any("not installable" in w for w in ota_dry["warnings"]) and any("HTTPS" in w for w in ota_dry["warnings"]), ota_dry["warnings"]

s = socket.socket()
s.bind(("127.0.0.1", 0))
ota_port = s.getsockname()[1]
s.close()

ota_proc = subprocess.Popen(
    # Unsigned fixture + loopback URL: only allowed as an `--adhoc-inspect` build (asserted below).
    [xcloom_bin, "ota", str(spm_ipa), "--side-by-side", "--adhoc-inspect", "--port", str(ota_port), "--once", "--json"],
    env=env_h,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
)
try:
    # Read initial JSON report printed on stdout once server binds
    buf_lines = []
    while True:
        ln = ota_proc.stdout.readline()
        assert ln, f"xcloom ota exited prematurely: {ota_proc.stderr.read()}"
        buf_lines.append(ln)
        # Only the unindented closing brace ends the pretty-printed report (it nests `installability`).
        if ln.rstrip() == "}":
            break
    ota_live = json.loads("".join(buf_lines))
    assert ota_live["installable"] is False, ota_live
    inst_html = urllib.request.urlopen(ota_live["install_url"], timeout=3).read().decode()
    assert "itms-services://" in inst_html and "com.example.cloudspm.dev" in inst_html
    mf_xml = urllib.request.urlopen(ota_live["manifest_url"], timeout=3).read()
    mf_pl = plistlib.loads(mf_xml)
    assert mf_pl["items"][0]["metadata"]["bundle-identifier"] == "com.example.cloudspm.dev"

    # RFC 9110 Range GET `bytes=0-63` probe MUST return 206 Partial Content and keep `--once` alive until final byte!
    range_req = urllib.request.Request(ota_live["ipa_url"], headers={"Range": "bytes=0-63"})
    with urllib.request.urlopen(range_req, timeout=3) as r206:
        assert r206.status == 206, f"expected 206 Partial Content, got {r206.status}"
        cr_head = r206.headers.get("Content-Range", "")
        assert cr_head.startswith("bytes 0-63/"), cr_head
        total_ipa_sz = int(cr_head.split("/")[-1])
        chunk_64 = r206.read()
        assert len(chunk_64) == 64 and chunk_64[:2] == b"PK"
    assert ota_proc.poll() is None, "`ota --once` must NOT shut down on partial Range: bytes=0-63 probe!"

    # Final byte range (`bytes=64-{total-1}`) flushes remaining IPA bytes and triggers `--once` clean exit!
    tail_req = urllib.request.Request(ota_live["ipa_url"], headers={"Range": f"bytes=64-{total_ipa_sz - 1}"})
    with urllib.request.urlopen(tail_req, timeout=3) as r_tail:
        assert r_tail.status == 206, f"expected 206 Partial Content on tail range, got {r_tail.status}"
        tail_bytes = r_tail.read()
        assert len(chunk_64) + len(tail_bytes) == total_ipa_sz

    ota_proc.wait(timeout=5)
    assert ota_proc.returncode == 0
finally:
    if ota_proc.poll() is None:
        ota_proc.terminate()
        ota_proc.wait(timeout=3)

# B) Live `xcloom tunnel start` + `xcloom tunnel status` + `xcloom tunnel push-dylib --dry-run`
tun_proc = subprocess.Popen(
    [xcloom_bin, "tunnel", "start", "--port", "0", "--json"],
    env=env_h,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
)
try:
    tlines = []
    while True:
        ln = tun_proc.stdout.readline()
        assert ln, f"xcloom tunnel start exited early: {tun_proc.stderr.read()}"
        tlines.append(ln)
        # Only the unindented closing brace ends the pretty-printed report.
        if ln.rstrip() == "}":
            break
    tun_info = json.loads("".join(tlines))
    assert tun_info["room_id"].startswith("rm_"), tun_info
    assert "pair_url" not in tun_info and "room_token" not in tun_info, f"tunnel secrets must stay in 0600 files, not JSON stdout: {tun_info}"
    pair_link = Path(tun_info["pair_link_file"]).read_text().strip()
    assert "xcloom://edge-pair?" in pair_link, pair_link
    env_pairs = {}
    for raw_ln in Path(tun_info["device_env_file"]).read_text().splitlines():
        if "=" in raw_ln:
            k, v = raw_ln.split("=", 1)
            env_pairs[k.strip()] = v.strip().strip("'\"")
    room_token = env_pairs["XCLOOM_ROOM_TOKEN"]

    st_info = json.loads(subprocess.check_output([
        xcloom_bin, "tunnel", "status",
        "--relay-url", tun_info["relay_url"],
        "--room-id", tun_info["room_id"],
        "--room-token", room_token,
        "--json"
    ], text=True, env=env_h))
    assert st_info["ok"] is True and st_info["health"]["status"] == "ok"

    fake_dylib = tmp / "hot_patch_v10.dylib"
    fake_dylib.write_bytes((spm_car_app / "CloudSpmApp").read_bytes())
    push_dry = json.loads(subprocess.check_output([
        xcloom_bin, "tunnel", "push-dylib", str(fake_dylib), "--dry-run", "--json"
    ], text=True, env=env_h))
    assert push_dry["ok"] is True and push_dry["dry_run"] is True and push_dry["bytes_sent"] > 0
finally:
    tun_proc.terminate()
    try:
        tun_proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        tun_proc.kill()
        tun_proc.wait(timeout=3)

# C) Unbypassable App Store Guideline 2.5.2 Hard Gate (`XCLOOM-252-*`) blocks `upload-asc --skip-preflight`
tainted_stage = tmp / "tainted-stage"
tainted_app = tainted_stage / "Payload/Tainted.app"
shutil.copytree(spm_car_app, tainted_app)
(tainted_app / "Frameworks").mkdir(exist_ok=True)
(tainted_app / "Frameworks/libXCLoomHotAgent.dylib").write_bytes((spm_car_app / "CloudSpmApp").read_bytes())
tpl = plistlib.loads((tainted_app / "Info.plist").read_bytes())
tpl["XCLoomTunnelEndpoint"] = "https://edge.example.com"
(tainted_app / "Info.plist").write_bytes(plistlib.dumps(tpl, fmt=plistlib.FMT_XML))
tainted_ipa = tmp / "Tainted252.ipa"
with zipfile.ZipFile(tainted_ipa, "w", zipfile.ZIP_DEFLATED) as zf:
    for p in sorted(tainted_stage.rglob("*")):
        if p.is_file():
            zf.write(p, p.relative_to(tainted_stage).as_posix())

up_bad = subprocess.run([
    xcloom_bin, "upload-asc", str(tainted_ipa),
    "--bundle-id", "com.example.cloudcar", "--build-number", "99", "--skip-preflight"
], capture_output=True, text=True, env=env_h)
assert up_bad.returncode != 0 and "XCLOOM-252-" in up_bad.stderr, f"expected XCLOOM-252-* hard gate, got: {up_bad.stderr}"
PY
echo "ok    9/11 v0.10 off-LAN side-by-side HTTP 206 OTA, E2EE tunnel & unbypassable XCLOOM-252-* gate verified"

# 10. v0.10.0 Agent Skill Zero-Drift (`xcloom skill`), Differential Oracle & Anti-Tamper Checklist (`xcloom verify`), Diagnostics & UI-Diff CLI/MCP, and MCP Tool Parity
python3 - "$XCLOOM_BIN" "$repo_dir" "$tmp_dir" <<'PY'
import base64, json, os, shutil, subprocess, sys
from pathlib import Path

xcloom_bin = sys.argv[1]
repo_root = Path(sys.argv[2])
tmp = Path(sys.argv[3])
spm_ipa = tmp / "CloudSpmApp.ipa"

fake_home = tmp / "v10-skill-home"
fake_home.mkdir(parents=True, exist_ok=True)
env_h = dict(os.environ, HOME=str(fake_home))

# A) `xcloom skill check`, `install`, and `status`
sk_chk = json.loads(subprocess.check_output([xcloom_bin, "skill", "check", "--repo", str(repo_root), "--json"], text=True, env=env_h))
has_server = subprocess.run([xcloom_bin, "server", "--help"], capture_output=True).returncode == 0
has_worker = subprocess.run([xcloom_bin, "worker", "--help"], capture_output=True).returncode == 0
has_linux = subprocess.run([xcloom_bin, "linux-build", "--help"], capture_output=True).returncode == 0
expected_cli_total = 69 + (2 if has_server else 0) + (1 if has_worker else 0) + (2 if has_linux else 0)
expected_mcp_total = 37 + (1 if has_linux else 0)
assert sk_chk["ok"] is True and sk_chk["cli_subcommands_total"] == expected_cli_total and sk_chk["mcp_tools_total"] == expected_mcp_total, (sk_chk, expected_cli_total, expected_mcp_total)

sk_dest = tmp / "installed-skill"
sk_inst = json.loads(subprocess.check_output([xcloom_bin, "skill", "install", "--dir", str(sk_dest), "--json"], text=True, env=env_h))
assert sk_inst["ok"] is True and (sk_dest / "SKILL.md").is_file() and (sk_dest / "references/ota-and-cloudflare-tunnel.md").is_file()

sk_stat = json.loads(subprocess.check_output([xcloom_bin, "skill", "status", "--repo", str(tmp), "--json"], text=True, env=env_h))
assert sk_stat["skill_name"] == "xcloom" and len(sk_stat["embedded_files"]) == 6

# B) `xcloom verify diff-ipa` & anti-tamper `xcloom verify checklist`
diff_ok = json.loads(subprocess.check_output([xcloom_bin, "verify", "diff-ipa", str(spm_ipa), str(spm_ipa), "--no-codesign", "--json"], text=True, env=env_h))
assert diff_ok["equivalent"] is True

chk_repo = tmp / "chk-repo"
(chk_repo / "architecture").mkdir(parents=True)
(chk_repo / "crates/xcloom-core/src").mkdir(parents=True)
if (repo_root / "architecture/reliability-checklist.json").is_file() and (repo_root / "REVIEW.md").is_file():
    shutil.copy2(repo_root / "architecture/reliability-checklist.json", chk_repo / "architecture/reliability-checklist.json")
    shutil.copy2(repo_root / "REVIEW.md", chk_repo / "REVIEW.md")
else:
    (chk_repo / "architecture/reliability-checklist.json").write_text(json.dumps({
        "version": 1,
        "items": [{
            "id": "XCL-REL-001",
            "title": "Tunnel session crypto invariants",
            "path_patterns": ["crates/xcloom-core/src/edge_tunnel.rs"],
            "diff_patterns": ["TunnelSessionCrypto"],
            "incident": "test-fixture",
            "check_hint": "verify tunnel crypto",
            "test_filter": "edge_tunnel",
        }],
    }))
    (chk_repo / "REVIEW.md").write_text("# Review Rules\n")
(chk_repo / "crates/xcloom-core/src/edge_tunnel.rs").write_text("pub fn v1() {}\n")
subprocess.run(["git", "-C", str(chk_repo), "init", "-q", "-b", "main"], check=True)
subprocess.run(["git", "-C", str(chk_repo), "-c", "user.name=T", "-c", "user.email=t@example.com", "add", "."], check=True)
subprocess.run(["git", "-C", str(chk_repo), "-c", "user.name=T", "-c", "user.email=t@example.com", "commit", "-q", "-m", "base"], check=True)

(chk_repo / "crates/xcloom-core/src/edge_tunnel.rs").write_text("pub struct TunnelSessionCrypto;\n")
chk_res = json.loads(subprocess.check_output([xcloom_bin, "verify", "checklist", "--repo", str(chk_repo), "--base", "main", "--json"], text=True, env=env_h))
assert chk_res["passed"] is True and chk_res["triggered_count"] >= 1

# C) MCP `tools/call` across all 4 new v0.10 tools
fake_dylib = tmp / "hot_patch_v10.dylib"
mcp_v10 = "\n".join([
    json.dumps({"jsonrpc": "2.0", "id": 201, "method": "tools/call", "params": {"name": "xcloom_skill", "arguments": {"action": "check", "repo_dir": str(repo_root)}}}),
    json.dumps({"jsonrpc": "2.0", "id": 202, "method": "tools/call", "params": {"name": "xcloom_ota", "arguments": {"target": str(spm_ipa), "side_by_side": True, "dry_run": True}}}),
    json.dumps({"jsonrpc": "2.0", "id": 203, "method": "tools/call", "params": {"name": "xcloom_tunnel", "arguments": {"action": "push_dylib", "dylib_path": str(fake_dylib), "dry_run": True}}}),
    json.dumps({"jsonrpc": "2.0", "id": 204, "method": "tools/call", "params": {"name": "xcloom_verify", "arguments": {"action": "checklist", "repo_dir": str(chk_repo), "base": "main"}}}),
    json.dumps({"jsonrpc": "2.0", "id": 205, "method": "tools/call", "params": {"name": "xcloom_ota", "arguments": {"target": str(spm_ipa), "side_by_side": True, "dry_run": True, "adhoc_inspect": True}}}),
]) + "\n"
mcp_resps = {r["id"]: r for r in (json.loads(x) for x in subprocess.check_output([xcloom_bin, "mcp"], input=mcp_v10, text=True, env=env_h).strip().splitlines())}
assert sorted(mcp_resps) == [201, 202, 203, 204, 205], f"MCP v0.10 ids: {sorted(mcp_resps)}"
assert all(not mcp_resps[i]["result"].get("isError", False) for i in (201, 203, 204, 205)), f"MCP v0.10 error: {mcp_resps}"
# An unsigned side-by-side OTA cannot install on a device, so MCP reports a tool error whose first
# content item is the human-readable reason (it no longer returns a usable-looking install link).
ota_mcp_err = mcp_resps[202]["result"]
assert ota_mcp_err["isError"] is True and "no signing identity" in ota_mcp_err["content"][0]["text"], ota_mcp_err
ota_mcp_ok = json.loads(mcp_resps[205]["result"]["content"][0]["text"])
assert ota_mcp_ok["bundle_id"] == "com.example.cloudspm.dev" and ota_mcp_ok["installable"] is False, ota_mcp_ok

# D) Disk, error explainer, diff-ui, simulator snapshot, linkmap order-profile, and init hermetic verification
import time as _time
disk_home = tmp / "disk-home"
stale_dd = disk_home / "Library/Developer/Xcode/DerivedData/OldDemo-abcdef"
stale_dd.mkdir(parents=True)
stale_blob = stale_dd / "blob.bin"
stale_blob.write_bytes(b"x" * 4096)
old_ts = _time.time() - 48 * 3600
os.utime(stale_blob, (old_ts, old_ts))
os.utime(stale_dd, (old_ts, old_ts))
disk_env = dict(env_h, XCLOOM_DISK_HOME=str(disk_home), XCLOOM_SIM_SNAPSHOT_DIR=str(tmp / "sim-snaps"))

disk_scan = json.loads(subprocess.check_output([xcloom_bin, "disk", "--json"], text=True, env=disk_env))
assert disk_scan["total_logical_bytes"] >= 4096 and disk_scan["total_reclaimable_logical_bytes"] >= 4096, disk_scan
disk_dry = json.loads(subprocess.check_output([xcloom_bin, "disk", "prune", "--safe", "--json"], text=True, env=disk_env))
assert disk_dry["dry_run"] is True and disk_dry["would_free_bytes"] >= 4096 and stale_dd.is_dir(), disk_dry
disk_apply = json.loads(subprocess.check_output([xcloom_bin, "disk", "prune", "--safe", "--apply", "--json"], text=True, env=disk_env))
assert disk_apply["dry_run"] is False and disk_apply["freed_logical_bytes"] >= 4096 and not stale_dd.exists(), disk_apply

exp_res = json.loads(subprocess.check_output([
    xcloom_bin, "explain",
    'Unable to install "DemoApp": error 0xe8008015 (A valid provisioning profile for this executable was not found.)',
    "--fix", "--json"
], text=True, env=disk_env))
assert exp_res["matched"] is True and len(exp_res["diagnoses"]) >= 1, exp_res
assert (exp_res.get("footer") or "").startswith("Hint:"), exp_res

snap_list = json.loads(subprocess.check_output([xcloom_bin, "sim", "snapshot", "list", "--json"], text=True, env=disk_env))
assert snap_list["ok"] is True and snap_list["count"] == 0 and snap_list["snapshots"] == [], snap_list

tiny_png = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAEElEQVR4nGP4z8AARAwQCgAf7gP9i18U1AAAAABJRU5ErkJggg=="
)
du_base = tmp / "du-base"
du_head = tmp / "du-head"
du_out = tmp / "du-out"
du_md = tmp / "du-report.md"
du_base.mkdir()
du_head.mkdir()
(du_base / "light.png").write_bytes(tiny_png)
(du_head / "light.png").write_bytes(tiny_png)
du_res = json.loads(subprocess.check_output([
    xcloom_bin, "diff-ui", "--base-dir", str(du_base), "--head-dir", str(du_head),
    "--out-dir", str(du_out), "--out-md", str(du_md), "--json"
], text=True, env=disk_env))
assert du_res["report"]["verdict"] == "pass" and du_md.is_file(), du_res

w17_lm = tmp / "w17-LinkMap.txt"
w17_lm.write_text("# Path: /tmp/Sample\n# Arch: arm64\n# Object files:\n[  0] linker synthesized\n[  1] /tmp/Pods/Alamofire/Request.o\n# Sections:\n# Address\tSize\tSegment\tSection\n0x100004000\t0x00000400\t__TEXT\t__text\n# Symbols:\n# Address\tSize\tFile\tName\n0x100004000\t0x00000400\t[  1]\t_af_request\n")
lm_res = json.loads(subprocess.check_output([
    xcloom_bin, "order-profile", "--linkmap", str(w17_lm), "--json"
], text=True, env=disk_env))
assert len(lm_res["package_leaderboard"]) >= 1, lm_res

# Subproject team_id detection & `missing_generated_project` on `--no-generate`
gen_only = tmp / "GenOnlyApp"
gen_only.mkdir()
(gen_only / "project.yml").write_text("name: GenOnlyApp\n")
gen_err_run = subprocess.run([xcloom_bin, "init", "--repo", str(gen_only), "--no-generate", "--json"], capture_output=True, text=True, env=disk_env)
assert gen_err_run.returncode != 0
gen_err_doc = json.loads(gen_err_run.stdout)
assert gen_err_doc["error"]["code"] == "missing_generated_project", gen_err_doc

sub_team = tmp / "SubTeamApp"
(sub_team / "ios/SubApp.xcodeproj/xcshareddata/xcschemes").mkdir(parents=True)
(sub_team / "ios/SubApp.xcodeproj/project.pbxproj").write_text('// !$*UTF8*$!\n{\n  DEVELOPMENT_TEAM = SUBTEAM123;\n}\n')
(sub_team / "ios/SubApp.xcodeproj/xcshareddata/xcschemes/SubApp.xcscheme").write_text("<Scheme/>\n")
subprocess.run([xcloom_bin, "init", "--repo", str(sub_team), "--skip-merge-drivers", "--skip-mcp", "--skip-skill", "--skip-doctor", "--json"], check=True, capture_output=True, text=True, env=disk_env)
sub_cfg = json.loads((sub_team / ".xcloom.json").read_text())
assert sub_cfg["team_id"] == "SUBTEAM123", sub_cfg

# MCP tools/call for `xcloom_explain`, `xcloom_diff_ui`, `xcloom_disk`, and `xcloom_sim` safety guards
mcp_w17 = "\n".join([
    json.dumps({"jsonrpc": "2.0", "id": 301, "method": "tools/call", "params": {"name": "xcloom_explain", "arguments": {"text": "error: Sandbox: bash(1234) deny(1) file-write-create /tmp/out.txt"}}}),
    json.dumps({"jsonrpc": "2.0", "id": 302, "method": "tools/call", "params": {"name": "xcloom_diff_ui", "arguments": {"repo_dir": str(tmp), "base_dir": str(du_base), "head_dir": str(du_head), "out_dir": str(tmp / "du-mcp-out")}}}),
    json.dumps({"jsonrpc": "2.0", "id": 303, "method": "tools/call", "params": {"name": "xcloom_sim", "arguments": {"action": "snapshot_save", "name": "bad", "bundle_id": "com.example.app", "udid": "booted"}}}),
    json.dumps({"jsonrpc": "2.0", "id": 304, "method": "tools/call", "params": {"name": "xcloom_disk", "arguments": {"action": "prune", "older_than_days": "30"}}}),
    json.dumps({"jsonrpc": "2.0", "id": 305, "method": "tools/call", "params": {"name": "xcloom_diff_ui", "arguments": {"repo_dir": str(du_base), "base_dir": str(du_base), "head_dir": str(du_head), "out_md": str(tmp / "escaped.md")}}}),
]) + "\n"
w17_resps = {r["id"]: r for r in (json.loads(x) for x in subprocess.check_output([xcloom_bin, "mcp"], input=mcp_w17, text=True, env=disk_env).strip().splitlines())}
assert sorted(w17_resps) == [301, 302, 303, 304, 305], w17_resps
assert all(not w17_resps[i]["result"].get("isError", False) for i in (301, 302)), w17_resps
assert all(w17_resps[i]["result"].get("isError", False) is True for i in (303, 305)), w17_resps
assert w17_resps[304].get("error", {}).get("code") == -32602 or w17_resps[304].get("result", {}).get("isError") is True, w17_resps[304]
assert not (tmp / "escaped.md").exists(), "MCP diff-ui must refuse out_md outside repo_dir"
w17_exp_body = json.loads(w17_resps[301]["result"]["content"][0]["text"])
assert w17_exp_body["matched"] is True and len(w17_exp_body["diagnoses"]) >= 1, w17_exp_body

# CLI hardening checks: explicit UUID required for sim snapshot, explicit --ordered-app for order-profile --verify, reject --live --prepare-only
bad_snap = subprocess.run([xcloom_bin, "sim", "snapshot", "save", "s1", "--bundle-id", "com.example.app", "--udid", "booted"], capture_output=True, text=True, env=disk_env)
assert bad_snap.returncode != 0 and "booted" in bad_snap.stderr.lower(), bad_snap.stderr
bad_verify = subprocess.run([xcloom_bin, "order-profile", "--verify", "--app", str(spm_ipa), "--order-file", str(w17_lm)], capture_output=True, text=True, env=disk_env)
assert bad_verify.returncode != 0 and "--ordered-app" in bad_verify.stderr, bad_verify.stderr
bad_live_prep = subprocess.run([xcloom_bin, "preview", "--live", "--prepare-only", str(tmp / "prep"), "--relay-url", "https://preview.example.com"], capture_output=True, text=True, env=disk_env)
assert bad_live_prep.returncode != 0, bad_live_prep.stderr

# E) Crash diagnostics, logs UUID guard, build trace, selective tests, and diff-ui PR comment hermetic verification
diag_dir = tmp / "diag-reports"
diag_dir.mkdir()
w20_ips = diag_dir / "DemoApp-2026-11-22-120000.ips"
w20_ips.write_text(
    json.dumps({"app_name": "DemoApp", "timestamp": "2026-11-22 12:00:00.00 +0000", "bug_type": "309", "os_version": "iPhone OS 18.0"}) + "\n" +
    json.dumps({
        "procName": "DemoApp",
        "bundleID": "com.example.DemoApp",
        "pid": 2020,
        "exception": {"type": "EXC_BAD_ACCESS", "signal": "SIGSEGV", "subtype": "KERN_INVALID_ADDRESS at 0x0"},
        "faultingThread": 0,
        "usedImages": [{"source": "P", "arch": "arm64", "base": 4294967296, "size": 65536, "uuid": "11111111-2222-3333-4444-555555555555", "path": "/private/var/DemoApp.app/DemoApp", "name": "DemoApp"}],
        "threads": [{"triggered": True, "frames": [{"imageIndex": 0, "imageOffset": 4096}]}],
    }) + "\n"
)
w20_env = dict(disk_env, XCLOOM_DIAGNOSTIC_REPORTS_DIR=str(diag_dir))

crash_list = json.loads(subprocess.check_output([xcloom_bin, "crash", "list", "--json"], text=True, env=w20_env))
assert crash_list["count"] == 1 and crash_list["reports"][0]["app_name"] == "DemoApp", crash_list
crash_latest = json.loads(subprocess.check_output([xcloom_bin, "crash", "latest", "--json"], text=True, env=w20_env))
assert crash_latest["ok"] is True and crash_latest["app_name"] == "DemoApp", crash_latest

bad_logs = subprocess.run([xcloom_bin, "logs", "--udid", "booted", "--json"], capture_output=True, text=True, env=w20_env)
assert bad_logs.returncode != 0, bad_logs.stdout

# `xcloom trace` on persisted trace JSON + `--chrome-trace` output validation
w20_trace = tmp / "w20-trace.json"
w20_chrome = tmp / "w20-chrome.json"
w20_trace.write_text(json.dumps({
    "schema_version": 1,
    "engine": "direct",
    "recorded_at_unix": 1763800000,
    "repo": str(tmp),
    "scheme": "DemoApp",
    "total_wall_ms": 420.0,
    "critical_path_ms": 420.0,
    "spans": [{"id": "span-0001", "name": "Compile App.swift", "category": "compile-swift", "target": "DemoApp", "file": "Sources/App.swift", "start_ms": 0.0, "duration_ms": 420.0, "lane": 0, "cached": False}],
    "target_breakdown": [{"target": "DemoApp", "total_ms": 420.0, "span_count": 1, "cached_count": 0, "slowest_span_ms": 420.0}],
    "critical_path_spans": ["span-0001"],
    "slowest_files": [{"file": "Sources/App.swift", "target": "DemoApp", "duration_ms": 420.0, "category": "compile-swift"}],
    "slow_typechecks": [],
    "warnings": [],
}))
tr_out = json.loads(subprocess.check_output([xcloom_bin, "trace", str(w20_trace), "--chrome-trace", str(w20_chrome), "--json"], text=True, env=w20_env))
assert tr_out["ok"] is True and w20_chrome.is_file() and len(json.loads(w20_chrome.read_text())["traceEvents"]) >= 1, tr_out

# `xcloom test --affected HEAD~1..HEAD --dry-run` + `--only-failed` clean error on empty history
aff_repo = tmp / "AffPkg"
(aff_repo / "Sources/Core").mkdir(parents=True)
(aff_repo / "Tests/CoreTests").mkdir(parents=True)
(aff_repo / "Package.swift").write_text('// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: "AffPkg", targets: [.target(name: "Core"), .testTarget(name: "CoreTests", dependencies: ["Core"])])\n')
(aff_repo / "Sources/Core/Core.swift").write_text("public let v = 1\n")
(aff_repo / "Tests/CoreTests/CoreTests.swift").write_text("import XCTest\nfinal class CoreTests: XCTestCase { func testOne() {} }\n")
subprocess.run(["git", "-C", str(aff_repo), "init", "-q", "-b", "main"], check=True)
subprocess.run(["git", "-C", str(aff_repo), "-c", "user.name=T", "-c", "user.email=t@example.com", "add", "."], check=True)
subprocess.run(["git", "-C", str(aff_repo), "-c", "user.name=T", "-c", "user.email=t@example.com", "commit", "-q", "-m", "base"], check=True)
(aff_repo / "Sources/Core/Core.swift").write_text("public let v = 2\n")
subprocess.run(["git", "-C", str(aff_repo), "-c", "user.name=T", "-c", "user.email=t@example.com", "add", "."], check=True)
subprocess.run(["git", "-C", str(aff_repo), "-c", "user.name=T", "-c", "user.email=t@example.com", "commit", "-q", "-m", "edit core"], check=True)

aff_dry = json.loads(subprocess.check_output([xcloom_bin, "test", "--repo", str(aff_repo), "--affected", "HEAD~1..HEAD", "--dry-run", "--json"], text=True, env=w20_env))
assert aff_dry["ok"] is True and aff_dry["dry_run"] is True and "CoreTests" in aff_dry["selected_filters"], aff_dry
only_fail_err = subprocess.run([xcloom_bin, "test", "--repo", str(aff_repo), "--only-failed", "--json"], capture_output=True, text=True, env=w20_env)
assert only_fail_err.returncode != 0, only_fail_err.stdout

# `xcloom diff-ui --init-baseline` + `--baseline-config` + `--comment-pr 42 --dry-run-comment`
bl_repo = tmp / "BaselineRepo"
bl_repo.mkdir()
bl_init = json.loads(subprocess.check_output([xcloom_bin, "diff-ui", "--repo", str(bl_repo), "--init-baseline", "--json"], text=True, env=w20_env))
assert bl_init["ok"] is True and (bl_repo / ".xcloom-ui-baseline.json").is_file(), bl_init
bl_dup = subprocess.run([xcloom_bin, "diff-ui", "--repo", str(bl_repo), "--init-baseline", "--json"], capture_output=True, text=True, env=w20_env)
assert bl_dup.returncode != 0, bl_dup.stdout
du_pr = json.loads(subprocess.check_output([
    xcloom_bin, "diff-ui", "--repo", str(bl_repo), "--base-dir", str(du_base), "--head-dir", str(du_head),
    "--out-dir", str(bl_repo / "out"), "--comment-pr", "42", "--gh-repo", "acme/demo", "--dry-run-comment", "--json"
], text=True, env=w20_env))
assert du_pr["pr_comment"]["dry_run"] is True and "<!-- xcloom-diff-ui-card:v1 -->" in du_pr["pr_comment"]["body"], du_pr

# MCP `xcloom_crash`, `xcloom_logs` guard, and `xcloom_trace`
mcp_w20 = "\n".join([
    json.dumps({"jsonrpc": "2.0", "id": 401, "method": "tools/call", "params": {"name": "xcloom_crash", "arguments": {"target": str(w20_ips)}}}),
    json.dumps({"jsonrpc": "2.0", "id": 402, "method": "tools/call", "params": {"name": "xcloom_logs", "arguments": {"udid": "booted"}}}),
    json.dumps({"jsonrpc": "2.0", "id": 403, "method": "tools/call", "params": {"name": "xcloom_trace", "arguments": {"target": str(w20_trace)}}}),
]) + "\n"
w20_resps = {r["id"]: r for r in (json.loads(x) for x in subprocess.check_output([xcloom_bin, "mcp"], input=mcp_w20, text=True, env=w20_env).strip().splitlines())}
assert not w20_resps[401]["result"].get("isError", False), w20_resps[401]
assert w20_resps[402]["result"].get("isError", False) is True, w20_resps[402]
assert not w20_resps[403]["result"].get("isError", False), w20_resps[403]
PY
echo "ok   10/11 v0.10 skill zero-drift, verify diff-ipa/checklist, diagnostics/UI-diff CLI & MCP verified"

# 11. Zero-Assumption Stranger-Machine Clean-Room DX & `install.sh` Hardening Suite
sh -n install.sh
python3 - "$XCLOOM_BIN" "$repo_dir" "$tmp_dir" <<'PY'
import json, os, subprocess, sys
from pathlib import Path

xcloom_bin = sys.argv[1]
repo_root = Path(sys.argv[2])
tmp = Path(sys.argv[3])

cr_root = tmp / "clean-room-stranger"
cr_home = cr_root / "home"
cr_tmp = cr_root / "tmp"
cr_empty = cr_root / "empty-dir"
for d in (cr_home, cr_tmp, cr_empty):
    d.mkdir(parents=True, exist_ok=True)

scrub_env = {
    "HOME": str(cr_home),
    "TMPDIR": str(cr_tmp),
    "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
}
empty_path_env = {
    "HOME": str(cr_home),
    "TMPDIR": str(cr_tmp),
    "PATH": "",
}

def run_cr(args, env=scrub_env, cwd=cr_empty, stdin_text=None):
    return subprocess.run(
        [xcloom_bin, *args],
        cwd=str(cwd),
        env=env,
        input=stdin_text,
        capture_output=True,
        text=True,
    )

# A) Core help, opt-out telemetry defaults (read-only status, first-run notice, CI disabled), & doctor in scrubbed env
assert run_cr(["--help"]).returncode == 0
assert run_cr(["bench", "--help"]).returncode == 0

tel_cfg = cr_home / ".config/xcloom/telemetry.json"
cr_no_net_env = dict(scrub_env)
cr_no_net_env["XCLOOM_TELEMETRY_URL"] = "http://127.0.0.1:1/noop"

tel_status_run = run_cr(["telemetry", "status", "--json"], env=cr_no_net_env)
assert tel_status_run.returncode == 0, tel_status_run.stderr
tel_status_doc = json.loads(tel_status_run.stdout)
assert tel_status_doc["ok"] is True and tel_status_doc["enabled"] is True, tel_status_doc
assert not tel_cfg.exists(), "read-only telemetry status must not create telemetry.json"

ci_env = dict(cr_no_net_env)
ci_env["CI"] = "true"
tel_ci_status = run_cr(["telemetry", "status", "--json"], env=ci_env)
assert tel_ci_status.returncode == 0 and json.loads(tel_ci_status.stdout)["enabled"] is False, tel_ci_status.stdout

doc_human = run_cr(["doctor"], env=cr_no_net_env)
assert doc_human.returncode in (0, 1) and "Command tools" in doc_human.stdout, doc_human.stdout + doc_human.stderr
assert "xcloom telemetry off" in doc_human.stderr, f"expected one-time opt-out telemetry notice on stderr: {doc_human.stderr}"
assert tel_cfg.is_file(), "first human command must persist telemetry.json with notice_shown=true"

doc_human_2 = run_cr(["doctor"], env=cr_no_net_env)
assert "xcloom telemetry off" not in doc_human_2.stderr, f"first-run telemetry notice must not repeat: {doc_human_2.stderr}"

tel_off_run = run_cr(["telemetry", "off", "--json"], env=cr_no_net_env)
assert tel_off_run.returncode == 0 and json.loads(tel_off_run.stdout)["enabled"] is False, tel_off_run.stdout + tel_off_run.stderr
tel_on_run = run_cr(["telemetry", "on", "--json"], env=cr_no_net_env)
assert tel_on_run.returncode == 0 and json.loads(tel_on_run.stdout)["enabled"] is True, tel_on_run.stdout + tel_on_run.stderr
doc_json_run = run_cr(["doctor", "--json"], env=cr_no_net_env)
assert "xcloom telemetry off" not in doc_json_run.stderr, f"doctor --json must never emit telemetry notice: {doc_json_run.stderr}"
assert doc_json_run.returncode in (0, 1), doc_json_run.stderr
doc_json = json.loads(doc_json_run.stdout)
assert doc_json_run.returncode == (0 if doc_json.get("ok") else 1), (doc_json_run.returncode, doc_json)
assert isinstance(doc_json["host_tools"], list) and len(doc_json["host_tools"]) >= 1, doc_json
assert isinstance(doc_json["host_tools_ready"], bool), doc_json
real_home = os.environ.get("HOME", "")
if real_home and real_home != str(cr_home):
    assert real_home not in doc_json_run.stdout, "doctor --json leaked host HOME"

doc_empty_path = run_cr(["doctor", "--json"], env=empty_path_env)
assert doc_empty_path.returncode == 1, doc_empty_path.stdout + doc_empty_path.stderr
doc_ep_json = json.loads(doc_empty_path.stdout)
assert doc_ep_json["ok"] is False and doc_ep_json["host_tools_ready"] is False, doc_ep_json
assert any(t["name"] == "git" and not t["available"] and t.get("remediation") for t in doc_ep_json["host_tools"]), doc_ep_json
doc_ep_human = run_cr(["doctor"], env=empty_path_env)
assert doc_ep_human.returncode == 1 and "missing git" in doc_ep_human.stdout, doc_ep_human.stdout

# B) `init` and `build` error DX on missing / non-Xcode directories
init_missing = run_cr(["init", "--repo", str(cr_root / "missing-repo"), "--json"])
assert init_missing.returncode != 0
assert json.loads(init_missing.stdout)["error"]["code"] == "repo_not_found", init_missing.stdout

init_empty = run_cr(["init", "--repo", str(cr_empty), "--json"])
assert init_empty.returncode != 0
assert json.loads(init_empty.stdout)["error"]["code"] == "project_not_found", init_empty.stdout

build_empty = run_cr(["build", "--local", "--repo", str(cr_empty), "--json"])
assert build_empty.returncode != 0
assert json.loads(build_empty.stdout)["error"]["code"] == "project_not_found", build_empty.stdout

# C) `explain` error DX: empty piped stdin, nonexistent log path, directory path, missing project marker on --apply
exp_empty = run_cr(["explain", "--json"], stdin_text="")
assert exp_empty.returncode != 0
assert json.loads(exp_empty.stdout)["error"]["code"] == "missing_input", exp_empty.stdout

exp_missing_file = run_cr(["explain", str(cr_root / "no-such-build.log"), "--json"])
assert exp_missing_file.returncode != 0
assert json.loads(exp_missing_file.stdout)["error"]["code"] == "input_file_not_found", exp_missing_file.stdout

exp_dir = run_cr(["explain", str(cr_empty), "--json"])
assert exp_dir.returncode != 0
assert json.loads(exp_dir.stdout)["error"]["code"] == "invalid_input", exp_dir.stdout

exp_apply_nomarker = run_cr([
    "explain",
    "error: Sandbox: bash(1234) deny(1) file-write-create /tmp/out.txt",
    "--repo", str(cr_empty),
    "--apply", "--json",
])
assert exp_apply_nomarker.returncode != 0
assert json.loads(exp_apply_nomarker.stdout)["error"]["code"] == "missing_project_marker", exp_apply_nomarker.stdout

# D) `disk`, `preflight`, `skill install --global`, and `bench` clean-room DX
disk_env = dict(scrub_env, XCLOOM_DISK_HOME=str(cr_home))
disk_cr = run_cr(["disk", "--json"], env=disk_env)
assert disk_cr.returncode == 0 and "total_logical_bytes" in json.loads(disk_cr.stdout), disk_cr.stdout + disk_cr.stderr

pref_missing = run_cr(["preflight", str(cr_root / "no-such.ipa"), "--json"])
assert pref_missing.returncode != 0 and json.loads(pref_missing.stdout)["ok"] is False, pref_missing.stdout

sk_global = run_cr(["skill", "install", "--global", "--claude", "--json"])
assert sk_global.returncode == 0, sk_global.stderr
assert (cr_home / ".claude/skills/xcloom/SKILL.md").is_file(), "global skill must install under scrubbed HOME"

if os.uname().sysname == "Darwin" and Path("/usr/bin/xcodebuild").is_file():
    bench_empty = run_cr(["bench", "--repo", str(cr_empty), "--json"])
    assert bench_empty.returncode != 0, bench_empty.stdout
    bench_doc = json.loads(bench_empty.stdout)
    assert bench_doc["error"]["code"] == "project_not_found", bench_doc
    assert "probe-wt" not in bench_doc["error"]["message"] and "xcloom-bench-" not in bench_doc["error"]["message"], bench_doc

# E) `install.sh` clean-room platform & missing-dependency error checks (zero network)
install_sh = repo_root / "install.sh"
def make_fake_bin(name, os_s="Darwin", arch_s="arm64", include_curl=True, include_sha=True, include_tar=True):
    bdir = cr_root / f"fake-bin-{name}"
    bdir.mkdir(parents=True, exist_ok=True)
    uname_p = bdir / "uname"
    uname_p.write_text(f"#!/bin/sh\ncase \"$1\" in -s) echo {os_s} ;; -m) echo {arch_s} ;; *) echo {os_s} ;; esac\n")
    uname_p.chmod(0o755)
    for cmd, enabled in (("curl", include_curl), ("shasum", include_sha), ("tar", include_tar)):
        if enabled:
            p = bdir / cmd
            p.write_text("#!/bin/sh\nexit 0\n")
            p.chmod(0o755)
    return bdir

# 1. Intel macOS (`Darwin/x86_64`) is accepted and proceeds past platform detection,
#    while an unpublished OS/arch (`FreeBSD/amd64`) prints Published targets + source hint.
intel_nocurl_bin = make_fake_bin("intel", os_s="Darwin", arch_s="x86_64", include_curl=False)
r_intel = subprocess.run(
    ["/bin/sh", str(install_sh)],
    env={"HOME": str(cr_home), "TMPDIR": str(cr_tmp), "PATH": str(intel_nocurl_bin)},
    capture_output=True, text=True,
)
assert r_intel.returncode != 0
assert "curl is required" in r_intel.stderr and "no prebuilt" not in r_intel.stderr, r_intel.stderr

unsupported_bin = make_fake_bin("freebsd", os_s="FreeBSD", arch_s="amd64")
r_unsup = subprocess.run(
    ["/bin/sh", str(install_sh)],
    env={"HOME": str(cr_home), "TMPDIR": str(cr_tmp), "PATH": str(unsupported_bin)},
    capture_output=True, text=True,
)
assert r_unsup.returncode != 0
assert "FreeBSD/amd64" in r_unsup.stderr and "Published targets:" in r_unsup.stderr and "x86_64-apple-darwin" in r_unsup.stderr, r_unsup.stderr

# 2. Missing sha256sum/shasum
nosha_bin = make_fake_bin("nosha", include_sha=False)
r_nosha = subprocess.run(
    ["/bin/sh", str(install_sh)],
    env={"HOME": str(cr_home), "TMPDIR": str(cr_tmp), "PATH": str(nosha_bin)},
    capture_output=True, text=True,
)
assert r_nosha.returncode != 0 and "sha256sum" in r_nosha.stderr and "shasum" in r_nosha.stderr, r_nosha.stderr

# 3. Missing curl
nocurl_bin = make_fake_bin("nocurl", include_curl=False)
r_nocurl = subprocess.run(
    ["/bin/sh", str(install_sh)],
    env={"HOME": str(cr_home), "TMPDIR": str(cr_tmp), "PATH": str(nocurl_bin)},
    capture_output=True, text=True,
)
assert r_nocurl.returncode != 0 and "curl is required" in r_nocurl.stderr, r_nocurl.stderr

# 4. Unset HOME without XCLOOM_INSTALL_DIR fails cleanly instead of unbound variable crash
r_nohome = subprocess.run(
    ["/bin/sh", str(install_sh)],
    env={"TMPDIR": str(cr_tmp), "PATH": str(intel_nocurl_bin)},
    capture_output=True, text=True,
)
assert r_nohome.returncode != 0 and "HOME is not set" in r_nohome.stderr, r_nohome.stderr
PY
echo "ok   11/11 zero-assumption clean-room stranger-machine DX & install.sh hardening verified"

echo "xcloom: ALL E2E TESTS PASSED"
