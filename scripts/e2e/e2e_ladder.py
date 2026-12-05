"""The verification ladder. Every level is judged by Apple's own tools.

L0 build      `xcloom build --local` vs native `xcodebuild`, incremental rebuild,
              project-generator skip, `--dry-run` must not build.
L1 artifacts  Release device archive (unsigned) -> `xcloom preflight` (zero false
              positives) -> `xcloom sign --adhoc` -> `codesign --verify --deep
              --strict` -> `xcloom pack-ipa` -> `unzip -t`/`zipinfo` ->
              `xcloom verify diff-ipa` (equal / detects change) ->
              `xcloom symbolicate` vs `atos -i` -> `xcloom xray` vs dSYM truth ->
              `xcloom car inspect` vs `assetutil --info`.
L2 simulator  build for simulator -> `simctl install/launch` -> process alive ->
              AX tree non-empty with expected text -> screenshot not black.
L3 device     `devicectl` install + launch; the kernel (AMFI) is the judge.
L4 App Store  upload to a dedicated sandbox app, poll to VALID, TestFlight back.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import shlex
import shutil
import subprocess
import time
from dataclasses import dataclass, field

from e2e_core import Level, parse_json_tail
import e2e_png

LEVELS = ["L0", "L1", "L2", "L3", "L4"]
# Preflight issues that are legitimate on an unsigned (CODE_SIGNING_ALLOWED=NO) input.
UNSIGNED_ALLOWED = re.compile(
    r"LC_CODE_SIGNATURE|code ?signature|not signed|unsigned|embedded\.mobileprovision|provisioning profile",
    re.I,
)


@dataclass
class App:
    id: str
    root: str
    container: list  # ["-project", "X.xcodeproj"] | ["-workspace", "X.xcworkspace"]
    scheme: str
    app_name: str | None
    expect: dict
    kind: str  # "fixture" | "corpus"
    uses_generator: bool = False
    fallback_config: str | None = None
    bundle_id: str | None = None
    extra: dict = field(default_factory=dict)


def _dd(ctx, app: App, name: str) -> str:
    return os.path.join(ctx.work, "derived-data", app.id, name)


def _xcodebuild(app: App, action: str, config: str, dest: str, dd: str, extra=()) -> list:
    return [
        "xcodebuild", action, *app.container, "-scheme", app.scheme, "-configuration", config,
        "-destination", dest, "-derivedDataPath", dd, *extra,
    ]


def _xcloom_build(ctx, app: App, *flags) -> list:
    argv = [ctx.xcloom, "build", "--local", "--repo", app.root, *flags]
    if app.fallback_config:
        argv += ["--fallback-config", app.fallback_config]
    if app.kind == "corpus":
        argv += ["--scheme", app.scheme]
    return argv


def _find_app(products: str, name: str | None) -> str | None:
    if not os.path.isdir(products):
        return None
    apps = sorted(p for p in os.listdir(products) if p.endswith(".app"))
    if name and f"{name}.app" in apps:
        return os.path.join(products, f"{name}.app")
    return os.path.join(products, apps[0]) if apps else None


def _bundle_files(app_dir: str) -> set:
    out = set()
    for root, dirs, files in os.walk(app_dir):
        for f in files + [d for d in dirs if os.path.islink(os.path.join(root, d))]:
            out.add(os.path.relpath(os.path.join(root, f), app_dir))
    return out


def _info(app_dir: str) -> dict:
    with open(os.path.join(app_dir, "Info.plist"), "rb") as fh:
        return plistlib.load(fh)


def _machos(app_dir: str) -> list:
    out = []
    for root, _, files in os.walk(app_dir):
        for f in files:
            p = os.path.join(root, f)
            try:
                with open(p, "rb") as fh:
                    magic = fh.read(4)
            except OSError:
                continue
            if magic in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
                out.append(p)
    return out


def _grep_bytes(paths, needle: bytes) -> list:
    hits = []
    for p in paths:
        with open(p, "rb") as fh:
            if needle in fh.read():
                hits.append(p)
    return hits


# ---------------------------------------------------------------------------
# L0


def level_l0(ctx, app: App, lv: Level) -> None:
    native_dd = _dd(ctx, app, "l0-native")
    xc_dd = _dd(ctx, app, "l0-xcloom")
    env = ctx.xcloom_env(False, XCLOOM_LOCAL_DERIVED_DATA_DIR=xc_dd)
    products = os.path.join(xc_dd, "Build", "Products", "Debug-iphoneos")
    native_products = os.path.join(native_dd, "Build", "Products", "Debug-iphoneos")
    pbx = os.path.join(app.root, app.container[1], "project.pbxproj") if app.container[0] == "-project" else None
    state = {}

    @lv.step("native-xcodebuild")
    def _(c):
        r = c.run(_xcodebuild(app, "build", "Debug", "generic/platform=iOS", native_dd, ["CODE_SIGNING_ALLOWED=NO"]), cwd=app.root, timeout=ctx_timeout(app))
        c.require(r.code == 0, f"xcodebuild build exit {r.code}: {r.tail()}")
        c.evidence(seconds=round(r.seconds, 1))

    @lv.step("xcloom-build")
    def _(c):
        r = c.run(_xcloom_build(ctx, app), cwd=app.root, env=env, timeout=ctx_timeout(app))
        c.require(r.code == 0, f"xcloom build --local exit {r.code}: {r.tail()}")
        built = _find_app(products, app.app_name)
        c.require(built, f"xcloom build reported success but no .app under {products}")
        state["app"] = built
        c.evidence(seconds=round(r.seconds, 1), app=built)

    @lv.step("xcloom-matches-native", needs=("native-xcodebuild", "xcloom-build"))
    def _(c):
        native = _find_app(native_products, app.app_name)
        c.require(native, f"native build produced no .app under {native_products}")
        a, b = _info(state["app"]), _info(native)
        for key in ("CFBundleIdentifier", "CFBundleExecutable", "CFBundleShortVersionString", "CFBundleVersion"):
            c.require(a.get(key) == b.get(key), f"Info.plist {key}: xcloom={a.get(key)!r} native={b.get(key)!r}")
        fa, fb = _bundle_files(state["app"]), _bundle_files(native)
        only_x, only_n = sorted(fa - fb), sorted(fb - fa)
        c.require(not only_x and not only_n, f"bundle trees differ: only-in-xcloom={only_x[:5]} only-in-native={only_n[:5]}")

    marker_file = app.expect.get("incremental_file")

    # Corpus apps are never edited, so the incremental rung only exists for fixtures with a marker file.
    @lv.step("incremental-rebuild", needs=("xcloom-build",)) if marker_file else (lambda fn: fn)
    def _(c):
        path = os.path.join(app.root, marker_file)
        src = open(path, encoding="utf-8").read()
        m = re.search(r'incremental-marker-[0-9a-z]+', src)
        c.require(m, f"{marker_file} has no incremental-marker literal")
        new = f"incremental-marker-{int(time.time()):x}"
        state["pbx_mtime"] = os.stat(pbx).st_mtime_ns if pbx and os.path.exists(pbx) else None
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(src.replace(m.group(0), new))
        r = c.run(_xcloom_build(ctx, app), cwd=app.root, env=env, timeout=ctx_timeout(app))
        state["incr_out"] = r.out
        c.require(r.code == 0, f"incremental xcloom build exit {r.code}: {r.tail()}")
        hits = _grep_bytes(_machos(state["app"]), new.encode())
        c.require(hits, f"edited literal {new!r} not found in rebuilt Mach-Os: incremental build did not pick up the edit")
        c.evidence(seconds=round(r.seconds, 1), marker=new)

    if app.uses_generator:

        @lv.step("generator-skip-unchanged", needs=("incremental-rebuild",))
        def _(c):
            out = state["incr_out"]
            c.require("project_generator skipped" in out, "project_generator re-ran although only a source file's content changed (no skip line in output)")
            after = os.stat(pbx).st_mtime_ns
            c.require(after == state["pbx_mtime"], f"project.pbxproj mtime changed on a non-structural edit ({state['pbx_mtime']} -> {after})")

        @lv.step("generator-reruns-on-structure", needs=("xcloom-build",))
        def _(c):
            src_dir = os.path.dirname(os.path.join(app.root, marker_file))
            probe = os.path.join(src_dir, "E2EStructuralProbe.swift")
            with open(probe, "w") as fh:
                fh.write("let e2eStructuralProbe = 1\n")
            try:
                r = c.run(_xcloom_build(ctx, app), cwd=app.root, env=env, timeout=ctx_timeout(app))
                c.require(r.code == 0, f"xcloom build after adding a file exit {r.code}: {r.tail()}")
                c.require("project_generator skipped" not in r.out, "project_generator was skipped although a source file was added")
                c.require("E2EStructuralProbe.swift" in open(pbx, encoding="utf-8").read(), "regenerated project does not reference the added file")
            finally:
                os.remove(probe)
                # Leave a project without the probe for later levels (native xcodebuild in L1).
                c.run([shutil.which("xcodegen") or "xcodegen", "generate", "--quiet"], cwd=app.root)

    if app.expect.get("dry_run_check"):

        @lv.step("dry-run-does-not-build")
        def _(c):
            dd = _dd(ctx, app, "l0-dryrun")
            shutil.rmtree(dd, ignore_errors=True)
            r = c.run(_xcloom_build(ctx, app, "--dry-run"), cwd=app.root, env=ctx.xcloom_env(False, XCLOOM_LOCAL_DERIVED_DATA_DIR=dd), timeout=ctx_timeout(app))
            built = _find_app(os.path.join(dd, "Build", "Products", "Debug-iphoneos"), app.app_name)
            ran = "BUILD SUCCEEDED" in r.out or "xcodebuild failed" in r.out or built
            c.evidence(exit=r.code, seconds=round(r.seconds, 1), product=built)
            c.require(not ran, f"`build --local --dry-run` executed a real build in {r.seconds:.1f}s (product: {built or 'xcodebuild output'})")
            c.require(r.code == 0, f"`build --local --dry-run` exit {r.code}: {r.tail()}")


def ctx_timeout(app: App) -> int:
    return 3600 if app.kind == "corpus" else 900


# ---------------------------------------------------------------------------
# L1


def _sign_adhoc(c, ctx, app_dir: str) -> None:
    r = c.run([ctx.xcloom, "sign", "--adhoc", app_dir, "--json"], env=ctx.xcloom_env(True))
    c.require(r.code == 0, f"xcloom sign --adhoc exit {r.code}: {r.tail()}")


def _pack(c, ctx, archive: str, ipa: str) -> None:
    # Identity "-" + --rust-sign + --no-fallback: never touches Keychain, ASC or xcodebuild -exportArchive.
    r = c.run(
        [ctx.xcloom, "pack-ipa", archive, ipa, "--signing-identity", "-", "--rust-sign", "--method", "development", "--no-fallback"],
        env=ctx.xcloom_env(True),
    )
    c.require(r.code == 0 and os.path.isfile(ipa), f"xcloom pack-ipa exit {r.code}: {r.tail()}")


def _atos(dwarf: str, arch: str, addrs: list, inline: bool = True) -> list:
    """Frames per address from Apple's atos (innermost first). Batch output of
    `atos -i` is not reliably delimited, so inline lookups go one address per call."""
    base = ["atos", "-o", dwarf, "-arch", arch, "-l", "0x100000000"]
    if inline:
        blocks = [subprocess.run([*base, "-i", a], capture_output=True, text=True).stdout for a in addrs]
    else:
        lines = subprocess.run([*base, *addrs], capture_output=True, text=True).stdout.splitlines()
        blocks = lines if len(lines) == len(addrs) else [
            subprocess.run([*base, a], capture_output=True, text=True).stdout for a in addrs
        ]
    frames = []
    for b in blocks:
        fs = []
        for line in b.strip().splitlines():
            m = re.match(r"^(.*?) \(in [^)]*\)(?: \((.*?):(\d+)\))?", line.strip())
            if m:
                fs.append({"func": m.group(1), "file": m.group(2), "line": int(m.group(3)) if m.group(3) else None})
            else:
                fs.append({"func": line.strip(), "file": None, "line": None})
        frames.append(fs)
    return frames


_NOISE = {
    "in", "for", "of", "specialized", "closure", "protocol", "witness", "conformance", "getter", "setter",
    "modify", "default", "argument", "partial", "apply", "merged", "property", "wrapper", "backing",
    "initializer", "outlined", "thunk", "reabstraction", "implicit", "some", "Swift", "lazy", "table",
    "accessor", "type", "metadata", "generic", "signature", "with", "unowned", "inout", "async", "throws",
}


def _tokens(sym: str) -> set:
    """Identifier tokens that both atos' short names and full demanglings must contain."""
    return {t for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", sym or "") if t != "_" and t not in _NOISE}


def _frame_matches(atos_func: str, xcloom_frame: str) -> bool:
    want = _tokens(atos_func)
    return bool(want) and want <= _tokens(xcloom_frame)


def _nm_functions(dwarf: str, arch: str) -> list:
    out = subprocess.run(["nm", "-arch", arch, "-n", "--defined-only", dwarf], capture_output=True, text=True).stdout
    syms = []
    for line in out.splitlines():
        parts = line.split(" ", 2)
        if len(parts) == 3 and parts[1] in ("T", "t"):
            syms.append((int(parts[0], 16), parts[2]))
    return syms


def level_l1(ctx, app: App, lv: Level) -> None:
    base = os.path.join(ctx.work, "artifacts", app.id)
    shutil.rmtree(base, ignore_errors=True)
    os.makedirs(base)
    archive = os.path.join(base, "unsigned.xcarchive")
    signed = os.path.join(base, "signed.xcarchive")
    ipa_a, ipa_b, ipa_m = (os.path.join(base, n) for n in ("a.ipa", "b.ipa", "mutated.ipa"))
    st: dict = {}

    def app_in(arch: str) -> str:
        return _find_app(os.path.join(arch, "Products", "Applications"), app.app_name)

    @lv.step("archive-release")
    def _(c):
        r = c.run(
            _xcodebuild(app, "archive", "Release", "generic/platform=iOS", _dd(ctx, app, "l1-release"),
                        ["-archivePath", archive, "CODE_SIGNING_ALLOWED=NO", "DEBUG_INFORMATION_FORMAT=dwarf-with-dsym"]),
            cwd=app.root, timeout=ctx_timeout(app),
        )
        c.require(r.code == 0, f"xcodebuild archive exit {r.code}: {r.tail()}")
        a = app_in(archive)
        c.require(a, "archive has no Products/Applications/*.app")
        st["app_name"] = os.path.basename(a)[:-4]
        st["dsym"] = os.path.join(archive, "dSYMs", os.path.basename(a) + ".dSYM")
        c.require(os.path.isdir(st["dsym"]), f"archive has no dSYM for {os.path.basename(a)}")
        st["exe"] = _info(a)["CFBundleExecutable"]
        st["dwarf"] = os.path.join(st["dsym"], "Contents", "Resources", "DWARF", st["exe"])

    @lv.step("preflight-zero-false-positive", needs=("archive-release",))
    def _(c):
        r = c.run([ctx.xcloom, "preflight", archive, "--json"], env=ctx.xcloom_env(True))
        rep = parse_json_tail(r.out)
        errors = [i for i in rep.get("issues", []) if i.get("severity") == "error"]
        allowed = [i for i in errors if UNSIGNED_ALLOWED.search(i.get("message", ""))]
        bad = [i for i in errors if i not in allowed]
        c.evidence(errors=errors, allowed_unsigned=len(allowed))
        c.require(
            not bad,
            "false positive(s) on Xcode's own unsigned output: "
            + "; ".join(f"{i['code']} {i['message']}" for i in bad[:3]),
        )

    @lv.step("sign-adhoc+codesign-verify", needs=("archive-release",))
    def _(c):
        shutil.copytree(archive, signed, symlinks=True)
        a = app_in(signed)
        _sign_adhoc(c, ctx, a)
        r = c.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", "--verbose=2", a])
        c.require(r.code == 0, f"codesign --verify --deep --strict rejected xcloom's signature: {r.tail()}")
        for appex in app.expect.get("appex", []):
            r = c.run(["/usr/bin/codesign", "--verify", "--strict", os.path.join(a, "PlugIns", appex)])
            c.require(r.code == 0, f"codesign rejected nested {appex}: {r.tail()}")

    @lv.step("pack-ipa", needs=("sign-adhoc+codesign-verify",))
    def _(c):
        _pack(c, ctx, signed, ipa_a)
        _pack(c, ctx, signed, ipa_b)

    @lv.step("ipa-structure", needs=("pack-ipa",))
    def _(c):
        r = c.run(["unzip", "-tq", ipa_a])
        c.require(r.code == 0, f"unzip -t: {r.tail()}")
        r = c.run(["zipinfo", ipa_a])
        c.require(r.code == 0, f"zipinfo exit {r.code}")
        entries = {}
        for line in r.out.splitlines():
            m = re.match(r"^([-dl][-rwxsStT]{9})\s+\S+\s+\S+\s+\d+\s+\S+\s+\S+\s+\S+\s+\S+\s+(.+)$", line)
            if m:
                entries[m.group(2)] = m.group(1)
        c.require(entries, "zipinfo listed no entries")
        name = st["app_name"]
        bad = [e for e in entries if not e.startswith("Payload/") or ".." in e.split("/") or "__MACOSX" in e or e.endswith(".DS_Store")]
        c.require(not bad, f"unexpected zip entries: {bad[:5]}")
        exe = f"Payload/{name}.app/{st['exe']}"
        c.require(exe in entries, f"missing main executable {exe}")
        c.require("x" in entries[exe][1:4], f"main executable not executable in zip (mode {entries[exe]})")
        zipped = {e[len(f'Payload/{name}.app/'):] for e, mode in entries.items() if e.startswith(f"Payload/{name}.app/") and not mode.startswith("d")}
        zipped.discard("")
        disk = _bundle_files(app_in(signed))
        c.require(zipped == disk, f"ipa vs signed .app differ: missing={sorted(disk - zipped)[:5]} extra={sorted(zipped - disk)[:5]}")
        for appex in app.expect.get("appex", []):
            c.require(any(e.startswith(f"Payload/{name}.app/PlugIns/{appex}/") for e in entries), f"{appex} not embedded under PlugIns/")
        for bundle in app.expect.get("bundles", []):
            c.require(any(e.startswith(f"Payload/{name}.app/{bundle}/") for e in entries), f"{bundle} missing from ipa")
        unz = os.path.join(base, "unzipped")
        r = c.run(["ditto", "-x", "-k", ipa_a, unz])
        c.require(r.code == 0, f"ditto -x -k failed: {r.tail()}")
        r = c.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", "--verbose=2", os.path.join(unz, "Payload", f"{name}.app")])
        c.require(r.code == 0, f"codesign rejects the app inside the ipa: {r.tail()}")

    @lv.step("diff-ipa-equal", needs=("pack-ipa",))
    def _(c):
        r = c.run([ctx.xcloom, "verify", "diff-ipa", ipa_a, ipa_b, "--json"], env=ctx.xcloom_env(True))
        rep = parse_json_tail(r.out)
        c.evidence(summary=rep.get("summary"))
        c.require(rep.get("equivalent") is True and r.code == 0, f"same archive packed twice judged different: {json.dumps(rep.get('mismatches', []))[:300]}")

    @lv.step("diff-ipa-detects-change", needs=("pack-ipa",))
    def _(c):
        res = app.expect.get("mutate_resource")
        if not res:
            c.skip("no mutate_resource declared for this app")
        mutated = os.path.join(base, "mutated.xcarchive")
        shutil.copytree(signed, mutated, symlinks=True)
        a = app_in(mutated)
        target = os.path.join(a, res)
        c.require(os.path.isfile(target), f"resource {res} not in bundle")
        with open(target, "ab") as fh:
            fh.write(b" ")
        _sign_adhoc(c, ctx, a)
        _pack(c, ctx, mutated, ipa_m)
        r = c.run([ctx.xcloom, "verify", "diff-ipa", ipa_a, ipa_m, "--json"], env=ctx.xcloom_env(True))
        rep = parse_json_tail(r.out)
        c.require(rep.get("equivalent") is False, f"ipa with modified {res} judged equivalent")
        blob = json.dumps(rep.get("mismatches", []))
        c.require(res in blob or "CodeResources" in blob, f"mismatch report does not name {res} or CodeResources: {blob[:300]}")

    @lv.step("symbolicate-vs-atos", needs=("archive-release",))
    def _(c):
        dwarf, arch = st["dwarf"], "arm64"
        funcs = _nm_functions(dwarf, arch)
        mod = re.escape(st["exe"])
        own = re.compile(rf"^_\$s{len(st['exe'])}{mod}|^_[a-z]")  # Swift symbols of the app module, or C functions
        # Deterministic sample: every 8th instruction of the app's own functions, at most 320 lookups.
        cands = []
        for i, (start, name) in enumerate(funcs):
            if not own.search(name) or i + 1 >= len(funcs):
                continue
            cands += [hex(a) for a in range(start, min(funcs[i + 1][0], start + 1024), 32)]
        cands = cands[:320]
        c.require(cands, "no app-module functions found in the dSYM symbol table")
        truth = _atos(dwarf, arch, cands)
        rows = [(a, t) for a, t in zip(cands, truth) if t and not t[0]["func"].startswith("0x")]
        by_depth = sorted(rows, key=lambda r: -len(r[1]))
        deep = [r for r in by_depth if len(r[1]) >= 3][:4]
        mid = [r for r in by_depth if len(r[1]) == 2][:3]
        flat = [r for r in rows if len(r[1]) == 1 and r[1][0]["line"]][:3]
        chosen = deep + mid + flat
        c.require(chosen, "atos resolved no usable addresses")
        r = c.run([ctx.xcloom, "symbolicate", "--dsym", st["dsym"], "--addrs", ",".join(a for a, _ in chosen), "--json"], env=ctx.xcloom_env(True))
        c.require(r.code == 0, f"xcloom symbolicate exit {r.code}: {r.tail()}")
        got = {int(x["query_address"], 16): x for x in parse_json_tail(r.out)}
        diffs = []
        for addr, t in chosen:
            x = got.get(int(addr, 16))
            if not x:
                diffs.append(f"{addr}: no result")
                continue
            xs = [*x.get("inlined_frames", []), x.get("symbol", "")]
            if len(xs) != len(t) or not all(_frame_matches(f["func"], s) for f, s in zip(t, xs)):
                diffs.append(
                    f"{addr}: atos -i {len(t)} frame(s) [{' < '.join(f['func'][:60] for f in t)}] "
                    f"vs xcloom {len(xs)} [{' < '.join(s[:60] for s in xs)}]"
                )
            elif t[0]["line"] and x.get("line") and t[0]["line"] != x.get("line"):
                diffs.append(f"{addr}: innermost line atos={t[0]['line']} xcloom={x.get('line')}")
        dw = subprocess.run(["dwarfdump", "-r", "0", "--debug-info", dwarf], capture_output=True, text=True).stdout
        ver = re.search(r"version = 0x000(\d)", dw)
        st["sym_chosen"] = chosen
        c.evidence(dwarf_version=ver.group(1) if ver else None, compared=len(chosen),
                   depths=[len(t) for _, t in chosen], diffs=diffs[:10])
        c.require(
            not diffs,
            f"{len(diffs)}/{len(chosen)} addresses differ from atos -i (DWARF v{ver.group(1) if ver else '?'}): " + "; ".join(diffs[:2]),
        )

    @lv.step("symbolicate-crash-frames-vs-atos", needs=("archive-release",))
    def _(c):
        # Same addresses through the `.ips` crash path: every printed frame (inlined
        # and outer) must carry the file:line atos -i reports for that frame, i.e.
        # outer frames show their call site, not the innermost location.
        chosen = [row for row in st.get("sym_chosen", []) if len(row[1]) >= 2]
        c.require(chosen, "no inlined addresses available from symbolicate-vs-atos")
        uu = subprocess.run(["dwarfdump", "--uuid", st["dwarf"]], capture_output=True, text=True).stdout
        m = re.search(r"UUID: ([0-9A-F-]{36}) \(arm64\)", uu)
        c.require(m, f"dwarfdump --uuid gave no arm64 UUID: {uu.strip()[:200]}")
        load = 0x104000000
        header = {"app_name": st["exe"], "bug_type": "309", "os_version": "iPhone OS 17.0"}
        body = {
            "procName": st["exe"],
            "faultingThread": 0,
            "exception": {"type": "EXC_BREAKPOINT", "signal": "SIGTRAP"},
            "usedImages": [{"uuid": m.group(1), "name": st["exe"], "base": load}],
            "threads": [{"triggered": True, "frames": [{"imageIndex": 0, "imageOffset": int(a, 16) - 0x100000000} for a, _ in chosen]}],
        }
        ips = os.path.join(base, "synthetic.ips")
        with open(ips, "w") as fh:
            fh.write(json.dumps(header) + "\n" + json.dumps(body, indent=2))
        r = c.run([ctx.xcloom, "symbolicate", "--dsym", st["dsym"], "--crash", ips, "--json"], env=ctx.xcloom_env(True))
        c.require(r.code == 0, f"xcloom symbolicate --crash exit {r.code}: {r.tail()}")
        rep = parse_json_tail(r.out)
        frames = rep["threads"][0]["frames"]
        # Group printed lines by frame index (`#N ...`).
        groups: dict = {}
        for line in frames:
            mm = re.match(r"#(\d+)\s", line)
            if mm:
                groups.setdefault(int(mm.group(1)), []).append(line)
        diffs = []
        for idx, (addr, truth) in enumerate(chosen):
            got = groups.get(idx, [])
            if len(got) != len(truth):
                diffs.append(f"{addr}: atos -i {len(truth)} frame(s) vs crash report {len(got)}")
                continue
            for f, line in zip(truth, got):
                if f["file"] and f["line"] and not f["file"].startswith("/<"):
                    want = f"{os.path.basename(f['file'])}:{f['line']}"
                    if want not in line:
                        diffs.append(f"{addr}: frame {f['func'][:50]!r} atos={want} xcloom={line.strip()[-60:]!r}")
                        break
        c.evidence(frames=len(frames), compared=len(chosen), diffs=diffs[:10])
        c.require(not diffs, f"{len(diffs)}/{len(chosen)} crash frames differ from atos -i: " + "; ".join(diffs[:2]))

    @lv.step("xray-run", needs=("archive-release",))
    def _(c):
        a = app_in(archive)
        r = c.run([ctx.xcloom, "xray", a, "--json"], env=ctx.xcloom_env(True), timeout=600)
        c.require(r.code == 0, f"xcloom xray exit {r.code}: {r.tail()}")
        st["xray"] = parse_json_tail(r.out)["report"]

    @lv.step("xray-entry-reachable", needs=("xray-run",))
    def _(c):
        entries = app.expect.get("entry_types")
        if not entries:
            c.skip("no entry_types declared for this app")
        rep = st["xray"]
        dead = rep.get("dead_strip", {})
        addrs = [f["address"] for f in dead.get("dead_functions", [])]
        dead_types = [n.get("name", str(n)) if isinstance(n, dict) else str(n) for n in dead.get("dead_swift_types", [])]
        # A whole entry type (e.g. the storyboard's initial view controller) reported dead.
        type_hits = [t for t in dead_types if t.split(".")[-1] in entries]
        names = []
        if addrs:
            names += [fs[0]["func"] for fs in _atos(st["dwarf"], "arm64", addrs, inline=False) if fs]
        # Entry-point code: the entry type's body / lifecycle / init, which runs on every launch.
        types = "|".join(map(re.escape, entries))
        pat = re.compile(
            rf"\b({types})\b.*\b(body\.getter|viewDidLoad|application\(|init\(|loadView)"
            rf"|conformance ({types})\b"
        )
        hits = [f"type {t}" for t in type_hits] + [n for n in names if pat.search(n)]
        c.evidence(dead_functions=len(addrs), dead_swift_types=dead_types[:20], entry_hits=hits[:10])
        if hits:
            c.fail(f"xray lists {len(hits)} entry-point symbol(s) as unreachable, e.g. {hits[0][:160]!r}")

    used_assets, used_res = app.expect.get("used_assets", []), app.expect.get("used_resources", [])

    @lv.step("xray-used-assets", needs=("xray-run",)) if (used_assets or used_res) else (lambda fn: fn)
    def _(c):
        dead = st["xray"].get("dead_strip", {})
        facets = {p["path"].split("::")[-1] for p in dead.get("unused_car_facets", [])}
        files = {os.path.basename(p["path"]) for p in dead.get("unused_resources", [])}
        wrong = sorted(set(used_assets) & facets) + sorted(set(used_res) & files)
        c.require(not wrong, f"xray reports assets referenced by name in code as unused: {wrong}")

    @lv.step("car-inspect-vs-assetutil", needs=("archive-release",))
    def _(c):
        car = os.path.join(app_in(archive), "Assets.car")
        if not os.path.isfile(car):
            c.skip("app has no Assets.car")
        r = c.run([ctx.xcloom, "car", "inspect", car, "--json"], env=ctx.xcloom_env(True))
        c.require(r.code == 0, f"xcloom car inspect exit {r.code}: {r.tail()}")
        mine = set(parse_json_tail(r.out).get("facet_names", []))
        r2 = c.run(["xcrun", "assetutil", "--info", car])
        c.require(r2.code == 0, f"assetutil --info exit {r2.code}")
        apple = {e["Name"] for e in parse_json_tail(r2.out) if isinstance(e, dict) and e.get("Name")}
        c.require(mine == apple, f"facets differ: only-xcloom={sorted(mine - apple)} only-assetutil={sorted(apple - mine)}")
        missing = sorted(set(app.expect.get("assets", [])) - apple)
        c.require(not missing, f"expected assets missing from Assets.car: {missing}")


# ---------------------------------------------------------------------------
# L2 (simulator)


class Simulator:
    """One simulator for the whole run. Boots it only via the configured command
    and shuts down only a device this run booted."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.udid = os.environ.get("XCLOOM_E2E_SIM_UDID", "")
        self.boot_cmd = os.environ.get("XCLOOM_E2E_SIM_BOOT_CMD", "xcrun simctl boot {udid}")
        self.shutdown_cmd = os.environ.get("XCLOOM_E2E_SIM_SHUTDOWN_CMD", "xcrun simctl shutdown {udid}")
        self.booted_by_us = False
        self.ready = False
        self.error = ""

    def _devices(self) -> list:
        out = subprocess.run(["xcrun", "simctl", "list", "devices", "available", "-j"], capture_output=True, text=True).stdout
        devs = []
        for runtime, items in json.loads(out).get("devices", {}).items():
            if ".iOS-" in runtime:
                ver = tuple(int(x) for x in re.findall(r"\d+", runtime.split("iOS-")[1]))
                for d in items:
                    devs.append({**d, "runtime_version": ver})
        return devs

    def acquire(self, lv: Level) -> None:
        if self.ready or self.error:
            return
        devs = self._devices()
        if self.udid:
            dev = next((d for d in devs if d["udid"] == self.udid), None)
            if not dev:
                self.error = f"XCLOOM_E2E_SIM_UDID={self.udid} is not an available iOS simulator"
                return
        else:
            name = os.environ.get("XCLOOM_E2E_SIM_NAME", "")
            # Default to a single-display iPhone. A foldable boots folded, and a plain `simctl io
            # screenshot` then captures its dark inner display; foldables are opt-in by name.
            pool = [
                d
                for d in devs
                if d["state"] == "Shutdown"
                and (d["name"] == name if name else (d["name"].startswith("iPhone") and "Duo" not in d["name"]))
            ]
            if not pool:
                self.error = "no shut-down iPhone simulator available (set XCLOOM_E2E_SIM_UDID)"
                return
            dev = sorted(pool, key=lambda d: (d["runtime_version"], d["name"]))[-1]
            self.udid = dev["udid"]
        if dev["state"] == "Booted":
            if os.environ.get("XCLOOM_E2E_SIM_REUSE_BOOTED") != "1":
                self.error = f"simulator {self.udid} is already booted by someone else; refusing to use it (set XCLOOM_E2E_SIM_REUSE_BOOTED=1 if it is yours)"
                return
        else:
            r = lv.run(shlex.split(self.boot_cmd.format(udid=self.udid)), timeout=1800)
            if r.code != 0:
                self.error = f"boot command failed ({self.boot_cmd}): {r.tail()}"
                return
            self.booted_by_us = True
            r = lv.run(["xcrun", "simctl", "bootstatus", self.udid], timeout=600)
            if r.code != 0:
                self.error = f"simctl bootstatus failed: {r.tail()}"
                return
        self.ready = True
        lv.log(f"simulator {self.udid} ({dev['name']}, iOS {'.'.join(map(str, dev['runtime_version']))}) ready; booted_by_us={self.booted_by_us}")

    def release(self) -> str:
        if self.booted_by_us:
            subprocess.run(shlex.split(self.shutdown_cmd.format(udid=self.udid)), capture_output=True)
            return f"shut down simulator {self.udid}"
        return ""


def _ax_texts(node, out: list) -> None:
    if isinstance(node, list):
        for n in node:
            _ax_texts(n, out)
    elif isinstance(node, dict):
        for k in ("AXLabel", "AXValue", "title", "label", "value"):
            v = node.get(k)
            if isinstance(v, str) and v:
                out.append(v)
        for v in node.values():
            if isinstance(v, (list, dict)):
                _ax_texts(v, out)


def level_l2(ctx, app: App, lv: Level, sim: Simulator) -> None:
    dd = _dd(ctx, app, "l2-sim")
    st: dict = {}

    @lv.step("sim-build")
    def _(c):
        r = c.run(_xcloom_build(ctx, app, "--platform", "ios-simulator"), cwd=app.root,
                  env=ctx.xcloom_env(False, XCLOOM_LOCAL_DERIVED_DATA_DIR=dd), timeout=ctx_timeout(app))
        c.require(r.code == 0, f"xcloom build --local --platform ios-simulator exit {r.code}: {r.tail()}")
        a = _find_app(os.path.join(dd, "Build", "Products", "Debug-iphonesimulator"), app.app_name)
        c.require(a, "no simulator .app produced")
        st["app"], st["bid"] = a, _info(a)["CFBundleIdentifier"]

    with ctx.sim_lock:

        @lv.step("sim-acquire", needs=("sim-build",))
        def _(c):
            sim.acquire(lv)
            c.require(sim.ready, sim.error)
            c.evidence(udid=sim.udid, booted_by_us=sim.booted_by_us)

        @lv.step("install+launch", needs=("sim-acquire",))
        def _(c):
            r = c.run(["xcrun", "simctl", "install", sim.udid, st["app"]], timeout=300)
            c.require(r.code == 0, f"simctl install: {r.tail()}")
            r = c.run(["xcrun", "simctl", "launch", "--terminate-running-process", sim.udid, st["bid"]], timeout=120)
            c.require(r.code == 0, f"simctl launch: {r.tail()}")
            m = re.search(r":\s*(\d+)\s*$", r.out.strip())
            c.require(m, f"simctl launch printed no pid: {r.out.strip()[:200]}")
            st["pid"] = int(m.group(1))
            st["launched_at"] = time.monotonic()

        @lv.step("ax-tree-expected-text", needs=("install+launch",))
        def _(c):
            tmpl = os.environ.get("XCLOOM_E2E_AX_CMD", "axe describe-ui --udid {udid}")
            argv = shlex.split(tmpl.format(udid=sim.udid))
            if not shutil.which(argv[0]):
                c.skip(f"AX judge `{argv[0]}` not installed (brew install cameroncooke/axe/axe, or set XCLOOM_E2E_AX_CMD)")
            want = app.expect.get("ax_text", [])
            deadline, texts = time.monotonic() + 30, []
            while True:
                r = c.run(argv, timeout=60)
                texts = []
                if r.code == 0:
                    try:
                        _ax_texts(parse_json_tail(r.out), texts)
                    except ValueError:
                        pass
                missing = [w for w in want if not any(w in t for t in texts)]
                if texts and not missing:
                    break
                if time.monotonic() > deadline:
                    break
                time.sleep(1.0)  # harness poll against a live simulator, not a unit test
            c.evidence(ax_texts=texts[:20])
            c.require(texts, "accessibility tree is empty")
            c.require(not missing, f"expected on-screen text not in AX tree: {missing} (saw {texts[:6]})")

        @lv.step("process-alive", needs=("install+launch",))
        def _(c):
            # Judge liveness no earlier than 5s after launch so early crashes are caught.
            wait = st["launched_at"] + 5 - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            try:
                os.kill(st["pid"], 0)
            except ProcessLookupError:
                c.fail(f"app process {st['pid']} exited after launch (crash?) - see `xcrun simctl spawn {sim.udid} log show`")

        @lv.step("screenshot-not-black", needs=("install+launch",))
        def _(c):
            shot = os.path.join(ctx.run_dir, f"{app.id}.L2.png")
            r = c.run(["xcrun", "simctl", "io", sim.udid, "screenshot", "--type=png", shot], timeout=120)
            c.require(r.code == 0 and os.path.isfile(shot), f"simctl io screenshot failed: {r.tail()}")
            stats = e2e_png.screenshot_stats(shot)
            c.evidence(screenshot=shot, **stats)
            c.require(stats["nonblack_fraction"] >= 0.10 and stats["distinct_colors"] >= 2, f"screenshot is (nearly) black: {stats}")

        if sim.ready and st.get("bid"):
            lv.run(["xcrun", "simctl", "terminate", sim.udid, st["bid"]], timeout=60)
            lv.run(["xcrun", "simctl", "uninstall", sim.udid, st["bid"]], timeout=120)


# ---------------------------------------------------------------------------
# L3 (device) and L4 (App Store): opt-in, never run without explicit env.

L3_ENV = ("XCLOOM_E2E_DEVICE_ID", "XCLOOM_E2E_DEV_P12", "XCLOOM_E2E_DEV_PROFILE")
L4_ENV = ("XCLOOM_E2E_ASC_ALLOW_UPLOAD", "XCLOOM_E2E_ASC_BUNDLE_ID", "XCLOOM_E2E_DIST_P12", "XCLOOM_E2E_DIST_PROFILE")


def level_l3(ctx, app: App, lv: Level) -> None:
    missing = [k for k in L3_ENV if not os.environ.get(k)]
    dev = os.environ.get("XCLOOM_E2E_DEVICE_ID", "")
    base = os.path.join(ctx.work, "artifacts", app.id)
    ipa = os.path.join(base, "device.ipa")
    st: dict = {}

    @lv.step("device-env")
    def _(c):
        if missing:
            c.skip(f"L3 needs {', '.join(missing)} (device UDID, development .p12 and a development profile covering the fixture bundle IDs)")

    @lv.step("device-pack-signed", needs=("device-env",))
    def _(c):
        archive = os.path.join(base, "unsigned.xcarchive")
        c.require(os.path.isdir(archive), "run L1 first in the same run (needs its unsigned archive)")
        r = c.run(
            [ctx.xcloom, "pack-ipa", archive, ipa, "--method", "development", "--rust-sign", "--no-fallback",
             "--p12", os.environ["XCLOOM_E2E_DEV_P12"], "--profile", os.environ["XCLOOM_E2E_DEV_PROFILE"]],
            env=ctx.xcloom_env(True, XCLOOM_P12_PASSWORD=os.environ.get("XCLOOM_E2E_DEV_P12_PASSWORD", "")),
        )
        c.require(r.code == 0, f"pack-ipa (development, p12) exit {r.code}: {r.tail()}")
        st["bid"] = _info(_find_app(os.path.join(archive, "Products", "Applications"), app.app_name))["CFBundleIdentifier"]

    @lv.step("devicectl-install", needs=("device-pack-signed",))
    def _(c):
        r = c.run(["xcrun", "devicectl", "device", "install", "app", "--device", dev, ipa], timeout=600)
        c.require(r.code == 0, f"device refused install (AMFI/installd is the judge): {r.tail()}")

    @lv.step("devicectl-launch", needs=("devicectl-install",))
    def _(c):
        r = c.run(["xcrun", "devicectl", "device", "process", "launch", "--device", dev, "--terminate-existing", st["bid"]], timeout=300)
        c.require(r.code == 0, f"launch failed (signature/entitlement rejected by AMFI?): {r.tail()}")
        r = c.run(["xcrun", "devicectl", "device", "info", "processes", "--device", dev], timeout=120)
        c.require(app.app_name and f"/{app.app_name}.app/" in r.out, f"{app.app_name} not in device process list after launch")


def level_l4(ctx, app: App, lv: Level) -> None:
    missing = [k for k in L4_ENV if not os.environ.get(k)]

    @lv.step("asc-env")
    def _(c):
        if missing:
            c.skip(f"L4 needs {', '.join(missing)}; it uploads to a dedicated sandbox app only")
        c.require(os.environ["XCLOOM_E2E_ASC_ALLOW_UPLOAD"] == "1", "XCLOOM_E2E_ASC_ALLOW_UPLOAD must be exactly 1")

    @lv.step("upload-and-wait-valid", needs=("asc-env",))
    def _(c):
        # The fixture must have been generated with XCLOOM_E2E_BUNDLE_ID=<sandbox bundle id> (see docs/testing.md).
        base = os.path.join(ctx.work, "artifacts", app.id)
        archive = os.path.join(base, "unsigned.xcarchive")
        ipa = os.path.join(base, "appstore.ipa")
        c.require(os.path.isdir(archive), "run L1 first in the same run (needs its unsigned archive)")
        build = time.strftime("%Y%m%d%H%M", time.gmtime())
        a = _find_app(os.path.join(archive, "Products", "Applications"), app.app_name)
        c.require(_info(a)["CFBundleIdentifier"] == os.environ["XCLOOM_E2E_ASC_BUNDLE_ID"], "archive bundle id is not the sandbox app's")
        r = c.run([ctx.xcloom, "stamp-archive", archive, build, "e2e", "--skip-resign"], env=ctx.xcloom_env(False))
        c.require(r.code == 0, f"stamp-archive: {r.tail()}")
        r = c.run(
            [ctx.xcloom, "pack-ipa", archive, ipa, "--method", "app-store", "--rust-sign", "--no-fallback",
             "--p12", os.environ["XCLOOM_E2E_DIST_P12"], "--profile", os.environ["XCLOOM_E2E_DIST_PROFILE"]],
            env=ctx.xcloom_env(True, XCLOOM_P12_PASSWORD=os.environ.get("XCLOOM_E2E_DIST_P12_PASSWORD", "")),
        )
        c.require(r.code == 0, f"pack-ipa app-store: {r.tail()}")
        # Real ASC credentials come from the caller's environment only for this step.
        env = dict(os.environ)
        r = c.run([ctx.xcloom, "upload-asc", ipa, "--bundle-id", os.environ["XCLOOM_E2E_ASC_BUNDLE_ID"], "--build-number", build, "--wait", "--json"], env=env, timeout=7200)
        c.require(r.code == 0, f"upload or processing failed (App Store Connect is the judge): {r.tail()}")
        rep = parse_json_tail(r.out)
        c.evidence(upload=rep)
        c.require("VALID" in json.dumps(rep).upper(), f"build did not reach VALID: {json.dumps(rep)[:300]}")
