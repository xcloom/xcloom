#!/usr/bin/env python3
"""XCLoom tiered test entry point (invoked via scripts/test-tier.sh).

  T0  inner loop: `cargo test --workspace` (<= 15 s, in-process tests only)
  T1  pre-commit: `cargo test --workspace --features oracle-tests` (tests judged by real
      tools), then fixture apps x L0-L2 against real xcodebuild/simulator
  T2  nightly: all fixtures x L0-L2 + pinned open-source corpus x L0-L1
  T3  pre-release: L3 device + L4 App Store (explicit env required)
  linux  Linux-host ladder (xcloom linux-build + L1 artifact checks)

See docs/testing.md. Exit codes: 0 pass, 1 fail, 2 not runnable as requested.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import fnmatch
import json
import math
import os
import platform
import random
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import e2e_corpus  # noqa: E402
import e2e_fixtures  # noqa: E402
import e2e_ladder as L  # noqa: E402
from e2e_core import FAIL, PASS, SKIP, Ctx, Level, fmt_secs, render_text, summarize  # noqa: E402

REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
IMPACT = os.path.join(REPO, "tests", "e2e", "impact.json")
KNOWN = os.path.join(REPO, "tests", "e2e", "known-defects.json")
CORPUS = os.path.join(REPO, "tests", "corpus", "corpus.json")
TIER_LEVELS = {"T1": ["L0", "L1", "L2"], "T2": ["L0", "L1", "L2"], "T3": ["L1", "L3", "L4"]}


def die(msg: str, code: int = 2):
    print(f"ERROR {msg}")
    sys.exit(code)


def parse_args(argv):
    p = argparse.ArgumentParser(prog="scripts/test-tier.sh", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("tier", choices=["T0", "T1", "T2", "T3", "linux", "list"])
    p.add_argument("--fast", action="store_true", help="deterministically sample a subset of (app, level) pairs")
    p.add_argument("--seed", type=int, default=int(os.environ.get("XCLOOM_E2E_SEED", "0")))
    p.add_argument("--fraction", type=float, default=0.5, help="share of (app, level) pairs kept by --fast (default 0.5)")
    p.add_argument("--json", action="store_true", help="print the JSON summary instead of the text table")
    p.add_argument("--apps", default="", help="comma-separated app ids (fixtures and/or corpus ids)")
    p.add_argument("--levels", default="", help="comma-separated levels, e.g. L0,L1")
    p.add_argument("--changed-from", default="", help="T1: select apps/levels from files changed since this git ref (tests/e2e/impact.json)")
    p.add_argument("--jobs", type=int, default=int(os.environ.get("XCLOOM_E2E_JOBS", "2")))
    p.add_argument("--work", default=os.environ.get("XCLOOM_E2E_WORK", os.path.join(os.environ.get("TMPDIR", "/tmp").rstrip("/"), "xcloom-e2e")))
    p.add_argument("--xcloom-bin", default=os.environ.get("XCLOOM_BIN", ""))
    p.add_argument("--manifest", default=CORPUS, help="T2 corpus manifest")
    p.add_argument("--self-test", action="store_true", help="T2: use a corpus generated from the local fixtures (file:// repos)")
    p.add_argument("--allow-third-party-code", action="store_true", help="T2: consent to fetch and build third-party repos (runs their scripts)")
    p.add_argument("--corpus-cache", default=os.environ.get("XCLOOM_E2E_CORPUS_CACHE", ""))
    p.add_argument("--no-xcodegen", action="store_true", help="generate every fixture with the built-in .xcodeproj writer")
    p.add_argument("--plan-only", action="store_true", help="print the selected (app, level) plan as JSON and exit without building")
    p.add_argument("--oracle-only", action="store_true", help="T1: run only `cargo test --workspace --features oracle-tests`, not the app ladder")
    return p.parse_args(argv)


# ---------------------------------------------------------------------------


def run_t0(args) -> int:
    env = dict(os.environ)
    t0 = time.monotonic()
    p = subprocess.run(["cargo", "test", "--workspace", "--quiet"], cwd=REPO, env=env, capture_output=True, text=True)
    secs = time.monotonic() - t0
    os.makedirs(args.work, exist_ok=True)
    log = os.path.join(args.work, "t0-cargo-test.log")
    with open(log, "w") as fh:
        fh.write(p.stdout + p.stderr)
    passed = sum(int(x.split()[0]) for x in _grep(p.stdout + p.stderr, r"(\d+) passed"))
    failed = sum(int(x.split()[0]) for x in _grep(p.stdout + p.stderr, r"(\d+) failed"))
    budget = float(os.environ.get("XCLOOM_TEST_BUDGET_SECS", "15.0"))
    ok = p.returncode == 0 and secs <= budget
    if p.returncode != 0:
        print(f"ERROR T0 cargo-test: exit {p.returncode}, {failed} failed (log: {log})")
    elif secs > budget:
        print(f"ERROR T0 test-budget: cargo test --workspace took {secs:.1f}s > {budget:.1f}s (re-run once warm; a cold build or a loaded machine also counts here)")
    print(f"TOTAL T0 cargo test --workspace: passed={passed} failed={failed} time={secs:.1f}s (budget 15.0s, warm) | RESULT={'PASS' if ok else 'FAIL'}")
    print(f"logs: {log}")
    return 0 if ok else 1


ORACLE_TESTS_CMD = ["cargo", "test", "--workspace", "--features", "oracle-tests", "--no-fail-fast"]


def _extract_failure_blocks(
    output: str, max_lines: int = 200, per_block_head: int = 10, per_block_tail: int = 30
) -> list[str]:
    """Return bounded libtest `---- <test> stdout|stderr ----` blocks so each failing crate keeps its panic tail."""
    blocks: list[list[str]] = []
    current: list[str] | None = None
    for line in output.splitlines():
        if line.startswith("---- ") and line.endswith((" stdout ----", " stderr ----")):
            if current is not None:
                blocks.append(current)
            current = [line]
            continue
        if current is not None:
            if line == "failures:" or line.startswith(("test result:", "running ")):
                blocks.append(current)
                current = None
                continue
            current.append(line)
    if current is not None:
        blocks.append(current)

    collected: list[str] = []
    for block in blocks:
        header, body = block[0], block[1:]
        collected.append(header)
        if len(body) > per_block_head + per_block_tail:
            omitted = len(body) - (per_block_head + per_block_tail)
            collected.extend(body[:per_block_head])
            collected.append(f"... ({omitted} middle lines omitted; inspect full log file)")
            collected.extend(body[-per_block_tail:])
        else:
            collected.extend(body)
        collected.append("")
    if len(collected) > max_lines:
        omitted = len(collected) - max_lines
        return collected[:max_lines] + [
            f"... ({omitted} more failure lines truncated; inspect full log file)"
        ]
    return collected


def run_oracle_tests(args) -> bool:
    """T1 step 1: the workspace tests that use real external tools (swiftc, clang, xcrun,
    codesign, actool, atos, ...) or the built `xcloom` binary as judges. They sit behind the
    `oracle-tests` cargo feature so T0 stays fast; T1 runs them together with every T0 test."""
    os.makedirs(args.work, exist_ok=True)
    log = os.path.join(args.work, "t1-oracle-tests.log")
    t0 = time.monotonic()
    p = subprocess.run(ORACLE_TESTS_CMD, cwd=REPO, env=dict(os.environ), capture_output=True, text=True)
    secs = time.monotonic() - t0
    out = p.stdout + p.stderr
    with open(log, "w") as fh:
        fh.write(out)
    passed = sum(int(x.split()[0]) for x in _grep(out, r"(\d+) passed"))
    failed = sum(int(x.split()[0]) for x in _grep(out, r"(\d+) failed"))
    ok = p.returncode == 0
    cmd = " ".join(ORACLE_TESTS_CMD)
    if not ok:
        print(f"ERROR T1 oracle-tests: `{cmd}` exit {p.returncode}, {failed} failed (log: {log})")
        for line in _grep(out, r"(?m)^test \S+ \.\.\. FAILED$")[:25]:
            print(f"ERROR T1 oracle-tests: {line}")
        details = _extract_failure_blocks(out)
        if details:
            print("--- T1 oracle-tests failure details ---")
            for line in details:
                print(line)
        if not details or failed == 0:
            tail = [line for line in out.splitlines() if line.strip()][-60:]
            if tail:
                print("--- T1 oracle-tests output tail ---")
                for line in tail:
                    print(line)
    print(f"TOTAL T1 {cmd}: passed={passed} failed={failed} time={secs:.1f}s | RESULT={'PASS' if ok else 'FAIL'}")
    print(f"logs: {log}")
    return ok


def _grep(text, pattern):
    import re

    return [m.group(0) for m in re.finditer(pattern, text)]


def ensure_xcloom(args) -> str:
    if args.xcloom_bin:
        if not os.access(args.xcloom_bin, os.X_OK):
            die(f"XCLOOM_BIN={args.xcloom_bin} is not executable")
        return os.path.abspath(args.xcloom_bin)
    target = os.environ.get("CARGO_TARGET_DIR", os.path.join(REPO, "target"))
    p = subprocess.run(["cargo", "build", "--bin", "xcloom", "--quiet"], cwd=REPO, capture_output=True, text=True)
    if p.returncode != 0:
        die(f"prep cargo-build: `cargo build --bin xcloom` failed: {(p.stderr.strip().splitlines() or ['?'])[-1]}", 1)
    return os.path.join(target, "debug", "xcloom")


def select_by_impact(ref: str) -> tuple[dict, list]:
    """Map changed files to {fixture: set(levels)} using tests/e2e/impact.json."""
    with open(IMPACT) as fh:
        impact = json.load(fh)
    diff = subprocess.run(["git", "diff", "--name-only", ref], cwd=REPO, capture_output=True, text=True)
    if diff.returncode != 0:
        die(f"git diff --name-only {ref} failed: {diff.stderr.strip()}")
    untracked = subprocess.run(["git", "ls-files", "--others", "--exclude-standard"], cwd=REPO, capture_output=True, text=True).stdout
    files = sorted(set(diff.stdout.split()) | set(untracked.split()))
    fixtures = [f.name for f in e2e_fixtures.all_fixtures()]
    sel: dict = {}
    why = []
    for f in files:
        rules = []
        parts = f.split("/")
        if len(parts) > 1 and parts[0] == "crates" and parts[1] in impact["crates"]:
            rules.append((f"crate {parts[1]}", impact["crates"][parts[1]]))
        for pat, rule in impact.get("paths", {}).items():
            if fnmatch.fnmatch(f, pat):
                rules.append((f"path {pat}", rule))
        for label, rule in rules:
            apps = fixtures if rule.get("fixtures") == "all" else rule.get("fixtures", [])
            for a in apps:
                sel.setdefault(a, set()).update(rule.get("levels", []))
            why.append(f"{f} -> {label} -> {rule.get('levels', [])} on {rule.get('fixtures')}")
    if not any(sel.values()):
        sel = {"swiftui-basic": {"L0"}}
        why.append("no ladder-relevant change: smoke run swiftui-basic L0")
    return sel, why


def fixture_apps(ctx, use_xcodegen: bool, xcodegen_bin: str) -> list:
    out = []
    for fx in e2e_fixtures.all_fixtures():
        root = os.path.join(ctx.work, "fixtures", fx.name)
        out.append(("fixture", fx, root))
    return out


def prepare_fixture(ctx, fx, root, use_xcodegen, xcodegen_bin, lv: Level) -> L.App | None:
    holder = {}

    @lv.step("generate-project")
    def _(c):
        res = e2e_fixtures.materialize(fx, root, use_xcodegen, xcodegen_bin, log=c.log)
        c.evidence(**res)
        holder["gen"] = res["generator"]

    @lv.step("xcodegen-available")
    def _(c):
        if fx.generator == "xcodegen" and not use_xcodegen:
            c.skip("XcodeGen not installed: fixture generated by the built-in writer, project_generator skip checks not run")

    if "gen" not in holder:
        return None
    return L.App(
        id=fx.name,
        root=root,
        container=["-project", f"{fx.project_name}.xcodeproj"],
        scheme=fx.scheme,
        app_name=fx.app_name,
        expect=fx.expect,
        kind="fixture",
        uses_generator=fx.generator == "xcodegen" and use_xcodegen,
    )


def prepare_corpus(ctx, entry, cache, lv: Level) -> L.App | None:
    holder = {}

    @lv.step("fetch-pinned")
    def _(c):
        holder["root"] = e2e_corpus.fetch_pinned(entry, cache, c.log)
        c.evidence(commit=entry["commit"], root=holder["root"])

    @lv.step("setup", needs=("fetch-pinned",))
    def _(c):
        e2e_corpus.run_setup(entry, holder["root"], c.log)

    if "fetch-pinned" in lv.failed or "setup" in lv.failed:
        return None
    return e2e_corpus.to_app(entry, holder["root"], cache)


def run_ladder(args) -> int:
    on_mac = platform.system() == "Darwin"
    if args.tier in ("T1", "T2", "T3") and not on_mac:
        die(f"{args.tier} needs macOS with Xcode; on Linux use `scripts/test-tier.sh linux`")
    if args.tier == "T2" and not args.self_test and not (args.allow_third_party_code or os.environ.get("XCLOOM_E2E_CORPUS_CONSENT") == "1"):
        die("T2 fetches and builds third-party repos (runs their scripts). Re-run with --allow-third-party-code "
            "(or XCLOOM_E2E_CORPUS_CONSENT=1) on a machine whose owner agreed, or use --self-test.")
    if args.tier == "T3":
        missing = [k for k in (*L.L3_ENV, *L.L4_ENV) if not os.environ.get(k)]
        if missing and not args.levels:
            die("T3 needs " + ", ".join(missing) + " (see docs/testing.md#t3-pre-release); use --levels L3 or L4 to run one half")
    if args.oracle_only and args.tier != "T1":
        die("--oracle-only applies to T1 only")
    if args.tier == "T1" and not args.plan_only:
        if not run_oracle_tests(args):
            print("ERROR T1: oracle tests failed; app ladder not run")
            return 1
        if args.oracle_only:
            return 0

    os.makedirs(args.work, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    run_dir = os.path.join(args.work, "runs", f"{args.tier}-{stamp}")
    os.makedirs(run_dir, exist_ok=True)
    with open(KNOWN) as fh:
        known = json.load(fh)
    xcloom = ensure_xcloom(args)
    ctx = Ctx(args.tier, args.work, run_dir, xcloom, REPO, known, strict_skips=(args.tier == "T1" and on_mac))

    xcodegen_bin = shutil.which("xcodegen") or ""
    use_xcodegen = bool(xcodegen_bin) and not args.no_xcodegen
    levels = [x for x in args.levels.split(",") if x] or TIER_LEVELS[args.tier]
    wanted_apps = [x for x in args.apps.split(",") if x]

    # plan: list of (kind, payload, levels)
    plan = []
    why = []
    impact_sel = None
    if args.changed_from:
        impact_sel, why = select_by_impact(args.changed_from)
    for kind, fx, root in fixture_apps(ctx, use_xcodegen, xcodegen_bin):
        if wanted_apps and fx.name not in wanted_apps:
            continue
        if args.tier == "T3" and not wanted_apps and fx.name != "swiftui-basic":
            continue
        lv_for = [l for l in levels if impact_sel is None or l in impact_sel.get(fx.name, set())]
        if lv_for:
            plan.append(("fixture", (fx, root), lv_for))
    if args.tier == "T2":
        manifest = e2e_corpus.self_test_manifest(args.work) if args.self_test else args.manifest
        data = e2e_corpus.load_manifest(manifest)
        cache = args.corpus_cache or os.path.join(args.work, "corpus-cache")
        os.makedirs(cache, exist_ok=True)
        for entry in data["apps"]:
            if wanted_apps and entry["id"] not in wanted_apps:
                continue
            lv_for = [l for l in entry.get("levels", ["L0", "L1"]) if l in levels]
            if lv_for:
                plan.append(("corpus", (entry, cache), lv_for))
    if not plan:
        die("nothing selected (check --apps / --levels)")

    if args.fast:
        pairs = [(i, l) for i, (_, _, lvs) in enumerate(plan) for l in lvs]
        k = max(1, math.ceil(len(pairs) * args.fraction))
        keep = set(random.Random(args.seed).sample(pairs, k))
        plan = [(kind, payload, [l for l in lvs if (i, l) in keep]) for i, (kind, payload, lvs) in enumerate(plan)]
        plan = [p for p in plan if p[2]]

    def app_id(item):
        kind, payload, _ = item
        return payload[0].name if kind == "fixture" else payload[0]["id"]

    plan_info = {
        "apps": [app_id(p) for p in plan],
        "levels": levels,
        "pairs": {app_id(p): p[2] for p in plan},
        "fast": args.fast,
        "seed": args.seed,
        "fraction": args.fraction if args.fast else 1.0,
        "impact": why,
        "xcodegen": use_xcodegen,
        "xcloom": xcloom,
    }
    if args.plan_only:
        print(json.dumps(plan_info, indent=2))
        return 0
    sim = L.Simulator(ctx)
    results = []
    t_start = time.monotonic()

    def run_one(item):
        kind, payload, lvs = item
        aid = app_id(item)
        out = []
        prep = Level(ctx, aid, "prep")
        if kind == "fixture":
            app = prepare_fixture(ctx, payload[0], payload[1], use_xcodegen, xcodegen_bin, prep)
        else:
            app = prepare_corpus(ctx, payload[0], payload[1], prep)
        out.append(prep.close())
        for lvl in lvs:
            lv = Level(ctx, aid, lvl)
            if app is None:
                lv.step("prep")(lambda c: c.fail("app preparation failed (see prep log)"))
            elif lvl == "L0":
                L.level_l0(ctx, app, lv)
            elif lvl == "L1":
                L.level_l1(ctx, app, lv)
            elif lvl == "L2":
                L.level_l2(ctx, app, lv, sim)
            elif lvl == "L3":
                L.level_l3(ctx, app, lv)
            elif lvl == "L4":
                L.level_l4(ctx, app, lv)
            out.append(lv.close())
        return out

    try:
        with cf.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            for res in pool.map(run_one, plan):
                results.extend(res)
    finally:
        released = sim.release()
    summary = summarize(ctx, results, time.monotonic() - t_start, plan_info)
    summary["simulator"] = {"udid": sim.udid, "booted_by_run": sim.booted_by_us, "release": released}
    text = render_text(summary)
    with open(os.path.join(run_dir, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
    with open(os.path.join(run_dir, "summary.txt"), "w") as fh:
        fh.write(text + "\n")
    print(json.dumps(summary, indent=2) if args.json else text)
    return 0 if summary["result"] == "PASS" else 1


def level_linux(ctx, fx, root, lv: Level) -> None:
    """Linux-host ladder: L0 = `xcloom linux-build` on the real toolchain; L1 = artifact
    checks whose judges exist on Linux (unzip, preflight zero-false-positive, signature
    re-verification, diff-ipa determinism). Apple's own judges (codesign, atos, assetutil)
    are not available there; ship the produced .ipa to a Mac and run T1's L1 on it."""
    sdk = os.environ.get("XCLOOM_E2E_IOS_SDK", "")
    swift_sdk = os.environ.get("XCLOOM_E2E_SWIFT_SDK", "")
    out_a, out_b = (os.path.join(ctx.work, "artifacts", fx.name, n) for n in ("linux-a.ipa", "linux-b.ipa"))
    os.makedirs(os.path.dirname(out_a), exist_ok=True)

    def build(c, out):
        argv = [ctx.xcloom, "linux-build", "--repo", os.path.join(root, f"{fx.project_name}.xcodeproj"), "--out", out,
                "--scheme", fx.scheme, "--work-dir", os.path.join(ctx.work, "linux-work", fx.name)]
        if sdk:
            argv += ["--sdk", sdk]
        if swift_sdk:
            argv += ["--swift-sdk", swift_sdk]
        r = c.run(argv, env=ctx.xcloom_env(True), timeout=3600)
        c.require(r.code == 0 and os.path.isfile(out), f"xcloom linux-build exit {r.code}: {r.tail()}")

    @lv.step("toolchain-env")
    def _(c):
        if not sdk and not swift_sdk:
            c.fail("set XCLOOM_E2E_IOS_SDK (extracted iPhoneOS.sdk, see `xcloom sdk`) or XCLOOM_E2E_SWIFT_SDK (SE-0387 id)")

    @lv.step("linux-build", needs=("toolchain-env",))
    def _(c):
        build(c, out_a)

    @lv.step("linux-build-repeat-diff-ipa-equal", needs=("linux-build",))
    def _(c):
        build(c, out_b)
        r = c.run([ctx.xcloom, "verify", "diff-ipa", out_a, out_b, "--no-codesign", "--json"], env=ctx.xcloom_env(True))
        rep = parse_json_tail_safe(r.out)
        c.require(rep.get("equivalent") is True, f"two linux-build runs of the same tree differ: {json.dumps(rep.get('mismatches', []))[:300]}")

    @lv.step("unzip-test", needs=("linux-build",))
    def _(c):
        r = c.run(["unzip", "-tq", out_a])
        c.require(r.code == 0, f"unzip -t: {r.tail()}")

    @lv.step("sign-verify-only", needs=("linux-build",))
    def _(c):
        unz = os.path.join(ctx.work, "artifacts", fx.name, "linux-unzipped")
        shutil.rmtree(unz, ignore_errors=True)
        r = c.run(["unzip", "-q", out_a, "-d", unz])
        c.require(r.code == 0, f"unzip: {r.tail()}")
        r = c.run([ctx.xcloom, "sign", "--verify-only", os.path.join(unz, "Payload", f"{fx.app_name}.app"), "--json"], env=ctx.xcloom_env(True))
        c.require(r.code == 0, f"xcloom sign --verify-only rejects linux-build output: {r.tail()}")

    @lv.step("preflight-zero-false-positive", needs=("linux-build",))
    def _(c):
        r = c.run([ctx.xcloom, "preflight", out_a, "--method", "ad-hoc", "--json"], env=ctx.xcloom_env(True))
        rep = parse_json_tail_safe(r.out)
        errs = [i for i in rep.get("issues", []) if i.get("severity") == "error" and not L.UNSIGNED_ALLOWED.search(i.get("message", ""))]
        c.require(not errs, "preflight errors on linux-build output: " + "; ".join(f"{i['code']} {i['message']}" for i in errs[:3]))


def parse_json_tail_safe(text: str) -> dict:
    from e2e_core import parse_json_tail

    try:
        v = parse_json_tail(text)
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def run_linux(args) -> int:
    if platform.system() != "Linux":
        die("the linux ladder runs on a Linux host with the cross toolchain; see docs/testing.md#linux-ladder")
    os.makedirs(args.work, exist_ok=True)
    run_dir = os.path.join(args.work, "runs", "linux-" + time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(run_dir)
    with open(KNOWN) as fh:
        known = json.load(fh)
    ctx = Ctx("linux", args.work, run_dir, ensure_xcloom(args), REPO, known, strict_skips=True)
    wanted = [x for x in args.apps.split(",") if x] or ["swiftui-basic", "uikit-storyboard"]
    results, t0 = [], time.monotonic()
    for fx in e2e_fixtures.all_fixtures():
        if fx.name not in wanted:
            continue
        root = os.path.join(args.work, "fixtures-linux", fx.name)
        prep = Level(ctx, fx.name, "prep")
        prep.step("generate-project")(lambda c, fx=fx, root=root: e2e_fixtures.materialize(fx, root, use_xcodegen=False, log=c.log))
        results.append(prep.close())
        lv = Level(ctx, fx.name, "L0+L1")
        level_linux(ctx, fx, root, lv)
        results.append(lv.close())
    summary = summarize(ctx, results, time.monotonic() - t0, {"apps": wanted, "levels": ["L0+L1"], "pairs": {}, "fast": False, "seed": 0})
    text = render_text(summary)
    with open(os.path.join(run_dir, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
    with open(os.path.join(run_dir, "summary.txt"), "w") as fh:
        fh.write(text + "\n")
    print(json.dumps(summary, indent=2) if args.json else text)
    return 0 if summary["result"] == "PASS" else 1


def list_apps(args) -> int:
    for fx in e2e_fixtures.all_fixtures():
        print(f"fixture  {fx.name:<18} {fx.generator:<9} {','.join(fx.tags)}")
    try:
        data = e2e_corpus.load_manifest(args.manifest)
        for a in data["apps"]:
            print(f"corpus   {a['id']:<18} {a['commit'][:12]} {a['license']:<12} {','.join(a['shapes'])}")
    except (OSError, ValueError) as e:
        print(f"ERROR corpus manifest: {e}")
        return 1
    return 0


def main(argv=None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    if args.tier == "T0":
        return run_t0(args)
    if args.tier == "linux":
        return run_linux(args)
    if args.tier == "list":
        return list_apps(args)
    return run_ladder(args)


if __name__ == "__main__":
    sys.exit(main())
