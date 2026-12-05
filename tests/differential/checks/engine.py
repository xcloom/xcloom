#!/usr/bin/env python3
"""engine: the same project built by `xcodebuild` ("apple") and `xcloom build --engine direct`
("xcloom"), compared bundle by bundle.

For every bundle in the product tree (the app and everything nested in it):
  - the file list (relative paths), minus files only one build system writes by design;
  - Info.plist, as data (plutil -convert json), minus build-machine stamps;
  - for each Mach-O executable: file type, LC_MAIN entry (resolved to the symbol it lands on,
    or to the imported entry point such as `_NSExtensionMain` when it lands in __stubs),
    LC_RPATH, loaded dylibs, LC_BUILD_VERSION platform/minos, and which of the known extension
    entry symbols it imports;
  - the entitlements in the code signature (codesign -d --entitlements);
  - Assets.car rendition names (assetutil --info), Metadata.appintents/extract.actionsdata as
    JSON.

xcodebuild runs with ENABLE_DEBUG_DYLIB=NO so both sides produce one executable per bundle.
Optional `--run`: install the Direct-built app on a simulator the check creates and boots through
`sim-boot`, launch it (with `-start-activity`), and fail when a new crash report names any
product of the fixture. The simulator is shut down and deleted afterwards.

A fixture may carry `engine-check.json`:
  {"sdk": "macosx", "platform": "macos"}      build for another SDK (default iphonesimulator /
                                              ios-simulator);
  {"expect_fallback": "<category>",           the Direct engine must not build it: `--engine auto`
   "or_delegated": "<target>"}                must fall back to xcodebuild for that reason and
                                              succeed, or (with `or_delegated`) keep the build
                                              and delegate that target, in which case the bundles
                                              are compared as usual.

Usage: engine.py <fixture-dir> --scheme S --work DIR --log-dir DIR [--tag T] [--run]
"""
import argparse
import glob
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import dtk  # noqa: E402

ENTRY_SENTINELS = ("_NSExtensionMain", "_WKExtensionMain", "_TVExtensionMain", "_XCExtensionMain")
PLIST_STAMPS = {
    "BuildMachineOSBuild", "DTCompiler", "DTPlatformBuild", "DTPlatformName", "DTPlatformVersion",
    "DTSDKBuild", "DTSDKName", "DTXcode", "DTXcodeBuild",
}
# Files that exist on one side by construction (see approved-differences.json for the reasons).
IGNORED_FILES = (
    re.compile(r"(^|/)_CodeSignature/"),
    re.compile(r"\.debug\.dylib$"),
    re.compile(r"(^|/)__preview\.dylib$"),
)


def ignored(rel):
    return any(p.search(rel) for p in IGNORED_FILES)


def bundles(root):
    """`root` and every nested bundle, as paths relative to `root` ('' for the root)."""
    out = [""]
    for dirpath, dirnames, _ in os.walk(root):
        for d in list(dirnames):
            if os.path.splitext(d)[1] in (".app", ".appex", ".framework", ".xctest", ".bundle"):
                out.append(os.path.relpath(os.path.join(dirpath, d), root))
    return sorted(out)


def file_list(bundle_dir):
    files = []
    for dirpath, dirnames, filenames in os.walk(bundle_dir):
        # Nested bundles are compared on their own.
        dirnames[:] = [d for d in dirnames
                       if os.path.splitext(d)[1] not in (".app", ".appex", ".framework", ".xctest")]
        for f in filenames:
            rel = os.path.relpath(os.path.join(dirpath, f), bundle_dir)
            if not ignored(rel):
                files.append(rel)
    return sorted(files)


def info_plist(bundle_dir):
    for cand in ("Info.plist", "Contents/Info.plist"):
        p = os.path.join(bundle_dir, cand)
        if os.path.isfile(p):
            with open(p, "rb") as fh:
                d = plistlib.load(fh)
            return {k: v for k, v in d.items() if k not in PLIST_STAMPS}
    return None


def main_executable(bundle_dir):
    info = info_plist(bundle_dir) or {}
    name = info.get("CFBundleExecutable")
    if not name:
        return None
    for cand in (name, os.path.join("Contents/MacOS", name)):
        p = os.path.join(bundle_dir, cand)
        if os.path.isfile(p):
            return p
    return None


def macho_facts(rep, path):
    # Compare the arm64 slice: xcodebuild's simulator build is fat, Direct builds the active arch.
    lc = dtk.run(["/usr/bin/otool", "-arch", "arm64", "-l", path], rep)
    hdr = dtk.run(["/usr/bin/otool", "-arch", "arm64", "-hv", path], rep)
    facts = {"rpaths": [], "dylibs": [], "build_version": None, "entry": None}
    m = re.search(r"\b(EXECUTE|DYLIB|BUNDLE|OBJECT)\b", hdr.out)
    facts["filetype"] = m.group(1) if m else "?"
    cmds = re.split(r"\nLoad command \d+\n", lc.out)
    entryoff = None
    sections = []
    text_vmaddr = None
    for c in cmds:
        cmd = re.search(r"^\s*cmd (\S+)", c, re.M)
        if not cmd:
            continue
        kind = cmd.group(1)
        if kind == "LC_MAIN":
            entryoff = int(re.search(r"entryoff (\d+)", c).group(1))
        elif kind == "LC_RPATH":
            facts["rpaths"].append(re.search(r"path (.+?) \(offset", c).group(1))
            facts["rpaths"] = sorted(set(facts["rpaths"]))
        elif kind in ("LC_LOAD_DYLIB", "LC_LOAD_WEAK_DYLIB", "LC_REEXPORT_DYLIB"):
            name = re.search(r"name (.+?) \(offset", c).group(1)
            facts["dylibs"].append("%s%s" % (name, " (weak)" if kind == "LC_LOAD_WEAK_DYLIB" else ""))
        elif kind == "LC_BUILD_VERSION":
            plat = re.search(r"platform (\S+)", c).group(1)
            minos = re.search(r"minos (\S+)", c).group(1)
            facts["build_version"] = "%s %s" % (plat, minos)
        elif kind == "LC_SEGMENT_64":
            seg = re.search(r"segname (\S+)", c).group(1)
            if seg == "__TEXT":
                text_vmaddr = int(re.search(r"vmaddr (0x[0-9a-f]+)", c).group(1), 16)
            for s in re.finditer(r"sectname (\S+)\n\s*segname (\S+)\n\s*addr (0x[0-9a-f]+)\n\s*size (0x[0-9a-f]+)\n\s*offset (\d+)", c):
                sections.append((s.group(2), s.group(1), int(s.group(5)), int(s.group(4), 16)))
    imports = dtk.run(["/usr/bin/nm", "-arch", "arm64", "-u", path], rep).out.split()
    facts["entry_imports"] = sorted(s for s in ENTRY_SENTINELS if s in imports)
    facts["dylibs"].sort()
    if entryoff is not None:
        stub = next((s for s in sections if s[1] == "__stubs" and s[2] <= entryoff < s[2] + s[3]), None)
        if stub:
            facts["entry"] = "imported:" + (",".join(facts["entry_imports"]) or "?")
        elif text_vmaddr is not None:
            addr = text_vmaddr + entryoff
            syms = dtk.run(["/usr/bin/nm", "-arch", "arm64", "-n", "-defined-only", path], rep).out
            hit = None
            for line in syms.splitlines():
                parts = line.split()
                if len(parts) >= 3 and int(parts[0], 16) == addr:
                    hit = parts[2]
                    break
            facts["entry"] = "defined:" + (hit or "?")
    return facts


def signed_entitlements(rep, path):
    p = dtk.run(["/usr/bin/codesign", "-d", "--entitlements", "-", "--xml", path], rep)
    blob = p.out.encode()
    start = blob.find(b"<?xml")
    if start < 0:
        return {}
    try:
        return plistlib.loads(blob[start:])
    except Exception:  # noqa: BLE001
        return {"_unparseable": True}


def car_names(rep, path):
    p = dtk.run(["/usr/bin/xcrun", "assetutil", "--info", path], rep)
    try:
        items = json.loads(p.out)
    except ValueError:
        return ["_unreadable"]
    return sorted({"%s/%s" % (i.get("AssetType", ""), i.get("Name", "")) for i in items if i.get("Name")})


def compare_bundle(rep, rel, a_dir, x_dir):
    key = rel or "<root>"
    fa, fx = file_list(a_dir), file_list(x_dir)
    for f in sorted(set(fa) - set(fx)):
        rep.diff(key + "/" + f, "file present", True, False)
    for f in sorted(set(fx) - set(fa)):
        rep.diff(key + "/" + f, "file present", False, True)
    ia, ix = info_plist(a_dir), info_plist(x_dir)
    if ia is not None or ix is not None:
        ia, ix = ia or {}, ix or {}
        for k in sorted(set(ia) | set(ix)):
            rep.compare(key, "Info.plist " + k, ia.get(k), ix.get(k))
    ea, ex = main_executable(a_dir), main_executable(x_dir)
    if ea and ex:
        ma, mx = macho_facts(rep, ea), macho_facts(rep, ex)
        for field in ("filetype", "entry", "entry_imports", "rpaths", "dylibs", "build_version"):
            rep.compare(key, "macho " + field, ma[field], mx[field])
        sa, sx = signed_entitlements(rep, a_dir), signed_entitlements(rep, x_dir)
        for k in sorted(set(sa) | set(sx)):
            rep.compare(key, "entitlement " + k, sa.get(k), sx.get(k))
    elif bool(ea) != bool(ex):
        rep.diff(key, "main executable", bool(ea), bool(ex))
    for car in ("Assets.car",):
        pa, px = os.path.join(a_dir, car), os.path.join(x_dir, car)
        if os.path.isfile(pa) and os.path.isfile(px):
            rep.compare(key, "Assets.car renditions", car_names(rep, pa), car_names(rep, px))
    meta = "Metadata.appintents/extract.actionsdata"
    pa, px = os.path.join(a_dir, meta), os.path.join(x_dir, meta)
    if os.path.isfile(pa) and os.path.isfile(px):
        with open(pa) as fa_, open(px) as fx_:
            rep.compare(key, "appintents actions", json.load(fa_), json.load(fx_))


def fixture_config(fixture):
    p = os.path.join(fixture, "engine-check.json")
    cfg = {"sdk": "iphonesimulator", "platform": "ios-simulator", "expect_fallback": None}
    if os.path.isfile(p):
        with open(p) as fh:
            cfg.update(json.load(fh))
    return cfg


def check_expected_fallback(rep, xc, src, scheme, cache, cfg):
    """Build with `--engine auto`. Returns the Direct app path when the engine kept the build and
    delegated the offending target (`or_delegated`) to xcodebuild, so the caller compares bundles;
    None when the check is complete (clean fallback, or a failure already recorded)."""
    env = dict(os.environ, XCLOOM_CACHE_DIR=os.path.join(cache, "cache"),
               XCLOOM_GLOBAL_CAS_DIR=os.path.join(cache, "gcas"), XCLOOM_NO_TELEMETRY="1")
    p = dtk.run([xc, "build", "--local", "--repo", src, "--scheme", scheme, "--platform", cfg["platform"],
                 "--engine", "auto", "--json"], rep, cwd=src, env=env)
    try:
        doc = json.loads(p.out)
    except ValueError:
        rep.error("xcloom build printed no JSON: " + (p.out + p.err)[-800:])
        return None
    rep.compare("<build>", "build ok", True, bool(doc.get("ok")), json.dumps(doc.get("error"))[:400])
    reason = str(doc.get("engine_fallback_reason") or "")
    delegated = doc.get("delegated_targets") or []
    want = cfg.get("or_delegated")
    if doc.get("engine") == "direct" and want and want in delegated:
        rep.note("Direct engine delegated %s to xcodebuild; comparing bundles" % want)
        return doc.get("app_path"), delegated
    rep.compare("<build>", "engine", "xcodebuild", doc.get("engine"), reason)
    named = "[%s]" % cfg["expect_fallback"] in reason
    rep.compare("<build>", "fallback reason names [%s]" % cfg["expect_fallback"], True, named, reason)
    if doc.get("engine") != "direct" and named:
        rep.note("fell back as expected: %s" % reason)
    return None


def build_apple(rep, src, scheme, dd, sdk="iphonesimulator"):
    p = dtk.run(["/opt/homebrew/bin/xcodegen", "generate", "--quiet"], rep, cwd=src) \
        if shutil.which("/opt/homebrew/bin/xcodegen") else dtk.run(["xcodegen", "generate", "--quiet"], rep, cwd=src)
    if p.returncode != 0:
        raise RuntimeError("xcodegen failed: " + p.err[-400:])
    proj = glob.glob(os.path.join(src, "*.xcodeproj"))[0]
    p = dtk.run(["/usr/bin/xcodebuild", "-project", proj, "-scheme", scheme, "-sdk", sdk,
                 "-configuration", "Debug", "-derivedDataPath", dd, "ENABLE_DEBUG_DYLIB=NO",
                 "COMPILER_INDEX_STORE_ENABLE=NO", "build"], rep, cwd=src)
    if p.returncode != 0:
        raise RuntimeError("xcodebuild failed: " + (p.out + p.err)[-800:])
    products = "Debug" if sdk == "macosx" else "Debug-" + sdk
    apps = glob.glob(os.path.join(dd, "Build/Products", products, scheme + ".app"))
    if not apps:
        raise RuntimeError("xcodebuild produced no %s.app" % scheme)
    return apps[0]


def build_xcloom(rep, xc, src, scheme, cache, platform="ios-simulator"):
    env = dict(os.environ, XCLOOM_CACHE_DIR=os.path.join(cache, "cache"),
               XCLOOM_GLOBAL_CAS_DIR=os.path.join(cache, "gcas"), XCLOOM_NO_TELEMETRY="1")
    p = dtk.run([xc, "build", "--local", "--repo", src, "--scheme", scheme, "--platform", platform,
                 "--engine", "direct", "--json"], rep, cwd=src, env=env)
    try:
        doc = json.loads(p.out)
    except ValueError:
        raise RuntimeError("xcloom build printed no JSON: " + (p.out + p.err)[-800:])
    if not doc.get("ok"):
        raise RuntimeError("xcloom build failed: %s" % json.dumps(doc.get("error"))[:800])
    if doc.get("engine") != "direct":
        rep.diff("<build>", "engine", "direct", doc.get("engine"), str(doc.get("engine_fallback_reason")))
    delegated = sorted(doc.get("delegated_targets") or [])
    if delegated:
        rep.note("targets the Direct engine delegated to xcodebuild: %s" % ", ".join(delegated))
    return doc["app_path"], delegated


def widget_extensions(app):
    """Executable names of the WidgetKit extensions embedded in `app`."""
    out = []
    for appex in sorted(glob.glob(os.path.join(app, "PlugIns", "*.appex"))):
        info = info_plist(appex) or {}
        point = (info.get("NSExtension") or {}).get("NSExtensionPointIdentifier")
        if point == "com.apple.widgetkit-extension" and info.get("CFBundleExecutable"):
            out.append(info["CFBundleExecutable"])
    return out


def run_on_simulator(rep, app, products):
    """Install and launch the Direct-built app on a private simulator; crash reports that name a
    product of the fixture fail the check. Never crashes anything on purpose."""
    reports = os.path.expanduser("~/Library/Logs/DiagnosticReports")
    before = set(os.listdir(reports)) if os.path.isdir(reports) else set()
    name = "xcloom-engine-check-%d" % os.getpid()
    udid = dtk.run(["/usr/bin/xcrun", "simctl", "create", name, "iPhone 18 Pro"], rep, check=True).out.strip()
    try:
        boot = shutil.which("sim-boot")
        dtk.run([boot, "--stock", udid] if boot else ["/usr/bin/xcrun", "simctl", "boot", udid],
                rep, check=True)
        dtk.run(["/usr/bin/xcrun", "simctl", "install", udid, app], rep, check=True)
        bid = plistlib.load(open(os.path.join(app, "Info.plist"), "rb"))["CFBundleIdentifier"]
        dtk.run(["/usr/bin/xcrun", "simctl", "launch", udid, bid, "-start-activity"], rep, check=True)
        time.sleep(15)  # let SpringBoard load the widget and activity extensions
        # A crash-free run only counts when the extensions actually ran.
        for ext in widget_extensions(app):
            logs = dtk.run(["/usr/bin/xcrun", "simctl", "spawn", udid, "log", "show", "--last", "2m",
                            "--style", "compact", "--predicate", 'process == "%s"' % ext], rep)
            ran = any(ext in line for line in logs.out.splitlines()[1:])
            rep.compare("<run>", "%s process started" % ext, True, ran)
        after = set(os.listdir(reports)) if os.path.isdir(reports) else set()
        crashed = sorted(f for f in after - before if any(f.startswith(p + "-") for p in products))
        rep.compare("<run>", "new crash reports", [], crashed)
        rep.note("ran on simulator %s; new crash reports: %d" % (udid, len(crashed)))
    finally:
        dtk.run(["/usr/bin/xcrun", "simctl", "shutdown", udid], rep)
        dtk.run(["/usr/bin/xcrun", "simctl", "delete", udid], rep)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("fixture")
    ap.add_argument("--scheme", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--log-dir", required=True)
    ap.add_argument("--tag", default=None)
    ap.add_argument("--run", action="store_true")
    args = ap.parse_args()
    fixture = os.path.abspath(args.fixture.rstrip("/"))
    rep = dtk.Report("engine", fixture, args.log_dir, args.tag or os.path.basename(fixture))
    if not dtk.platform_gate(rep):
        return rep.finish()
    xc = dtk.xcloom_bin()
    if not xc:
        rep.error("xcloom binary not found (set XCLOOM_BIN)")
        return rep.finish()
    if not dtk.require_tools(rep, ["/usr/bin/xcodebuild", "/usr/bin/otool", "/usr/bin/nm",
                                   "/usr/bin/codesign", "/usr/bin/xcrun", "xcodegen"]):
        return rep.finish()
    rep.normalize("ENGINE-PLIST-STAMPS", "Info.plist build-machine stamps (%s) are not compared" %
                  ", ".join(sorted(PLIST_STAMPS)))
    work = os.path.abspath(args.work)
    shutil.rmtree(work, ignore_errors=True)
    src_a, src_x = os.path.join(work, "apple-src"), os.path.join(work, "xcloom-src")
    shutil.copytree(fixture, src_a)
    shutil.copytree(fixture, src_x)
    cfg = fixture_config(fixture)
    try:
        dtk.run(["/opt/homebrew/bin/xcodegen", "generate", "--quiet"], rep, cwd=src_x)
        if cfg["expect_fallback"]:
            kept = check_expected_fallback(rep, xc, src_x, args.scheme,
                                           os.path.join(work, "xcloom-cache"), cfg)
            if kept is None:
                return rep.finish()
            app_x, delegated = kept
        else:
            app_x, delegated = build_xcloom(rep, xc, src_x, args.scheme,
                                            os.path.join(work, "xcloom-cache"), cfg["platform"])
        app_a = build_apple(rep, src_a, args.scheme, os.path.join(work, "dd"), cfg["sdk"])
    except RuntimeError as e:
        rep.error(str(e))
        return rep.finish()
    ba, bx = bundles(app_a), bundles(app_x)
    for b in sorted(set(ba) - set(bx)):
        rep.diff(b, "bundle present", True, False)
    for b in sorted(set(bx) - set(ba)):
        rep.diff(b, "bundle present", False, True)
    for b in sorted(set(ba) & set(bx)):
        product = os.path.splitext(os.path.basename(b))[0]
        if b and product in delegated:
            # Built by xcodebuild itself with its own defaults (ENABLE_DEBUG_DYLIB in Debug);
            # only its presence is the Direct engine's doing.
            rep.note("%s: delegated to xcodebuild, contents not compared" % b)
            continue
        compare_bundle(rep, b, os.path.join(app_a, b), os.path.join(app_x, b))
    if args.run:
        products = [os.path.splitext(os.path.basename(b))[0] for b in bx if b] + [args.scheme]
        try:
            run_on_simulator(rep, app_x, products)
        except RuntimeError as e:
            rep.error("simulator run: %s" % e)
    return rep.finish()


if __name__ == "__main__":
    sys.exit(main())
