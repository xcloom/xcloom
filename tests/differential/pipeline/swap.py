#!/usr/bin/env python3
"""Stage-swap pipeline: run the release pipeline with Apple's tools everywhere except ONE stage
that XCLoom performs, then judge the final product with the same Apple judges every time.
When an end-to-end XCLoom run fails, the combination that fails names the stage to blame
(the "old system as oracle, replace one piece at a time" technique).

Stages (in Xcode's order: build -> archive -> export) and the two implementations of each:
  car   Assets.car       apple: actool output Xcode put in the app | xcloom: `xcloom car compile`
  sign  code signature   apple: codesign ad-hoc, inside-out         | xcloom: `xcloom sign` (ad-hoc)
  arch  .xcarchive       apple: Xcode's archive layout              | xcloom: `xcloom stamp-archive --assemble-from --skip-resign`
  pack  .ipa / .zip      apple: ditto -c -k --keepParent            | xcloom: `xcloom pack-ipa` (ad-hoc, --rust-sign, --no-fallback)
  sym   symbolication    apple: atos                                | xcloom: `xcloom symbolicate` (judged by checks/sym.py)

Judges applied to every combination's final package:
  J1 codesign --verify --deep --strict on the packaged app
  J2 package structure (zip integrity, Payload/<App>.app, Info.plist, executable bits, no AppleDouble)
  J3 CoreUI loads the packaged Assets.car and resolves every asset name of the all-Apple baseline
  J4 simulator install + launch: entry point only (pipeline/sim-smoke.sh), never run here
Note: `xcloom pack-ipa` always re-signs (ad-hoc here); with pack=xcloom the sign stage's output is
replaced by XCLoom's own signature, which the report states explicitly.

Usage: swap.py --archive <Xcode.xcarchive> --xcassets <source.xcassets> --work <dir> --log-dir <dir>
               [--entitlements <relpath>=<file> ...] [--combos baseline,car,arch,sign,pack,sym,all]
"""
import argparse
import json
import os
import plistlib
import shutil
import stat
import subprocess
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, os.path.join(HERE, "..", "checks"))
import dtk  # noqa: E402
import sign as signcheck  # noqa: E402
import car as carcheck  # noqa: E402

STAGES = ["car", "sign", "arch", "pack", "sym"]


class Ctx:
    pass


def app_of(archive):
    d = os.path.join(archive, "Products", "Applications")
    apps = [a for a in os.listdir(d) if a.endswith(".app")]
    return os.path.join(d, apps[0])


def info_plist(app):
    p = os.path.join(app, "Contents", "Info.plist")
    return p if os.path.isfile(p) else os.path.join(app, "Info.plist")


def resources_dir(app, is_mac):
    return os.path.join(app, "Contents", "Resources") if is_mac else app


# ---- stages ------------------------------------------------------------------------------------
def stage_car(rep, ctx, variant, app):
    if variant == "apple":
        return True
    out = os.path.join(ctx.work_combo, "car-out")
    with open(info_plist(app), "rb") as fh:
        info = plistlib.load(fh)
    min_os = info.get("MinimumOSVersion") or info.get("LSMinimumSystemVersion") or "17.0"
    p = dtk.run([ctx.xc, "car", "compile", ctx.xcassets, "--out", out, "--platform",
                 "macos" if ctx.is_mac else "ios", "--app-icon", "AppIcon",
                 "--min-deployment-target", min_os], rep)
    if p.returncode != 0 or not os.path.isfile(os.path.join(out, "Assets.car")):
        rep.diff("stage car", "xcloom car compile", "ok", (p.err or p.out).strip()[-300:])
        return False
    res = resources_dir(app, ctx.is_mac)
    for f in os.listdir(res):
        if f.startswith("AppIcon") and (f.endswith(".png") or f.endswith(".icns")):
            os.remove(os.path.join(res, f))
    for f in os.listdir(out):
        shutil.copy2(os.path.join(out, f), os.path.join(res, f))
    return True


def stage_arch(rep, ctx, variant, app):
    """Return the path of an .xcarchive containing `app` and the original dSYMs."""
    dest = os.path.join(ctx.work_combo, "Built.xcarchive")
    if variant == "apple":
        os.makedirs(os.path.join(dest, "Products", "Applications"))
        shutil.copy2(os.path.join(ctx.archive, "Info.plist"), os.path.join(dest, "Info.plist"))
        dtk.copy_tree(app, os.path.join(dest, "Products", "Applications", os.path.basename(app)))
        if os.path.isdir(os.path.join(ctx.archive, "dSYMs")):
            dtk.copy_tree(os.path.join(ctx.archive, "dSYMs"), os.path.join(dest, "dSYMs"))
        return dest
    plat = "macos" if ctx.is_mac else "ios"
    products = os.path.join(ctx.work_combo, "dd", "Build", "Products",
                            "Release" if ctx.is_mac else "Release-iphoneos")
    dtk.copy_tree(app, os.path.join(products, os.path.basename(app)))
    for d in os.listdir(os.path.join(ctx.archive, "dSYMs")):
        dtk.copy_tree(os.path.join(ctx.archive, "dSYMs", d), os.path.join(products, d))
    with open(info_plist(app), "rb") as fh:
        build = str(plistlib.load(fh).get("CFBundleVersion", "1"))
    scheme = os.path.splitext(os.path.basename(app))[0]
    p = dtk.run([ctx.xc, "stamp-archive", dest, build, "0000000", "--assemble-from",
                 os.path.join(ctx.work_combo, "dd"), "--configuration", "Release", "--scheme", scheme,
                 "--platform", plat, "--skip-resign"], rep)
    if p.returncode != 0 or not os.path.isdir(dest):
        rep.diff("stage arch", "xcloom stamp-archive", "ok", (p.err or p.out).strip()[-300:])
        return None
    return dest


def stage_sign(rep, ctx, variant, app):
    items = signcheck.discover(app)
    ents = dict(ctx.entitlements)
    for rel, kind in items:
        if rel in ents:
            continue
        exe, _, _ = signcheck.item_paths(app, rel, kind)
        if exe:
            d = signcheck.existing_entitlements(rep, exe if kind == "file" else os.path.join(app, rel))
            if d:
                f = os.path.join(ctx.work_combo, "ent-%s.plist" % rel.replace("/", "_"))
                with open(f, "wb") as fh:
                    plistlib.dump(d, fh)
                ents[rel] = f
    hardened = signcheck.runtime_in_input(app)
    if variant == "apple":
        for rel, kind in items:
            cmd = ["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none",
                   "--generate-entitlement-der", "--preserve-metadata=identifier"]
            if hardened:
                cmd += ["--options", "runtime"]
            if rel in ents:
                cmd += ["--entitlements", ents[rel]]
            p = dtk.run(cmd + [os.path.normpath(os.path.join(app, rel))], rep)
            if p.returncode != 0:
                rep.error("apple codesign failed on %s: %s" % (rel, p.err.strip()[-200:]))
                return False
        return True
    cmd = [ctx.xc, "sign", app, "--adhoc"]
    if "." in ents:
        cmd += ["--entitlements", ents["."]]
    if hardened:
        cmd += ["--hardened-runtime"]
    p = dtk.run(cmd, rep)
    if p.returncode != 0:
        rep.diff("stage sign", "xcloom sign", "ok", (p.err or p.out).strip()[-300:])
        return False
    return True


def stage_pack(rep, ctx, variant, archive):
    out = os.path.join(ctx.work_combo, "final.ipa")
    app = app_of(archive)
    if variant == "apple":
        stage = os.path.join(ctx.work_combo, "pack-stage")
        if ctx.is_mac:
            dtk.copy_tree(app, os.path.join(stage, os.path.basename(app)))
            root = os.path.join(stage, os.path.basename(app))
        else:
            dtk.copy_tree(app, os.path.join(stage, "Payload", os.path.basename(app)))
            root = os.path.join(stage, "Payload")
        p = dtk.run(["/usr/bin/ditto", "-c", "-k", "--norsrc", "--noextattr", "--noacl",
                     "--keepParent", root, out], rep)
        return out if p.returncode == 0 else None
    empty = os.path.join(ctx.work_combo, "no-profiles")
    os.makedirs(empty, exist_ok=True)
    p = dtk.run([ctx.xc, "pack-ipa", archive, out, "--method", "ad-hoc", "--signing-identity", "-",
                 "--rust-sign", "--no-fallback", "--profile-dir", empty], rep)
    if p.returncode != 0 or not os.path.isfile(out):
        rep.diff("stage pack", "xcloom pack-ipa", "ok", (p.err or p.out).strip()[-300:])
        return None
    rep.note("pack=xcloom: pack-ipa re-signed the app ad-hoc; the sign stage's signature was replaced")
    return out


# ---- judges ------------------------------------------------------------------------------------
def judge(rep, ctx, ipa, label):
    unz = os.path.join(ctx.work_combo, "unzipped")
    if os.path.exists(unz):
        shutil.rmtree(unz)
    # J2: structure
    try:
        with zipfile.ZipFile(ipa) as zf:
            bad = zf.testzip()
            names = zf.namelist()
            infos = {zi.filename: zi for zi in zf.infolist()}
    except zipfile.BadZipFile as e:
        rep.diff(label, "J2 package structure", "valid zip", str(e))
        return
    if bad:
        rep.diff(label, "J2 package structure", "CRC ok", "corrupt member %s" % bad)
    junk = [n for n in names if n.startswith("__MACOSX") or "/._" in n]
    rep.compare(label, "J2 AppleDouble/__MACOSX entries", [], junk[:5])
    prefix = "" if ctx.is_mac else "Payload/"
    apps = sorted({n[len(prefix):].split("/")[0] for n in names
                   if n.startswith(prefix) and n[len(prefix):].split("/")[0].endswith(".app")})
    if not rep.compare(label, "J2 single app at %s" % (prefix or "root"), [ctx.app_name], apps):
        return
    # Extract with ditto (preserves symlinks and modes like installd / Archive Utility).
    p = dtk.run(["/usr/bin/ditto", "-x", "-k", ipa, unz], rep)
    if p.returncode != 0:
        rep.diff(label, "J2 extract", "ok", p.err.strip()[-200:])
        return
    app = os.path.join(unz, prefix, ctx.app_name)
    try:
        with open(info_plist(app), "rb") as fh:
            info = plistlib.load(fh)
    except Exception as e:  # noqa: BLE001
        rep.diff(label, "J2 Info.plist", "readable", str(e))
        return
    exe = os.path.join(app, "Contents", "MacOS", info["CFBundleExecutable"]) if ctx.is_mac \
        else os.path.join(app, info["CFBundleExecutable"])
    rep.compare(label, "J2 main executable is executable", True,
                os.path.isfile(exe) and bool(os.stat(exe).st_mode & stat.S_IXUSR))
    member = os.path.relpath(exe, unz)
    zi = infos.get(member)
    if zi is not None:
        rep.compare(label, "J2 zip mode of main executable", "0o755",
                    oct((zi.external_attr >> 16) & 0o777))
    for rel, kind in signcheck.discover(app):
        if kind == "bundle" and rel != ".":
            rep.compare(label, "J2 nested bundle %s has Info.plist" % rel, True,
                        signcheck.info_plist_path(os.path.join(app, rel)) is not None)
    # J1: codesign
    v = dtk.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", "--verbose=2", app], rep)
    rep.compare(label, "verify: codesign --verify --deep --strict (J1)", "valid",
                "valid" if v.returncode == 0 else v.err.strip().replace(unz, "<pkg>")[-300:])
    # J3: CoreUI
    car = os.path.join(resources_dir(app, ctx.is_mac), "Assets.car")
    if os.path.isfile(car):
        dump = os.path.join(ctx.work_combo, "coreui")
        q = dtk.run([ctx.coreui, car, dump], rep)
        if q.returncode != 0:
            rep.diff(label, "J3 CoreUI load", "ok", q.err.strip()[-200:])
        else:
            with open(os.path.join(dump, "coreui.json")) as fh:
                d = json.load(fh)
            if d.get("load_error"):
                rep.diff(label, "J3 CoreUI load", "ok", d["load_error"])
            else:
                got = {n for n in d.get("enumerated", {}) if not n.startswith("ZZZZPackedAsset")}
                if ctx.baseline_names is None:
                    ctx.baseline_names = got
                missing = sorted(ctx.baseline_names - got)
                rep.compare(label, "J3 asset names resolvable by CoreUI", [], missing)
    # J4: simulator smoke (entry point only).
    rep.note("J4 simulator install/launch not run here; entry point: tests/differential/pipeline/"
             "sim-smoke.sh <simulator build of %s> <booted-udid>" % ctx.app_name)


def run_combo(ctx, combo, args):
    variants = {s: "apple" for s in STAGES}
    if combo == "all":
        variants = {s: "xcloom" for s in STAGES}
    elif combo != "baseline":
        variants[combo] = "xcloom"
    tag = "%s-%s" % (os.path.splitext(ctx.app_name)[0], combo)
    rep = dtk.Report("swap", ctx.archive, args.log_dir, tag)
    rep.note("stages: " + ", ".join("%s=%s" % (s, variants[s]) for s in STAGES))
    ctx.work_combo = os.path.join(ctx.work, combo)
    if os.path.exists(ctx.work_combo):
        shutil.rmtree(ctx.work_combo)
    os.makedirs(ctx.work_combo)
    app = os.path.join(ctx.work_combo, "app", ctx.app_name)
    dtk.copy_tree(app_of(ctx.archive), app)
    label = "%s final package" % ctx.app_name
    # Xcode's order: build (asset catalog, then code signing) -> archive -> export/package.
    if not stage_car(rep, ctx, variants["car"], app):
        return rep.finish()
    if not stage_sign(rep, ctx, variants["sign"], app):
        return rep.finish()
    archive = stage_arch(rep, ctx, variants["arch"], app)
    if not archive:
        return rep.finish()
    ipa = stage_pack(rep, ctx, variants["pack"], archive)
    if not ipa:
        return rep.finish()
    judge(rep, ctx, ipa, label)
    if variants["sym"] == "xcloom":
        dsyms = os.path.join(archive, "dSYMs")
        main = os.path.join(dsyms, ctx.app_name + ".dSYM")
        if os.path.isdir(main):
            p = subprocess.run([sys.executable, os.path.join(HERE, "..", "checks", "sym.py"), main,
                                "--work", os.path.join(ctx.work_combo, "sym"), "--log-dir", args.log_dir,
                                "--tag", tag + "-dsym", "--max-addrs", "40"],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            line = p.stdout.decode().strip().splitlines()[-1:] or [""]
            rep.compare(label, "J5 symbolication of the archived dSYM matches atos", "PASS",
                        "PASS" if p.returncode == 0 else line[0][:300])
        else:
            rep.diff(label, "J5 archived dSYM", "present", "missing")
    return rep.finish()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--archive", required=True)
    ap.add_argument("--xcassets", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--log-dir", required=True)
    ap.add_argument("--entitlements", action="append", default=[])
    ap.add_argument("--combos", default="baseline,car,arch,sign,pack,sym,all")
    args = ap.parse_args()
    ctx = Ctx()
    ctx.archive = os.path.abspath(args.archive.rstrip("/"))
    ctx.xcassets = os.path.abspath(args.xcassets)
    ctx.work = os.path.abspath(args.work)
    ctx.xc = dtk.xcloom_bin()
    ctx.app_name = os.path.basename(app_of(ctx.archive))
    ctx.is_mac = os.path.isdir(os.path.join(app_of(ctx.archive), "Contents"))
    ctx.entitlements = {}
    for e in args.entitlements:
        rel, _, f = e.partition("=")
        ctx.entitlements[os.path.normpath(rel)] = os.path.abspath(f)
    ctx.baseline_names = None
    if sys.platform != "darwin":
        print("SKIP swap: Apple judges only exist on macOS (platform=%s)" % sys.platform)
        return 3
    if not ctx.xc:
        print("ERROR swap: xcloom binary not found (set XCLOOM_BIN)")
        return 1
    os.makedirs(ctx.work, exist_ok=True)
    ctx.coreui = carcheck.tool_path(ctx.work)
    worst = 0
    combos = [c for c in args.combos.split(",") if c]
    if "baseline" in combos:
        combos.remove("baseline")
        combos.insert(0, "baseline")
    for c in combos:
        rc = run_combo(ctx, c, args)
        if c == "baseline" and rc != 0:
            print("ERROR swap: the all-Apple baseline fails its own judges; fix the fixture/judges "
                  "before reading the other combinations")
        worst = max(worst, rc)
    return 1 if worst == 1 else worst


if __name__ == "__main__":
    sys.exit(main())
