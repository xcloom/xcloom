#!/usr/bin/env python3
"""Preflight zero-false-positive check: `xcloom preflight` on Xcode-built Release artifacts.

Input: an .xcarchive, .app or .ipa produced by a normal Xcode Release build. The oracle is
"Xcode built it and Apple's tools accept it": the only errors allowed are the ones that follow
from the artifact not being distribution-signed yet (this suite never uses a signing identity),
classified against Apple's own view of the signature (`codesign -dv` / `--verify`):
  - missing-signature: the code really carries no signature (or only an ad-hoc one) and the
    message says so;
  - missing-profile:   the error is about an entitlement only a distribution provisioning
    profile supplies, and the bundle has no embedded profile.
Any other error is a false positive. Reported bundle id / versions must equal Info.plist.

Usage: preflight.py <artifact> --work <dir> --log-dir <dir> [--method app-store] [--tag t]
"""
import argparse
import json
import os
import plistlib
import re
import shutil
import sys
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import dtk  # noqa: E402

UNSIGNED_MSG = re.compile(r"missing LC_CODE_SIGNATURE|not signed|no code signature|lacks valid code "
                          r"signature|signature verification failed", re.I)
ADHOC_MSG = re.compile(r"ad-?hoc|no (CMS|certificate)|without a certificate|not distribution", re.I)
PROFILE_ONLY_ENTITLEMENTS = re.compile(r"beta-reports-active|application-identifier|"
                                       r"team-identifier|provisioning profile", re.I)


def locate_app(rep, target, work):
    if target.endswith(".xcarchive"):
        d = os.path.join(target, "Products", "Applications")
        apps = [a for a in os.listdir(d) if a.endswith(".app")] if os.path.isdir(d) else []
        return os.path.join(d, apps[0]) if len(apps) == 1 else None
    if target.endswith(".ipa"):
        out = os.path.join(work, "unzipped")
        with zipfile.ZipFile(target) as zf:
            zf.extractall(out)
        p = os.path.join(out, "Payload")
        apps = [a for a in os.listdir(p) if a.endswith(".app")] if os.path.isdir(p) else []
        return os.path.join(p, apps[0]) if len(apps) == 1 else None
    return target if target.endswith(".app") else None


def signature_state(rep, app):
    p = dtk.run(["/usr/bin/codesign", "-dv", app], rep)
    if "not signed at all" in p.err:
        return "unsigned"
    if "Signature=adhoc" in p.err:
        return "adhoc"
    return "signed" if p.returncode == 0 else "unsigned"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--work", required=True)
    ap.add_argument("--log-dir", required=True)
    ap.add_argument("--method", default="app-store")
    ap.add_argument("--tag", default=None)
    args = ap.parse_args()
    target = os.path.abspath(args.target.rstrip("/"))
    rep = dtk.Report("preflight", target, args.log_dir, args.tag or os.path.basename(target))
    if not dtk.platform_gate(rep):
        return rep.finish()
    xc = dtk.xcloom_bin()
    if not xc:
        rep.error("xcloom binary not found (set XCLOOM_BIN)")
        return rep.finish()
    if not dtk.require_tools(rep, ["/usr/bin/codesign"]):
        return rep.finish()
    work = os.path.abspath(args.work)
    if os.path.exists(work):
        shutil.rmtree(work)
    os.makedirs(work)
    app = locate_app(rep, target, work)
    if not app:
        rep.error("cannot find the .app inside %s" % target)
        return rep.finish()
    state = signature_state(rep, app)
    has_profile = any(os.path.isfile(os.path.join(app, p)) for p in
                      ("embedded.mobileprovision", "Contents/embedded.provisionprofile"))
    verify = dtk.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", app], rep)
    rep.note("oracle: signature=%s, codesign --verify %s, embedded profile=%s" % (
        state, "passes" if verify.returncode == 0 else "fails", has_profile))
    p = dtk.run([xc, "preflight", target, "--method", args.method, "--json"], rep)
    try:
        report = json.loads(p.out[p.out.index("{"):])
    except ValueError:
        rep.diff("preflight", "JSON report", "present", (p.err or p.out).strip()[-300:])
        return rep.finish()
    rep.normalize("preflight-allowed",
                  "errors are classified missing-signature / missing-profile / other from Apple's "
                  "own view of the artifact (codesign -dv, codesign --verify, presence of an "
                  "embedded profile); only the first two categories are approved")
    for issue in report.get("issues", []):
        code, sev, msg = issue.get("code"), issue.get("severity"), issue.get("message", "")
        if sev != "error":
            rep.note("%s warning: %s" % (code, msg))
            continue
        category = "other"
        if code == "ITMS-90035":
            if state == "unsigned" and UNSIGNED_MSG.search(msg):
                category = "missing-signature"
            elif state == "adhoc" and ADHOC_MSG.search(msg):
                category = "missing-signature"
        elif not has_profile and state != "signed" and PROFILE_ONLY_ENTITLEMENTS.search(msg):
            category = "missing-profile"
        rep.diff("preflight", "error %s [%s]" % (code, category), "no error (Xcode-built Release "
                 "artifact, codesign %s)" % ("accepts it" if verify.returncode == 0 else state), msg)
    with open(os.path.join(app, "Contents", "Info.plist") if os.path.isdir(os.path.join(app, "Contents"))
              else os.path.join(app, "Info.plist"), "rb") as fh:
        info = plistlib.load(fh)
    rep.compare("preflight", "bundle_id", info.get("CFBundleIdentifier"), report.get("bundle_id"))
    rep.compare("preflight", "short_version", info.get("CFBundleShortVersionString"),
                report.get("short_version"))
    rep.compare("preflight", "build_version", info.get("CFBundleVersion"), report.get("build_version"))
    return rep.finish()


if __name__ == "__main__":
    sys.exit(main())
