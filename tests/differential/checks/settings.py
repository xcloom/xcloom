#!/usr/bin/env python3
"""Build-setting differential check: `xcodebuild -showBuildSettings -json` (oracle) vs XCLoom's
xcconfig / project.pbxproj evaluator (`build_settings_probe`, an example of xcloom-linux).

Input: any .xcodeproj. For every target and configuration (iphoneos SDK, the only SDK the
XCLoom evaluator models) the check compares every setting the project itself defines (keys of
all project/target buildSettings and of every .xcconfig they include) plus the settings XCLoom
reports, and the fields XCLoom resolves for building (bundle id, product name, versions,
deployment target).

Usage: settings.py <path.xcodeproj> --work <dir> --log-dir <dir> [--configs Debug,Release]
                   [--targets A,B] [--tag t]
Env:   XCLOOM_SETTINGS_PROBE=<path to build_settings_probe> (run-all.sh builds it)
"""
import argparse
import fnmatch
import json
import os
import re
import shutil
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import dtk  # noqa: E402

# Settings the build system derives from the build location / host; they cannot come from the
# project files, so a reference XCLoom leaves unexpanded is substituted with Xcode's value.
LOCATION_VARS = {
    "BUILT_PRODUCTS_DIR", "CONFIGURATION_BUILD_DIR", "TARGET_BUILD_DIR", "BUILD_DIR", "BUILD_ROOT",
    "OBJROOT", "SYMROOT", "DERIVED_FILE_DIR", "DERIVED_SOURCES_DIR", "PROJECT_TEMP_DIR",
    "TARGET_TEMP_DIR", "TEMP_DIR", "CONFIGURATION_TEMP_DIR", "DSTROOT", "INSTALL_ROOT",
    "DEVELOPER_DIR", "PLATFORM_DIR", "SDK_DIR", "TOOLCHAIN_DIR", "HOME", "USER",
}
RESOLVED_FIELDS = {
    "bundle_id": "PRODUCT_BUNDLE_IDENTIFIER",
    "product_name": "PRODUCT_NAME",
    "marketing_version": "MARKETING_VERSION",
    "current_project_version": "CURRENT_PROJECT_VERSION",
    "deployment_target": "IPHONEOS_DEPLOYMENT_TARGET",
}


def ws(v):
    return re.sub(r"\s+", " ", v).strip() if isinstance(v, str) else v


def canon(k, v):
    """Presentation-only canonicalisation (documented as normalisations in main)."""
    if not isinstance(v, str):
        return v
    if k == "SDKROOT" and v.endswith(".sdk"):
        m = re.match(r"([A-Za-z]+?)[0-9.]*\.sdk$", os.path.basename(v))
        return m.group(1).lower() if m else v
    if v.startswith("/") and os.path.exists(v):
        return os.path.realpath(v)
    return v


def project_defined_keys(rep, proj, config, target):
    """Base names of every setting assigned for `config` of `target` (project level + target
    level) in project.pbxproj or in the .xcconfig files (and includes) those are based on."""
    keys, arch_tokens = set(), {}

    def note_arch(raw_key, value):
        m = re.search(r"\[arch=([^\]]*)\]", raw_key)
        if m and fnmatch.fnmatchcase("arm64", m.group(1).strip()):
            vals = value if isinstance(value, list) else str(value).split()
            arch_tokens.setdefault(raw_key.split("[", 1)[0].strip(), set()).update(
                t for t in vals if "inherited" not in t)

    p = dtk.run(["/usr/bin/plutil", "-convert", "json", "-o", "-",
                 os.path.join(proj, "project.pbxproj")], rep)
    try:
        objs = json.loads(p.out)["objects"]
    except (ValueError, KeyError):
        rep.error("cannot read project.pbxproj with plutil")
        return keys, arch_tokens
    root = os.path.dirname(proj)
    lists = []
    for o in objs.values():
        if o.get("isa") == "PBXProject" or (o.get("isa") in ("PBXNativeTarget", "PBXAggregateTarget")
                                            and o.get("name") == target):
            lists.append(o.get("buildConfigurationList"))
    cfg_ids = {c for lid in lists if lid in objs for c in objs[lid].get("buildConfigurations", [])}
    xcconfigs = set()
    for oid, o in objs.items():
        if oid in cfg_ids and o.get("isa") == "XCBuildConfiguration" and o.get("name") == config:
            for k, v in o.get("buildSettings", {}).items():
                keys.add(k.split("[", 1)[0])
                note_arch(k, v)
            ref = o.get("baseConfigurationReference")
            if ref and ref in objs:
                xcconfigs.add(objs[ref].get("path", ""))
    todo = []
    for rel in xcconfigs:
        for cand in [os.path.join(root, rel)] + [os.path.join(dp, rel.split("/")[-1])
                                                for dp, _d, _f in os.walk(root)]:
            if os.path.isfile(cand):
                todo.append(cand)
                break
    seen = set()
    while todo:
        f = os.path.realpath(todo.pop())
        if f in seen or not os.path.isfile(f):
            continue
        seen.add(f)
        with open(f, errors="replace") as fh:
            text = re.sub(r"/\*.*?\*/", "", fh.read(), flags=re.S)
        for line in text.splitlines():
            line = line.split("//", 1)[0].strip()
            m = re.match(r'#include\??\s+"([^"]+)"', line)
            if m:
                todo.append(os.path.join(os.path.dirname(f), m.group(1)))
                continue
            m = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*((?:\[[^\]]*\])*)\s*=(.*)$", line)
            if m:
                keys.add(m.group(1))
                note_arch(m.group(1) + (m.group(2) or ""), m.group(3).strip())
    return keys, arch_tokens


def substitute_location(value, xcode):
    def rep_(m):
        name = m.group(1) or m.group(2)
        return xcode.get(name, m.group(0)) if name in LOCATION_VARS else m.group(0)
    return re.sub(r"\$\(([A-Z_][A-Z0-9_]*)\)|\$\{([A-Z_][A-Z0-9_]*)\}", rep_, value)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("project")
    ap.add_argument("--work", required=True)
    ap.add_argument("--log-dir", required=True)
    ap.add_argument("--configs", default="Debug,Release")
    ap.add_argument("--targets", default="")
    ap.add_argument("--tag", default=None)
    args = ap.parse_args()
    proj = os.path.abspath(args.project.rstrip("/"))
    rep = dtk.Report("settings", proj, args.log_dir, args.tag or os.path.basename(proj))
    if not dtk.platform_gate(rep):
        return rep.finish()
    probe = os.environ.get("XCLOOM_SETTINGS_PROBE")
    if not probe or not os.path.exists(probe):
        rep.error("XCLOOM_SETTINGS_PROBE not set or missing (cargo build -p xcloom-linux "
                  "--example build_settings_probe)")
        return rep.finish()
    if not dtk.require_tools(rep, ["xcodebuild", "/usr/bin/plutil"]):
        return rep.finish()
    work = os.path.abspath(args.work)
    if os.path.exists(work):
        shutil.rmtree(work)
    os.makedirs(work)
    rep.normalize("settings-whitespace", "values are compared after collapsing runs of whitespace")
    rep.normalize("settings-location-vars",
                  "references to build-location/host variables (%s) that XCLoom leaves unexpanded "
                  "are replaced by Xcode's value before comparing; every other unexpanded "
                  "reference is a difference" % ", ".join(sorted(LOCATION_VARS)))
    rep.normalize("settings-sdk", "only the iphoneos SDK is compared: XCLoom's evaluator always "
                                  "evaluates [sdk=] conditions against iphoneos<version>")
    rep.normalize("settings-arch", "xcodebuild is asked for -arch arm64, the architecture XCLoom's "
                                   "evaluator fixes for [arch=] conditions")
    rep.normalize("settings-canonical-paths",
                  "SDKROOT is compared by SDK name (Xcode prints the resolved .sdk path) and "
                  "existing absolute paths are compared after resolving symlinks (/tmp vs /private/tmp)")
    rep.normalize("settings-scope",
                  "compared keys: every key XCLoom reports, plus every key assigned for that "
                  "configuration in project.pbxproj or its .xcconfig chain; Xcode's built-in "
                  "defaults for keys the project never sets are out of scope")
    sdk_ver = dtk.run(["xcrun", "--sdk", "iphoneos", "--show-sdk-version"], rep).out.strip()
    rep.normalize("settings-empty", "an empty value and an absent setting both mean 'unset'")
    for config in [c for c in args.configs.split(",") if c]:
        p = dtk.run([probe, proj, config, sdk_ver], rep)
        if p.returncode != 0:
            rep.diff(config, "XCLoom evaluation", "ok", (p.err or p.out).strip()[-300:])
            continue
        xc_targets = json.loads(p.out)
        names = [t for t in args.targets.split(",") if t] or sorted(xc_targets)
        for tname in names:
            key = "%s/%s" % (tname, config)
            q = dtk.run(["xcodebuild", "-showBuildSettings", "-json", "-project", proj, "-target", tname,
                         "-configuration", config, "-sdk", "iphoneos", "-arch", "arm64"], rep, cwd=work)
            try:
                xcode = json.loads(q.out[q.out.index("["):])[0]["buildSettings"]
            except (ValueError, IndexError, KeyError):
                rep.error("xcodebuild -showBuildSettings failed for %s: %s" % (key, q.err.strip()[-200:]))
                continue
            xt = xc_targets.get(tname)
            if xt is None:
                rep.diff(key, "target", "present", "missing")
                continue
            xs = xt["build_settings"]
            defined, arch_tokens = project_defined_keys(rep, proj, config, tname)
            rep.note("%s: %d setting names are assigned by the project files" % (key, len(defined)))
            for k in sorted(defined | set(xs)):
                a = canon(k, ws(xcode.get(k))) or None
                x = xs.get(k)
                x = (canon(k, ws(substitute_location(x, xcode))) or None) if isinstance(x, str) else x
                if a is None and k not in defined:
                    continue  # XCLoom-internal helper with no Xcode counterpart
                if x is None and a is None:
                    continue
                if (a != x and k in arch_tokens and isinstance(a, str) and isinstance(x, str)
                        and [t for t in x.split() if t not in arch_tokens[k]] == a.split()):
                    # showBuildSettings never evaluates [arch=] (CURRENT_ARCH is undefined_arch
                    # there), while a real arm64 compile does; XCLoom models the compile.
                    rep.diff(key, k + " (differs only by [arch=arm64] tokens)", a, x)
                    continue
                rep.compare(key, k, a, x)
            for field, setting in RESOLVED_FIELDS.items():
                rep.compare(key, "resolved %s" % field, ws(xcode.get(setting)) or None,
                            ws(xt.get(field)) or None)
    return rep.finish()


if __name__ == "__main__":
    sys.exit(main())
