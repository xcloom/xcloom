#!/usr/bin/env python3
"""Code-signing differential check: `/usr/bin/codesign` ad-hoc (oracle) vs `xcloom sign` ad-hoc.

Input: any .app (iOS or macOS, signed or unsigned). Two copies are made; the Apple copy is
signed inside-out with codesign (each nested code item gets the entitlements it carried in
the input, or the ones passed with --entitlements), the XCLoom copy with one `xcloom sign`
call. Every code item is then compared: CodeDirectory set, version, flags, hash type, page size,
special slots, identifier, TeamIdentifier, execSeg, runtime, requirements, XML + DER
entitlements, CMS wrapper, `codesign -dvvv` fields, and each bundle's _CodeSignature/CodeResources
(rules, file set, hashes). Each side is also verified against its own bytes, and the XCLoom copy
must pass `codesign --verify --deep --strict`.

Usage: sign.py <App.app> --work <dir> --log-dir <dir> [--tag t]
               [--entitlements <relpath-in-app>=<file.entitlements> ...] [--hardened-runtime auto|yes|no]
"""
import argparse
import hashlib
import os
import plistlib
import re
import shutil
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import dtk  # noqa: E402
import macho_cs  # noqa: E402

BUNDLE_EXTS = (".app", ".appex", ".framework", ".xpc", ".bundle", ".systemextension", ".plugin")
RUNTIME_FLAG = 0x10000
DVVV_FIELDS = ["Identifier", "Format", "CodeDirectory", "Hash type", "Hash choices", "Page size",
               "Signature", "TeamIdentifier", "Runtime Version", "Sealed Resources",
               "Internal requirements count", "Info.plist", "Platform identifier"]


def info_plist_path(bundle):
    for c in ("Contents/Info.plist", "Resources/Info.plist", "Versions/Current/Resources/Info.plist",
              "Info.plist"):
        p = os.path.join(bundle, c)
        if os.path.isfile(p):
            return p
    return None


def main_executable(bundle):
    ip = info_plist_path(bundle)
    if not ip:
        return None
    try:
        with open(ip, "rb") as fh:
            exe = plistlib.load(fh).get("CFBundleExecutable")
    except Exception:  # noqa: BLE001
        return None
    if not exe:
        return None
    for c in ("Contents/MacOS/" + exe, "Versions/Current/" + exe, exe):
        p = os.path.join(bundle, c)
        if os.path.isfile(p):
            return os.path.realpath(p)
    return None


def code_resources_path(bundle):
    for c in ("Contents/_CodeSignature/CodeResources", "Versions/Current/_CodeSignature/CodeResources",
              "_CodeSignature/CodeResources"):
        p = os.path.join(bundle, c)
        if os.path.isfile(p):
            return p
    return None


def discover(app):
    """Return code items as (relpath, kind) sorted deepest-first ('' is the app itself)."""
    bundles, files = [], []
    main_exes = set()
    for root, dirs, fnames in os.walk(app):
        rel_root = os.path.relpath(root, app)
        for d in list(dirs):
            full = os.path.join(root, d)
            if os.path.islink(full):
                dirs.remove(d)
                continue
            if d == "_CodeSignature":
                dirs.remove(d)
                continue
            if d.endswith(BUNDLE_EXTS) and info_plist_path(full):
                bundles.append(os.path.normpath(os.path.join(rel_root, d)))
        for f in fnames:
            full = os.path.join(root, f)
            if os.path.islink(full) or not macho_cs.is_macho(full):
                continue
            files.append(os.path.normpath(os.path.join(rel_root, f)))
    for b in bundles + ["."]:
        me = main_executable(os.path.join(app, b))
        if me:
            main_exes.add(me)
    items = [(b, "bundle") for b in bundles]
    items += [(f, "file") for f in files if os.path.realpath(os.path.join(app, f)) not in main_exes]
    # Deepest first (nested code must be signed before its parent); the app itself last.
    items.sort(key=lambda it: (-(it[0].count("/") + 1), it[1] == "bundle", it[0]))
    items.append((".", "bundle"))
    return items


def existing_entitlements(rep, path):
    p = dtk.run(["/usr/bin/codesign", "-d", "--entitlements", "-", "--xml", path], rep)
    if p.returncode != 0:
        return None
    raw = p.stdout if hasattr(p, "stdout") else b""
    start = raw.find(b"<?xml")
    if start < 0:
        return None
    try:
        d = plistlib.loads(raw[start:])
    except Exception:  # noqa: BLE001
        return None
    return d or None


def runtime_in_input(app):
    exe = main_executable(app)
    if not exe:
        return False
    for sig in macho_cs.inspect(exe).values():
        for cd in sig.get("code_directories", []):
            if int(cd["flags"], 16) & RUNTIME_FLAG:
                return True
    return False


def dvvv(rep, path):
    p = dtk.run(["/usr/bin/codesign", "-dvvv", path], rep)
    fields = {}
    for line in p.err.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        if k == "CodeDirectory v":
            k, v = "CodeDirectory", "v=" + v
        fields[k] = v.strip()
    return fields


def item_paths(app, rel, kind):
    full = os.path.normpath(os.path.join(app, rel))
    if kind == "file":
        return full, None, None
    exe = main_executable(full)
    ip = info_plist_path(full)
    cr = code_resources_path(full)
    return exe, ip, cr


def read(p):
    if not p or not os.path.isfile(p):
        return None
    with open(p, "rb") as fh:
        return fh.read()


def compare_sig(rep, key, sa, sx):
    if not sa.get("signed") or not sx.get("signed"):
        rep.compare(key, "signed", sa.get("signed"), sx.get("signed"))
        return
    if sa.get("error"):
        rep.error("oracle signature parse error at %s: %s" % (key, sa["error"]))
        return
    if sx.get("error"):
        rep.diff(key, "SuperBlob", "valid", sx["error"])
        return
    rep.compare(key, "blob types", sa["blob_types"], sx["blob_types"])
    rep.compare(key, "code directories (slot, hash type)",
                [(c["slot"], c["hash_type"]) for c in sa["code_directories"]],
                [(c["slot"], c["hash_type"]) for c in sx["code_directories"]])
    for ca in sa["code_directories"]:
        cx = next((c for c in sx["code_directories"] if c["hash_type"] == ca["hash_type"]), None)
        if cx is None:
            continue
        k = "%s cd[%s]" % (key, ca["hash_type"])
        for f in ("version", "flags", "n_special_slots", "hash_size", "platform", "page_size",
                  "identifier", "team_id", "exec_seg_base", "exec_seg_limit", "exec_seg_flags",
                  "runtime", "code_limit"):
            rep.compare(k, f, ca[f], cx[f])
        if ca["page_size"] == cx["page_size"]:
            rep.compare(k, "n_code_slots", ca["n_code_slots"], cx["n_code_slots"])
            ha, hx = list(ca["code_hashes"]), list(cx["code_hashes"])
            if sa.get("lc_datasize") != sx.get("lc_datasize") and ha and hx:
                rep.normalize("sign-page0-lc-size",
                              "code page 0 holds the LC_CODE_SIGNATURE load command whose datasize "
                              "is the reserved signature size; when the two signers reserve different "
                              "sizes, page 0's hash is excluded (each side's page 0 is still verified "
                              "against its own bytes)")
                ha, hx = ha[1:], hx[1:]
            if ha != hx:
                bad = [i for i, (a, b) in enumerate(zip(ha, hx)) if a != b]
                rep.diff(k, "code page hashes", "%d pages" % len(ha), "%d pages" % len(hx),
                         "first differing page index %s" % (bad[:5] if bad else "length"))
        else:
            rep.normalize("sign-code-hashes-by-page-size",
                          "when page sizes differ, code-page hashes cannot be compared across "
                          "sides; each side's hashes are verified against its own bytes instead")
        for slot in (1, 2, 4, 6):
            if slot <= min(ca["n_special_slots"], cx["n_special_slots"]):
                rep.compare(k, "special slot %d (%s)" % (slot, macho_cs.SLOT_NAMES[slot]),
                            ca["special_slots"].get(slot), cx["special_slots"].get(slot))
    rep.compare(key, "requirements blob", sa.get("requirements"), sx.get("requirements"))
    ea, ex = macho_cs.entitlements_dict(sa), macho_cs.entitlements_dict(sx)
    rep.compare(key, "entitlements (XML, parsed)", ea, ex)
    if ea == ex and sa.get("entitlements_xml") != sx.get("entitlements_xml"):
        rep.normalize("sign-entitlements-xml-format",
                      "the XML entitlements blob is compared as a parsed plist; byte-level "
                      "formatting differences are logged as notes (the slot-5 hash on each side is "
                      "verified against its own blob)")
        rep.note("%s: XML entitlements bytes differ but parse to the same dictionary" % key)
    rep.compare(key, "entitlements (DER bytes)", sa.get("entitlements_der"), sx.get("entitlements_der"))
    rep.compare(key, "CMS wrapper", sa.get("cms"), sx.get("cms"))


def nested_kind(v):
    if isinstance(v, dict):
        if "cdhash" in v:
            return "nested-code"
        if "symlink" in v:
            return "symlink"
        return "file" + ("(optional)" if v.get("optional") else "")
    return "file"


def entry_matches_file(entry, path):
    data = read(path)
    if data is None:
        return False
    if isinstance(entry, bytes):
        return hashlib.sha1(data).digest() == entry
    if isinstance(entry, dict):
        if "hash2" in entry:
            return hashlib.sha256(data).digest() == entry["hash2"]
        if "hash" in entry:
            return hashlib.sha1(data).digest() == entry["hash"]
    return False


def _symlink_aliases(seal_root, real_names):
    """Paths under seal_root that reach one of real_names through symlinked directories."""
    real_root = os.path.realpath(seal_root)
    out = set()
    for root, _dirs, files in os.walk(seal_root, followlinks=True):
        for f in files:
            p = os.path.join(root, f)
            rp = os.path.realpath(p)
            if rp.startswith(real_root + "/") and os.path.relpath(rp, real_root) in real_names:
                out.add(os.path.relpath(p, seal_root))
    return out


def compare_code_resources(rep, key, ra, rx, cdhashes_x, seal_root_x, sig_names):
    signature_bearing = {n: (lambda e, p=os.path.join(seal_root_x, n): entry_matches_file(e, p))
                         for n in sig_names}
    if ra is None and rx is None:
        return
    if ra is None or rx is None:
        rep.compare(key, "_CodeSignature/CodeResources", "present" if ra else "missing",
                    "present" if rx else "missing")
        return
    pa, px = plistlib.loads(ra), plistlib.loads(rx)
    for f in ("rules", "rules2"):
        rep.compare(key, "CodeResources " + f, pa.get(f), px.get(f))
    rep.normalize("sign-coderesources-nested-cdhash",
                  "CodeResources entries for nested code carry the nested item's cdhash, which "
                  "differs whenever the nested signature differs; those entries are compared by "
                  "kind and requirement shape, and XCLoom's cdhash must equal the cdhash of the "
                  "nested item it actually wrote")
    for f in ("files", "files2"):
        fa, fx = pa.get(f, {}), px.get(f, {})
        rep.compare(key, "CodeResources %s keys" % f, sorted(fa), sorted(fx))
        for name in sorted(set(fa) & set(fx)):
            va, vx = fa[name], fx[name]
            ka, kx = nested_kind(va), nested_kind(vx)
            if not rep.compare(key, "CodeResources %s[%s] kind" % (f, name), ka, kx):
                continue
            if ka == "nested-code":
                ra_ = re.sub(r'H"[0-9a-f]+"', 'H"<cdhash>"', va.get("requirement", ""))
                rx_ = re.sub(r'H"[0-9a-f]+"', 'H"<cdhash>"', vx.get("requirement", ""))
                rep.compare(key, "CodeResources %s[%s] requirement" % (f, name), ra_, rx_)
                actual = cdhashes_x.get(name)  # {arch: cdhash} of the nested item XCLoom wrote
                if actual:
                    listed = set(re.findall(r'H"([0-9a-f]+)"', vx.get("requirement", "")))
                    missing = sorted(a for a, h in actual.items() if h not in listed)
                    if missing:
                        rep.diff(key, "CodeResources %s[%s] requirement covers every slice" % (f, name),
                                 "all slices", "no cdhash for slice(s) %s (cdhash key=%s is %s)" % (
                                     ",".join(missing), vx["cdhash"].hex(),
                                     next((a for a, h in actual.items() if h == vx["cdhash"].hex()),
                                          "no slice")))
            else:
                if va != vx and isinstance(va, (bytes, dict)) and name in signature_bearing:
                    # The bytes of nested code (executable, its _CodeSignature) contain that
                    # item's signature, so the hashes legitimately differ; require instead that
                    # XCLoom's entry matches XCLoom's file.
                    rep.normalize("sign-coderesources-nested-files",
                                  "hashes of files that carry a nested item's signature (its "
                                  "executable and _CodeSignature/*) differ whenever the nested "
                                  "signature differs; each side's entry must match its own file")
                    ok = signature_bearing[name](vx)
                    if not ok:
                        rep.diff(key, "CodeResources %s[%s] hash matches file" % (f, name), "yes", "no")
                    continue
                rep.compare(key, "CodeResources %s[%s]" % (f, name), va, vx)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("app")
    ap.add_argument("--work", required=True)
    ap.add_argument("--log-dir", required=True)
    ap.add_argument("--tag", default=None)
    ap.add_argument("--entitlements", action="append", default=[])
    ap.add_argument("--hardened-runtime", default="auto", choices=["auto", "yes", "no"])
    args = ap.parse_args()
    app = os.path.abspath(args.app.rstrip("/"))
    rep = dtk.Report("sign", app, args.log_dir, args.tag or os.path.basename(app))
    if not dtk.platform_gate(rep):
        return rep.finish()
    xc = dtk.xcloom_bin()
    if not xc:
        rep.error("xcloom binary not found (set XCLOOM_BIN)")
        return rep.finish()
    if not dtk.require_tools(rep, ["/usr/bin/codesign", "/usr/bin/ditto"]):
        return rep.finish()
    if not os.path.isdir(app):
        rep.error("input is not an .app directory: %s" % app)
        return rep.finish()
    work = os.path.abspath(args.work)
    if os.path.exists(work):
        shutil.rmtree(work)
    name = os.path.basename(app)
    app_a, app_x = os.path.join(work, "apple", name), os.path.join(work, "xcloom", name)
    dtk.copy_tree(app, app_a)
    dtk.copy_tree(app, app_x)

    items = discover(app)
    rep.log("code items (signing order): %s" % [i[0] for i in items])
    explicit = {}
    for e in args.entitlements:
        rel, _, f = e.partition("=")
        explicit[os.path.normpath(rel)] = os.path.abspath(f)
    ent_files = {}
    for rel, kind in items:
        if rel in explicit:
            ent_files[rel] = explicit[rel]
            continue
        exe, _, _ = item_paths(app, rel, kind)
        if exe:
            d = existing_entitlements(rep, exe if kind == "file" else os.path.join(app, rel))
            if d:
                p = os.path.join(work, "ent", rel.replace("/", "_") + ".plist")
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "wb") as fh:
                    plistlib.dump(d, fh)
                ent_files[rel] = p
    hardened = {"yes": True, "no": False}.get(args.hardened_runtime)
    if hardened is None:
        hardened = runtime_in_input(app)
    rep.note("hardened runtime: %s; entitlements for: %s" % (hardened, sorted(ent_files)))

    # Apple: inside-out codesign, one item at a time.
    for rel, kind in items:
        target = os.path.normpath(os.path.join(app_a, rel))
        cmd = ["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none",
               "--generate-entitlement-der", "--preserve-metadata=identifier"]
        if hardened:
            cmd += ["--options", "runtime"]
        if rel in ent_files:
            cmd += ["--entitlements", ent_files[rel]]
        p = dtk.run(cmd + [target], rep)
        if p.returncode != 0:
            rep.error("oracle codesign failed on %s: %s" % (rel, p.err.strip()[-300:]))
            return rep.finish()
    # XCLoom: one call for the whole tree.
    # Both sides get the same per-item entitlements: the root as a bare file, nested items as
    # ITEM=FILE (the unsigned input carries none, so XCLoom cannot recover them on its own).
    cmd = [xc, "sign", app_x, "--adhoc"]
    for rel_, f_ in sorted(ent_files.items()):
        cmd += ["--entitlements", f_ if rel_ == "." else "%s=%s" % (rel_, f_)]
    if hardened:
        cmd += ["--hardened-runtime"]
    p = dtk.run(cmd, rep)
    if p.returncode != 0:
        rep.diff(name, "xcloom sign", "ok", "failed: " + (p.err or p.out).strip()[-300:])
        return rep.finish()
    rep.log(p.out.strip())

    va = dtk.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", "--verbose=4", app_a], rep)
    if va.returncode != 0:
        rep.error("oracle output fails codesign --verify: %s" % va.err.strip()[-300:])
    vx = dtk.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", "--verbose=4", app_x], rep)
    rep.compare(name, "verify: codesign --verify --deep --strict", "valid",
                "valid" if vx.returncode == 0 else vx.err.strip().replace(app_x, "<app>")[-400:])
    vxa = dtk.run([xc, "sign", "--verify-only", app_a], rep)
    rep.compare(name, "xcloom sign --verify-only accepts the codesign-signed copy", "valid",
                "valid" if vxa.returncode == 0 else (vxa.err or vxa.out).strip()[-300:])

    rep.normalize("sign-dvvv-volatile",
                  "codesign -dvvv lines that are derived from signed bytes or the location "
                  "(Executable=, CDHash=, CandidateCDHash*, Hash=) are not compared directly; the "
                  "underlying fields are compared from the parsed CodeDirectory")
    # {arch: cdhash} of every code item on the XCLoom side, and the files that carry signatures.
    def inspect_code_item(root_app, rel, kind, with_bundle_files=False):
        exe, ip, cr = item_paths(root_app, rel, kind)
        ip_bytes = read(ip) if with_bundle_files else None
        cr_bytes = read(cr) if with_bundle_files else None
        if kind == "file" or (exe and macho_cs.is_macho(exe)):
            return macho_cs.inspect(exe, ip_bytes, cr_bytes)
        sig_dir = os.path.dirname(cr) if cr else None
        if sig_dir and os.path.isfile(os.path.join(sig_dir, "CodeDirectory")):
            code_bytes = read(exe) if exe else read(ip)
            return macho_cs.inspect_detached(sig_dir, code_bytes, ip_bytes, cr_bytes)
        return {}

    cd_x, sig_files_x = {}, set()
    for rel, kind in items:
        exe, _, cr = item_paths(app_x, rel, kind)
        if exe and macho_cs.is_macho(exe):
            sig_files_x.add(os.path.normpath(exe))
        per_arch = {}
        for arch, s in inspect_code_item(app_x, rel, kind, with_bundle_files=False).items():
            cds = s.get("code_directories") or []
            if cds:
                per_arch[arch] = cds[0]["cdhash"]
        if per_arch:
            cd_x[rel] = per_arch
        if kind == "bundle" and rel != ".":
            sig_dir = os.path.dirname(cr) if cr else None
            if sig_dir:
                for f in os.listdir(sig_dir):
                    sig_files_x.add(os.path.normpath(os.path.join(sig_dir, f)))
    for rel, kind in items:
        key = "%s:%s" % (name, rel)
        _exe_a, _ip_a, cr_a = item_paths(app_a, rel, kind)
        _exe_x, _ip_x, cr_x = item_paths(app_x, rel, kind)
        sa = inspect_code_item(app_a, rel, kind, with_bundle_files=True)
        sx = inspect_code_item(app_x, rel, kind, with_bundle_files=True)
        if not sa and not sx:
            rep.note("%s has no executable or detached CodeDirectory; only resources are compared" % key)
        else:
            for arch in sorted(set(sa) | set(sx)):
                k = key + " [%s]" % arch
                if arch not in sx or arch not in sa:
                    rep.diff(k, "slice", "present" if arch in sa else "missing",
                             "present" if arch in sx else "missing")
                    continue
                for prob in sa[arch].get("self_check", []):
                    rep.error("oracle signature fails self-check at %s: %s" % (k, prob))
                for prob in sx[arch].get("self_check", []):
                    rep.diff(k, "self-check", "consistent", prob)
                compare_sig(rep, k, sa[arch], sx[arch])
        fa = dvvv(rep, os.path.join(app_a, rel))
        fx = dvvv(rep, os.path.join(app_x, rel))
        for f in DVVV_FIELDS:
            rep.compare(key, "codesign -dvvv " + f, fa.get(f), fx.get(f))
        if kind == "bundle":
            base = os.path.normpath(os.path.join(app_x, rel))
            seal_root = os.path.dirname(os.path.dirname(cr_x)) if cr_x else base
            nested = {}
            for r2, h in cd_x.items():
                full = os.path.normpath(os.path.join(app_x, r2))
                if full != base and full.startswith(seal_root + "/"):
                    nested[os.path.relpath(full, seal_root)] = h
            sig_names = {os.path.relpath(os.path.realpath(p), os.path.realpath(seal_root))
                         for p in sig_files_x if os.path.realpath(p).startswith(
                             os.path.realpath(seal_root) + "/")}
            compare_code_resources(rep, key, read(cr_a), read(cr_x), nested, seal_root,
                                   sig_names | _symlink_aliases(seal_root, sig_names))
    return rep.finish()


if __name__ == "__main__":
    sys.exit(main())
