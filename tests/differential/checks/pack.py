#!/usr/bin/env python3
"""Packaging differential check: `xcloom pack-ipa` vs Apple's zip of the same .xcarchive.

`xcodebuild -exportArchive` needs a signing identity, which this suite never uses, so the
structural baseline is `ditto -c -k --keepParent` of the archived app under Payload/ (for
macOS apps, of the .app itself), which is how Apple tooling zips bundles. XCLoom is run with
ad-hoc signing (`--signing-identity - --rust-sign --method ad-hoc --no-fallback`) and an empty
profile directory, so no Keychain identity, profile or App Store Connect call is involved.

Compared, independent of entry order: file tree (incl. empty directories), entry type,
POSIX permission bits, symlink representation and target, and content hashes. Bytes that
belong to the signing stage are normalised (see README); everything else must be identical.
It also checks `xcloom verify diff-ipa` against ground truth: a copy whose only change is one
flipped byte (same size) must not be reported as equivalent.

Usage: pack.py <App.xcarchive> --work <dir> --log-dir <dir> [--tag t]
"""
import argparse
import hashlib
import json
import os
import shutil
import stat
import struct
import sys
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import dtk  # noqa: E402
import macho_cs  # noqa: E402

SIGNING_STAGE = ("_CodeSignature/", "embedded.mobileprovision", "embedded.provisionprofile")


def zip_index(path):
    """name -> {type, mode, target|sha256, size}; plus the set of all directories."""
    entries, dirs = {}, set()
    with zipfile.ZipFile(path) as zf:
        for zi in zf.infolist():
            name = zi.filename
            mode = (zi.external_attr >> 16) & 0xFFFF if zi.create_system == 3 else 0
            is_dir = name.endswith("/") or stat.S_ISDIR(mode)
            clean = name.rstrip("/")
            parts = clean.split("/")
            for i in range(1, len(parts)):
                dirs.add("/".join(parts[:i]))
            if is_dir:
                dirs.add(clean)
                entries[clean] = {"type": "dir", "mode": oct(mode & 0o7777) if mode else None,
                                  "explicit": True}
                continue
            data = zf.read(zi)
            if stat.S_ISLNK(mode):
                entries[clean] = {"type": "symlink", "target": data.decode("utf-8", "replace"),
                                  "mode": oct(mode & 0o7777)}
            else:
                entries[clean] = {"type": "file", "mode": oct(mode & 0o7777) if mode else None,
                                  "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
                                  "macho": data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
                                                        b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")}
    return entries, dirs


def stripped_hash(rep, zpath, name, work, side):
    """sha256 of a Mach-O member after `codesign --remove-signature`."""
    out = os.path.join(work, "strip", side, name)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with zipfile.ZipFile(zpath) as zf, open(out, "wb") as fh:
        fh.write(zf.read(name))
    p = dtk.run(["/usr/bin/codesign", "--remove-signature", out], rep)
    if p.returncode != 0 and "not signed" not in p.err:
        return "remove-signature failed: " + p.err.strip()[-120:]
    with open(out, "rb") as fh:
        data = bytearray(fh.read())
    zero_linkedit_vmsize(data)
    return hashlib.sha256(bytes(data)).hexdigest()


def zero_linkedit_vmsize(data):
    """`codesign --remove-signature` leaves __LINKEDIT's vmsize page-rounded to the removed
    signature's size, so it records how large the previous signature was; zero it."""
    for _arch, off, _size in macho_cs.slices(bytes(data)):
        magic = struct.unpack_from("<I", data, off)[0]
        is64 = magic == macho_cs.MH_MAGIC_64
        ncmds = struct.unpack_from("<I", data, off + 16)[0]
        p = off + (32 if is64 else 28)
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", data, p)
            if cmd in (0x19, 0x1) and data[p + 8:p + 24].rstrip(b"\0") == b"__LINKEDIT":
                if cmd == 0x19:
                    data[p + 32:p + 40] = b"\0" * 8
                else:
                    data[p + 28:p + 32] = b"\0" * 4
            if cmdsize == 0:
                break
            p += cmdsize


def mutate_same_size(src, dst, victim):
    """Copy a zip, flipping one byte in `victim` (same size, same metadata)."""
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w") as zout:
        for zi in zin.infolist():
            data = zin.read(zi)
            if zi.filename == victim:
                b = bytearray(data)
                b[len(b) // 2] ^= 0x01
                data = bytes(b)
            zout.writestr(zi, data, compress_type=zi.compress_type)


def diff_ipa(rep, xc, a, b):
    p = dtk.run([xc, "verify", "diff-ipa", "--json", "--no-codesign", a, b], rep)
    try:
        start = p.out.index("{")
        return json.loads(p.out[start:]).get("equivalent"), p
    except ValueError:
        return None, p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("archive")
    ap.add_argument("--work", required=True)
    ap.add_argument("--log-dir", required=True)
    ap.add_argument("--tag", default=None)
    args = ap.parse_args()
    archive = os.path.abspath(args.archive.rstrip("/"))
    rep = dtk.Report("pack", archive, args.log_dir, args.tag or os.path.basename(archive))
    if not dtk.platform_gate(rep):
        return rep.finish()
    xc = dtk.xcloom_bin()
    if not xc:
        rep.error("xcloom binary not found (set XCLOOM_BIN)")
        return rep.finish()
    if not dtk.require_tools(rep, ["/usr/bin/ditto", "/usr/bin/codesign"]):
        return rep.finish()
    apps_dir = os.path.join(archive, "Products", "Applications")
    apps = [a for a in (os.listdir(apps_dir) if os.path.isdir(apps_dir) else []) if a.endswith(".app")]
    if len(apps) != 1:
        rep.error("expected exactly one .app in %s, found %s" % (apps_dir, apps))
        return rep.finish()
    app = os.path.join(apps_dir, apps[0])
    is_mac = os.path.isdir(os.path.join(app, "Contents"))
    work = os.path.abspath(args.work)
    if os.path.exists(work):
        shutil.rmtree(work)
    os.makedirs(work)

    # Apple baseline.
    stage = os.path.join(work, "stage")
    if is_mac:
        dtk.copy_tree(app, os.path.join(stage, apps[0]))
        zip_root = os.path.join(stage, apps[0])
    else:
        dtk.copy_tree(app, os.path.join(stage, "Payload", apps[0]))
        zip_root = os.path.join(stage, "Payload")
    apple_ipa = os.path.join(work, "apple.ipa")
    p = dtk.run(["/usr/bin/ditto", "-c", "-k", "--norsrc", "--noextattr", "--noacl", "--keepParent",
                 zip_root, apple_ipa], rep)
    if p.returncode != 0:
        rep.error("oracle ditto failed: %s" % p.err.strip())
        return rep.finish()

    # XCLoom.
    xc_ipa = os.path.join(work, "xcloom.ipa")
    empty_profiles = os.path.join(work, "no-profiles")
    os.makedirs(empty_profiles)
    p = dtk.run([xc, "pack-ipa", archive, xc_ipa, "--method", "ad-hoc", "--signing-identity", "-",
                 "--rust-sign", "--no-fallback", "--profile-dir", empty_profiles], rep)
    if p.returncode != 0 or not os.path.isfile(xc_ipa):
        rep.diff(apps[0], "xcloom pack-ipa", "ok", "failed: " + (p.err or p.out).strip()[-300:])
        return rep.finish()
    rep.log(p.out.strip())

    ea, da = zip_index(apple_ipa)
    ex, dx = zip_index(xc_ipa)
    rep.normalize("pack-entry-order", "entries are compared by path, not by position in the archive")
    rep.normalize("pack-zip-metadata",
                  "compression method/level, timestamps, extra fields and the presence of explicit "
                  "directory entries are not compared (installd and unzip create parent directories "
                  "implicitly); the full directory set, including empty directories, is compared")
    rep.normalize("pack-signing-stage",
                  "_CodeSignature/*, embedded.mobileprovision and code-signature bytes belong to the "
                  "signing stage (covered by the sign check): their presence/content is not compared "
                  "here, and Mach-O files are compared after `codesign --remove-signature` with "
                  "__LINKEDIT vmsize zeroed (it still reflects the removed signature's size)")

    def signing_stage(name):
        return any(s in name for s in SIGNING_STAGE)

    rep.compare("tree", "directories (explicit + implied)",
                sorted(d for d in da if not signing_stage(d + "/")),
                sorted(d for d in dx if not signing_stage(d + "/")))
    files_a = {k: v for k, v in ea.items() if v["type"] != "dir" and not signing_stage(k)}
    files_x = {k: v for k, v in ex.items() if v["type"] != "dir" and not signing_stage(k)}
    for name in sorted(set(files_a) | set(files_x)):
        a, x = files_a.get(name), files_x.get(name)
        if a is None or x is None:
            rep.diff(name, "presence", "present" if a else "missing", "present" if x else "missing")
            continue
        if not rep.compare(name, "entry type", a["type"], x["type"]):
            continue
        rep.compare(name, "permission bits" + (" (symlink)" if a["type"] == "symlink" else ""),
                    a["mode"], x["mode"])
        if a["type"] == "symlink":
            rep.compare(name, "symlink target", a["target"], x["target"])
            continue
        if a["sha256"] == x["sha256"]:
            continue
        if a["macho"] and x["macho"]:
            ha = stripped_hash(rep, apple_ipa, name, work, "apple")
            hx = stripped_hash(rep, xc_ipa, name, work, "xcloom")
            rep.compare(name, "content (signature removed)", ha, hx)
        else:
            rep.diff(name, "content sha256", a["sha256"][:16] + " (%d B)" % a["size"],
                     x["sha256"][:16] + " (%d B)" % x["size"])
    for name in sorted(set(ea) & set(ex)):
        if ea[name]["type"] == "dir" and ex[name]["type"] == "dir" and ea[name]["mode"] and ex[name]["mode"]:
            rep.compare(name + "/", "directory permission bits", ea[name]["mode"], ex[name]["mode"])

    # Oracle-of-the-oracle: XCLoom's own `verify diff-ipa`.
    same, p = diff_ipa(rep, xc, xc_ipa, xc_ipa)
    rep.compare("diff-ipa identical copies", "verdict", True, same,
                "" if same is not None else "no JSON verdict: " + (p.err or p.out).strip()[-200:])
    victims = sorted(k for k, v in files_x.items()
                     if v["type"] == "file" and v["size"] > 1 and not v["macho"])
    if victims:
        victim = next((v for v in victims if v.endswith(".car")), victims[0])
        mutated = os.path.join(work, "mutated-same-size.ipa")
        mutate_same_size(xc_ipa, mutated, victim)
        same, p = diff_ipa(rep, xc, xc_ipa, mutated)
        rep.compare("diff-ipa same-size mutation of %s" % victim, "verdict", False, same,
                    "ground truth: one byte flipped, size unchanged")
    else:
        rep.note("no non-Mach-O file to mutate; diff-ipa mutation probe skipped")
    return rep.finish()


if __name__ == "__main__":
    sys.exit(main())
