"""Minimal, read-only Mach-O code-signature parser for the signing differential check.

Parses fat/thin Mach-O, LC_CODE_SIGNATURE, the embedded SuperBlob, every CodeDirectory
(primary + alternates), requirements, XML/DER entitlements and the CMS wrapper, and can
recompute code-page and special-slot hashes so each side is verified against its own bytes.
"""
import hashlib
import plistlib
import struct

FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
LC_CODE_SIGNATURE = 0x1D

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_REQUIREMENTS = 0xFADE0C01
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xFADE7172
CSMAGIC_BLOBWRAPPER = 0xFADE0B01

HASH_TYPES = {1: "sha1", 2: "sha256", 3: "sha256_truncated", 4: "sha384"}
CPU_NAMES = {(0x0100000C, 0): "arm64", (0x0100000C, 1): "arm64v8", (0x0100000C, 2): "arm64e",
             (0x01000007, 3): "x86_64", (0x01000007, 8): "x86_64h", (12, 9): "armv7"}

SLOT_NAMES = {1: "info", 2: "requirements", 3: "resources", 4: "application", 5: "entitlements",
              6: "rep_specific", 7: "der_entitlements", 8: "launch_constraint_self",
              9: "launch_constraint_parent", 10: "launch_constraint_responsible",
              11: "library_constraint"}


def _is_thin_macho(data, off):
    if off < 0 or off + 28 > len(data):
        return False
    le = struct.unpack_from("<I", data, off)[0]
    be = struct.unpack_from(">I", data, off)[0]
    return le in (MH_MAGIC, MH_MAGIC_64) or be in (MH_MAGIC, MH_MAGIC_64)


def is_macho(path):
    try:
        with open(path, "rb") as fh:
            head = fh.read(32)
            if len(head) < 28:
                return False
            le = struct.unpack_from("<I", head, 0)[0]
            be = struct.unpack_from(">I", head, 0)[0]
            if le in (MH_MAGIC, MH_MAGIC_64) or be in (MH_MAGIC, MH_MAGIC_64):
                return True
            if be not in (FAT_MAGIC, FAT_MAGIC_64):
                return False
            n = struct.unpack_from(">I", head, 4)[0]
            if n == 0 or n > 64:
                return False
            if be == FAT_MAGIC:
                _, _, o, _s, _a = struct.unpack_from(">iiIII", head, 8)
            else:
                if len(head) < 40:
                    head += fh.read(40 - len(head))
                if len(head) < 40:
                    return False
                _, _, o, _s, _a, _r = struct.unpack_from(">iiQQII", head, 8)
            fh.seek(o)
            slice_head = fh.read(28)
            return _is_thin_macho(slice_head, 0)
    except OSError:
        return False


def slices(data):
    """Yield (arch, offset, size) for each Mach-O architecture slice.

    Universal FAT archives wrapping BSD `ar` static libraries (`!<arch>\\n`) or other non-Mach-O
    payloads yield no slices rather than failing with `struct.error`.
    """
    if len(data) < 28:
        return
    be = struct.unpack_from(">I", data, 0)[0]
    if be in (FAT_MAGIC, FAT_MAGIC_64):
        n = struct.unpack_from(">I", data, 4)[0]
        entry = 20 if be == FAT_MAGIC else 32
        if n == 0 or n > 64 or 8 + n * entry > len(data):
            return
        off = 8
        for _ in range(n):
            if be == FAT_MAGIC:
                cpu, sub, o, s, _a = struct.unpack_from(">iiIII", data, off)
                off += 20
            else:
                cpu, sub, o, s, _a, _r = struct.unpack_from(">iiQQII", data, off)
                off += 32
            if o + s <= len(data) and _is_thin_macho(data, o):
                yield CPU_NAMES.get((cpu & 0xFFFFFFFF, sub & 0xFF), "cpu%x/%x" % (cpu & 0xFFFFFFFF, sub & 0xFF)), o, s
    elif _is_thin_macho(data, 0):
        cpu, sub = struct.unpack_from("<ii", data, 4)
        yield CPU_NAMES.get((cpu & 0xFFFFFFFF, sub & 0xFF), "cpu%x/%x" % (cpu & 0xFFFFFFFF, sub & 0xFF)), 0, len(data)


def _code_signature_lc(data, base):
    if not _is_thin_macho(data, base):
        return None
    magic = struct.unpack_from("<I", data, base)[0]
    hdr = 32 if magic == MH_MAGIC_64 else 28
    ncmds, _sizeofcmds = struct.unpack_from("<II", data, base + 16)
    off = base + hdr
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == LC_CODE_SIGNATURE and off + 16 <= len(data):
            dataoff, datasize = struct.unpack_from("<II", data, off + 8)
            return dataoff, datasize
        if cmdsize == 0:
            break
        off += cmdsize
    return None


def _cstr(buf, off):
    end = buf.index(b"\0", off)
    return buf[off:end].decode("utf-8", "replace")


def parse_code_directory(blob):
    (magic, length, version, flags, hash_off, ident_off, n_special, n_code, code_limit, hash_size,
     hash_type, platform, page_size, _spare2) = struct.unpack_from(">IIIIIIIIIBBBBI", blob, 0)
    cd = {
        "version": "0x%x" % version,
        "flags": "0x%x" % flags,
        "n_special_slots": n_special,
        "n_code_slots": n_code,
        "code_limit": code_limit,
        "hash_size": hash_size,
        "hash_type": HASH_TYPES.get(hash_type, str(hash_type)),
        "platform": platform,
        "page_size": (1 << page_size) if page_size else 0,
        "identifier": _cstr(blob, ident_off),
        "team_id": None,
        "exec_seg_base": None,
        "exec_seg_limit": None,
        "exec_seg_flags": None,
        "runtime": None,
    }
    p = 44
    if version >= 0x20100:
        p += 4  # scatterOffset
    if version >= 0x20200:
        team_off = struct.unpack_from(">I", blob, p)[0]
        p += 4
        cd["team_id"] = _cstr(blob, team_off) if team_off else None
    if version >= 0x20300:
        _spare3, code_limit64 = struct.unpack_from(">IQ", blob, p)
        p += 12
        if code_limit64:
            cd["code_limit"] = code_limit64
    if version >= 0x20400:
        base, limit, eflags = struct.unpack_from(">QQQ", blob, p)
        p += 24
        cd["exec_seg_base"], cd["exec_seg_limit"], cd["exec_seg_flags"] = base, limit, "0x%x" % eflags
    if version >= 0x20500:
        runtime, _pre = struct.unpack_from(">II", blob, p)
        cd["runtime"] = "0x%x" % runtime
    special = {}
    for i in range(1, n_special + 1):
        h = blob[hash_off - i * hash_size: hash_off - (i - 1) * hash_size]
        special[i] = h.hex()
    cd["special_slots"] = special
    cd["code_hashes"] = [blob[hash_off + i * hash_size: hash_off + (i + 1) * hash_size].hex()
                         for i in range(n_code)]
    algo = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha256_truncated": hashlib.sha256,
            "sha384": hashlib.sha384}.get(cd["hash_type"], hashlib.sha256)
    cd["cdhash"] = algo(blob[:length]).hexdigest()[:40]
    cd["_algo"] = algo
    return cd


def parse_signature(data, off, size):
    """Parse the SuperBlob at [off, off+size)."""
    sb = data[off:off + size]
    magic, length, count = struct.unpack_from(">III", sb, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        return {"error": "bad SuperBlob magic 0x%x" % magic}
    out = {"blob_types": [], "code_directories": [], "requirements": None, "entitlements_xml": None,
           "entitlements_der": None, "cms": None, "superblob_length": length}
    for i in range(count):
        btype, boff = struct.unpack_from(">II", sb, 12 + 8 * i)
        bmagic, blen = struct.unpack_from(">II", sb, boff)
        blob = sb[boff:boff + blen]
        out["blob_types"].append("0x%x" % btype)
        if bmagic == CSMAGIC_CODEDIRECTORY:
            cd = parse_code_directory(blob)
            cd["slot"] = "0x%x" % btype
            out["code_directories"].append(cd)
        elif bmagic == CSMAGIC_REQUIREMENTS:
            out["requirements"] = blob.hex()
            out["_requirements_raw"] = blob
        elif bmagic == CSMAGIC_EMBEDDED_ENTITLEMENTS:
            out["entitlements_xml"] = blob[8:]
            out["_entitlements_xml_blob"] = blob
        elif bmagic == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS:
            out["entitlements_der"] = blob[8:].hex()
            out["_entitlements_der_blob"] = blob
        elif bmagic == CSMAGIC_BLOBWRAPPER:
            out["cms"] = {"length": blen, "empty": blen <= 8}
    return out


def inspect(path, info_plist=None, code_resources=None):
    """Return {arch: signature-dict} for a Mach-O file, with self-verification results."""
    with open(path, "rb") as fh:
        data = fh.read()
    res = {}
    for arch, off, size in slices(data):
        lc = _code_signature_lc(data, off)
        if lc is None:
            res[arch] = {"signed": False}
            continue
        dataoff, datasize = lc
        sig = parse_signature(data, off + dataoff, datasize)
        sig["signed"] = True
        sig["lc_datasize"] = datasize
        sig["lc_dataoff"] = dataoff
        sig["self_check"] = self_check(data[off:off + size], sig, info_plist, code_resources)
        res[arch] = sig
    return res


def inspect_detached(sig_dir, code_bytes, info_plist=None, code_resources=None):
    """Return {'generic': signature-dict} for a detached `_CodeSignature/` bundle signature."""
    import os
    cd_path = os.path.join(sig_dir, "CodeDirectory")
    if not os.path.isfile(cd_path):
        return {"generic": {"signed": False}}
    with open(cd_path, "rb") as fh:
        cd_blob = fh.read()
    if len(cd_blob) < 44:
        return {"generic": {"signed": True, "error": "truncated detached CodeDirectory (%d bytes)" % len(cd_blob)}}
    cd_magic = struct.unpack_from(">I", cd_blob, 0)[0]
    if cd_magic != CSMAGIC_CODEDIRECTORY:
        return {"generic": {"signed": True, "error": "bad detached CodeDirectory magic 0x%x" % cd_magic}}
    try:
        cd = parse_code_directory(cd_blob)
    except (struct.error, ValueError) as exc:
        return {"generic": {"signed": True, "error": "malformed detached CodeDirectory: %s" % exc}}
    cd["slot"] = "0x0"
    out = {
        "signed": True,
        "blob_types": ["0x0"],
        "code_directories": [cd],
        "requirements": None,
        "entitlements_xml": None,
        "entitlements_der": None,
        "cms": None,
    }
    req_path = os.path.join(sig_dir, "CodeRequirements")
    if os.path.isfile(req_path):
        with open(req_path, "rb") as fh:
            req_blob = fh.read()
        out["blob_types"].append("0x2")
        out["requirements"] = req_blob.hex()
        out["_requirements_raw"] = req_blob
    sig_path = os.path.join(sig_dir, "CodeSignature")
    if os.path.isfile(sig_path):
        with open(sig_path, "rb") as fh:
            cms_raw = fh.read()
        out["blob_types"].append("0x10000")
        out["cms"] = {"length": len(cms_raw), "empty": len(cms_raw) == 0}
    out["self_check"] = self_check(code_bytes or b"", out, info_plist, code_resources)
    return {"generic": out}


def self_check(slice_bytes, sig, info_plist, code_resources):
    """Verify page hashes and special slots against the slice's own bytes / bundle files."""
    problems = []
    for cd in sig.get("code_directories", []):
        algo, hs = cd["_algo"], cd["hash_size"]
        limit = cd["code_limit"]
        ps = cd["page_size"] or max(limit, 1)
        for i, h in enumerate(cd["code_hashes"]):
            page = slice_bytes[i * ps: min((i + 1) * ps, limit)]
            if algo(page).digest()[:hs].hex() != h:
                problems.append("%s cd %s: code page %d hash mismatch" % (cd["hash_type"], cd["slot"], i))
                break
        expect_pages = (limit + ps - 1) // ps if limit > 0 else 0
        if expect_pages != cd["n_code_slots"]:
            problems.append("%s cd: nCodeSlots %d != ceil(codeLimit/pageSize) %d" % (
                cd["hash_type"], cd["n_code_slots"], expect_pages))
        sp = cd["special_slots"]

        def chk(slot, content, what):
            if slot > cd["n_special_slots"]:
                if content is not None:
                    problems.append("%s cd: no special slot %d for %s" % (cd["hash_type"], slot, what))
                return
            want = algo(content).digest()[:hs].hex() if content is not None else "00" * hs
            if sp.get(slot) != want:
                problems.append("%s cd: special slot %d (%s) does not match content" % (
                    cd["hash_type"], slot, what))
        if info_plist is not None:
            chk(1, info_plist, "Info.plist")
        chk(2, sig.get("_requirements_raw"), "requirements")
        if code_resources is not None:
            chk(3, code_resources, "CodeResources")
        chk(5, sig.get("_entitlements_xml_blob"), "entitlements XML")
        chk(7, sig.get("_entitlements_der_blob"), "entitlements DER")
    return problems


def entitlements_dict(sig):
    raw = sig.get("entitlements_xml")
    if not raw:
        return None
    try:
        return plistlib.loads(raw)
    except Exception as e:  # noqa: BLE001 - report the parse error as a value
        return {"<unparseable>": str(e)}
