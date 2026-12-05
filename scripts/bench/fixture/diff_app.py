"""Byte-level differential of two built .app bundles.

usage: diff_app.py <app1> <app2> [--resigned] <root1>=<root2> [<root1>=<root2> ...]

Known, harmless differences are normalized before comparing:
* every occurrence of each root pair (worktree / DerivedData / cache roots of the two builds,
  chosen with equal lengths by the caller) is replaced by the same placeholder;
* Mach-O LC_UUID payloads are zeroed (ld derives them from the whole output, including the
  debug-map paths above);
* Mach-O LC_CODE_SIGNATURE blobs are zeroed (ad-hoc linker signatures hash the content).

Anything else that differs is reported and makes the exit status 1. The report also lists which
files embed which roots (DerivedData paths in the debug map of Debug builds are expected).
"""
import os
import struct
import sys

LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE


# --resigned: one side was signed again by another signer (products cloned from another worktree
# are re-signed ad hoc after their run paths are rewritten). The signature blob then has another
# size, so the blob is cut off and the three fields that record its size are zeroed. Everything
# before the signature is still compared byte for byte.
RESIGNED = False
LC_SEGMENT_64 = 0x19


def normalize_macho(b, base=0):
    """Normalize one slice in place; returns the offset to cut the file at (thin files only)."""
    if len(b) < base + 32:
        return None
    magic = struct.unpack_from("<I", b, base)[0]
    if magic != MH_MAGIC_64:
        return None
    ncmds = struct.unpack_from("<I", b, base + 16)[0]
    off = base + 32
    cut = None
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", b, off)
        if cmd == LC_UUID:
            b[off + 8:off + 24] = bytes(16)
        elif cmd == LC_CODE_SIGNATURE:
            dataoff, datasize = struct.unpack_from("<II", b, off + 8)
            b[base + dataoff:base + dataoff + datasize] = bytes(datasize)
            if RESIGNED and base == 0:
                b[off + 8:off + 16] = bytes(8)
                cut = dataoff
        elif cmd == LC_SEGMENT_64 and RESIGNED and base == 0 and bytes(b[off + 8:off + 24]).rstrip(b"\0") == b"__LINKEDIT":
            b[off + 32:off + 40] = bytes(8)  # vmsize
            b[off + 48:off + 56] = bytes(8)  # filesize
        off += size
    return cut


def normalize(data, roots):
    b = bytearray(data)
    found = []
    for i, (r, placeholder) in enumerate(roots):
        rb = r.encode()
        n = b.count(rb)
        if n:
            found.append((i, n))
            b = bytearray(bytes(b).replace(rb, placeholder))
    if len(b) >= 4 and struct.unpack_from(">I", b, 0)[0] == FAT_MAGIC:
        nfat = struct.unpack_from(">I", b, 4)[0]
        for k in range(nfat):
            off = struct.unpack_from(">I", b, 8 + 20 * k + 8)[0]
            normalize_macho(b, off)
    else:
        cut = normalize_macho(b)
        if cut is not None:
            del b[cut:]
    return bytes(b), found


def canonical(rel, data):
    """Order-insensitive form of a file Xcode writes nondeterministically, plus the method used."""
    if rel.endswith(".lzfse"):
        # LZFSE-compressed FlatBuffers (App Intents NLU data): offsets move with the
        # nondeterministic ordering, so there is no canonical form; the caller verifies the
        # inputs of the producing task (.swiftconstvalues) instead.
        return None, "not canonicalizable (FlatBuffers); inputs compared separately"
    try:
        import json

        def canon(x):
            if isinstance(x, dict):
                return {k: canon(v) for k, v in sorted(x.items())}
            if isinstance(x, list):
                return sorted((canon(v) for v in x), key=lambda v: json.dumps(v, sort_keys=True))
            return x

        return json.dumps(canon(json.loads(data)), sort_keys=True), "JSON, order-insensitive"
    except ValueError:
        pass
    try:
        return sorted(data.decode().splitlines()), "text lines, order-insensitive"
    except UnicodeDecodeError:
        return data, "bytes"


def walk(root):
    out = {}
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(d, f)
            out[os.path.relpath(p, root)] = p
    return out


def main():
    args = sys.argv[1:]
    write_diffs = known_nondet = None
    if "--write-diffs" in args:
        i = args.index("--write-diffs")
        write_diffs = args[i + 1]
        del args[i:i + 2]
    if "--nondeterministic" in args:
        i = args.index("--nondeterministic")
        known_nondet = set(open(args[i + 1]).read().split("\n")) - {""}
        del args[i:i + 2]
    if "--resigned" in args:
        global RESIGNED
        RESIGNED = True
        args.remove("--resigned")
    globs = []
    while "--nondeterministic-glob" in args:
        i = args.index("--nondeterministic-glob")
        globs.append(args[i + 1])
        del args[i:i + 2]
    app1, app2 = args[0], args[1]
    pairs = [a.split("=", 1) for a in args[2:]]
    # Every spelling of each root (macOS /tmp and /var are symlinks into /private), longest first
    # so nested roots (DerivedData inside the cache root) are replaced before their parents.
    expanded = []
    for r1, r2 in pairs:
        expanded.append((r1, r2))
        if r1.startswith("/private/") and r2.startswith("/private/"):
            expanded.append((r1[len("/private"):], r2[len("/private"):]))
    pairs = sorted(set(expanded), key=lambda p: -len(p[0]))
    roots1, roots2 = [], []
    for i, (r1, r2) in enumerate(pairs):
        if len(r1) != len(r2):
            print("root pair %d has different lengths; choose equal-length paths" % i)
            return 2
        ph = ("{ROOT%d}" % i).encode().ljust(len(r1), b"_")
        roots1.append((r1, ph))
        roots2.append((r2, ph))
    f1, f2 = walk(app1), walk(app2)
    only1 = sorted(set(f1) - set(f2))
    only2 = sorted(set(f2) - set(f1))
    diffs, embeds, same, total_bytes = [], {}, 0, 0
    for rel in sorted(set(f1) & set(f2)):
        if os.path.islink(f1[rel]) or os.path.islink(f2[rel]):
            if os.readlink(f1[rel]) != os.readlink(f2[rel]):
                diffs.append((rel, "symlink target"))
            continue
        a, fa = normalize(open(f1[rel], "rb").read(), roots1)
        b, fb = normalize(open(f2[rel], "rb").read(), roots2)
        total_bytes += len(a)
        if fa or fb:
            embeds[rel] = (fa, fb)
        if a == b:
            same += 1
        else:
            first = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), min(len(a), len(b)))
            diffs.append((rel, "differs at byte %d (sizes %d / %d)" % (first, len(a), len(b))))
    print("files compared: %d (%d bytes), identical after normalization: %d" % (same + len(diffs), total_bytes, same))
    for rel, (fa, fb) in sorted(embeds.items()):
        desc = ", ".join("%s x%d" % (pairs[i][0], n) for i, n in fa)
        print("  embeds build roots: %-60s %s" % (rel, desc))
    for rel in only1:
        print("  only in first:  " + rel)
    for rel in only2:
        print("  only in second: " + rel)
    if write_diffs:
        open(write_diffs, "w").write("\n".join(rel for rel, _ in diffs) + "\n")
    import fnmatch
    real = []
    for rel, why in diffs:
        observed = known_nondet is not None and rel in known_nondet
        declared = any(fnmatch.fnmatch(rel, g) for g in globs)
        if observed or declared:
            a, method = canonical(rel, open(f1[rel], "rb").read())
            b, _ = canonical(rel, open(f2[rel], "rb").read())
            verdict = "excluded" if a is None else ("equal" if a == b else "STILL DIFFERENT")
            src = "differs between two cold builds too" if observed else "output of an uncached, nondeterministic Xcode task"
            print("  nondeterministic (%s): %s -> %s, %s" % (src, rel, verdict, method))
            if a is not None and a != b:
                real.append((rel, why))
        else:
            real.append((rel, why))
    for rel, why in real:
        print("  DIFF %s: %s" % (rel, why))
    ok = not real and not only1 and not only2
    print("RESULT: %s" % ("identical (modulo LC_UUID, code signature, build-root paths)" if ok else "DIFFERENT"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
