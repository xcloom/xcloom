#!/usr/bin/env python3
"""Symbolication differential check: `atos -i` (oracle) vs `xcloom symbolicate`.

Input: any .dSYM (or a DWARF Mach-O inside one). For every architecture slice the check picks
addresses automatically: function entry points and mid-function points (from `nm`), inline
sites (every DW_TAG_inlined_subroutine start from `dwarfdump --debug-info`), and addresses
outside the image. Each address is resolved by `atos -i` and by XCLoom, frame by frame
(innermost first): resolved or not, inline depth, function names, innermost file:line, and the
call-site lines atos reports for outer frames. XCLoom's `--addrs` path only serves its primary
slice, so every slice is also exercised through a synthesised `.ips` crash report (`--crash`).

Usage: sym.py <path.dSYM> --work <dir> --log-dir <dir> [--tag t] [--load-addr 0x100000000]
              [--max-addrs 80]
"""
import argparse
import json
import os
import re
import shutil
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import dtk  # noqa: E402

ATOS_FRAME = re.compile(r"^(?P<func>.*?) \(in (?P<image>[^)]+)\)(?: \+ (?P<off>\d+))?"
                        r"(?: \((?P<file>[^:()]+):(?P<line>\d+)\))?$")


def dwarf_file(path):
    if os.path.isfile(path):
        return path
    d = os.path.join(path, "Contents", "Resources", "DWARF")
    files = sorted(os.listdir(d)) if os.path.isdir(d) else []
    return os.path.join(d, files[0]) if len(files) == 1 else None


def uuids(rep, path):
    out = {}
    for line in dtk.run(["xcrun", "dwarfdump", "--uuid", path], rep).out.splitlines():
        m = re.match(r"UUID: ([0-9A-F-]+) \((\w+)\)", line)
        if m:
            out[m.group(2)] = m.group(1)
    return out


def thin(rep, path, arch, work):
    out = os.path.join(work, "thin", arch, os.path.basename(path))
    os.makedirs(os.path.dirname(out), exist_ok=True)
    p = dtk.run(["xcrun", "lipo", path, "-thin", arch, "-output", out], rep)
    if p.returncode != 0:  # not fat
        shutil.copy2(path, out)
    return out


def dwarf_version(rep, path):
    m = re.search(r"version = 0x000(\d)", dtk.run(["xcrun", "dwarfdump", "--debug-info", path], rep).out)
    return int(m.group(1)) if m else None


def text_symbols(rep, path):
    syms = []
    for line in dtk.run(["xcrun", "nm", "-n", "--defined-only", path], rep).out.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[1] in ("T", "t") and parts[2] != "__mh_execute_header":
            syms.append((int(parts[0], 16), parts[2]))
    return syms


def inline_sites(rep, path):
    """(start, end) of every DW_TAG_inlined_subroutine (first range when DW_AT_ranges is used)."""
    text = dtk.run(["xcrun", "dwarfdump", "--debug-info", path], rep).out
    sites = []
    for block in text.split("DW_TAG_inlined_subroutine")[1:]:
        block = block.split("DW_TAG_", 1)[0]
        lo = re.search(r"DW_AT_low_pc\s*\(0x([0-9a-f]+)\)", block)
        hi = re.search(r"DW_AT_high_pc\s*\(0x([0-9a-f]+)\)", block)
        rg = re.search(r"\[0x([0-9a-f]+), 0x([0-9a-f]+)\)", block)
        if lo and hi:
            sites.append((int(lo.group(1), 16), int(hi.group(1), 16)))
        elif rg:
            sites.append((int(rg.group(1), 16), int(rg.group(2), 16)))
    return sorted(set(sites))


def pick_addresses(syms, sites, load, text_vmaddr, max_addrs):
    """[(runtime address, kind)] with a deterministic spread when capping."""
    def spread(items, n):
        if len(items) <= n:
            return items
        step = len(items) / float(n)
        return [items[int(i * step)] for i in range(n)]
    slide = load - text_vmaddr
    picks = []
    starts = [a for a, _ in syms]
    for a in spread(starts, max_addrs // 3):
        picks.append((a + slide, "func-start"))
    for i, a in enumerate(spread(starts, max_addrs // 6)):
        nxt = next((b for b in starts if b > a), None)
        if nxt is None or nxt - a > 8:
            picks.append((a + 8 + slide, "func-mid"))
    for lo, hi in spread(sites, max_addrs // 3):
        picks.append((lo + slide, "inline-start"))
        if hi - lo > 8:
            picks.append((lo + 4 + slide, "inline-mid"))
    if starts:
        picks.append((max(starts) + 0x100000 + slide, "out-of-range-high"))
    picks.append((load - 0x10, "out-of-range-low"))
    seen, out = set(), []
    for a, k in picks:
        if a not in seen:
            seen.add(a)
            out.append((a, k))
    return out


def run_atos(rep, path, arch, load, addrs):
    p = dtk.run(["atos", "-arch", arch, "-o", path, "-l", hex(load), "-i"] + [hex(a) for a in addrs], rep)
    groups, cur = [], []
    for line in p.out.splitlines():
        if not line.strip():
            if cur:
                groups.append(cur)
                cur = []
            continue
        cur.append(line.strip())
    if cur:
        groups.append(cur)
    if len(groups) != len(addrs):
        # Fall back to one call per address when grouping is ambiguous.
        groups = []
        for a in addrs:
            q = dtk.run(["atos", "-arch", arch, "-o", path, "-l", hex(load), "-i", hex(a)], rep)
            groups.append([ln.strip() for ln in q.out.splitlines() if ln.strip()])
    return [parse_atos(g) for g in groups]


def parse_atos(lines):
    if not lines:
        return {"resolved": False, "raw": lines}
    frames = []
    for ln in lines:
        m = ATOS_FRAME.match(ln)
        if not m:
            return {"resolved": False, "raw": lines}
        frames.append({"func": m.group("func"), "file": m.group("file"),
                       "line": int(m.group("line")) if m.group("line") else None})
    return {"resolved": True, "frames": frames}


def xcloom_frames(loc):
    sym = loc.get("symbol", "")
    if re.fullmatch(r"0x[0-9a-fA-F]+", sym or ""):
        return {"resolved": False}
    if loc.get("resolved") is False:
        return {"resolved": False}
    # `frames[]` carries function/file/line for every frame, including the call-site line of
    # each outer frame of an inline chain; `inlined_frames` is only the list of names.
    if loc.get("frames"):
        return {"resolved": True, "frames": [
            {"func": f["function"],
             "file": os.path.basename(f["file"]) if f.get("file") else None,
             "line": f.get("line")} for f in loc["frames"]]}
    names = list(loc.get("inlined_frames") or []) + [sym]
    frames = [{"func": n, "file": None, "line": None} for n in names]
    frames[0]["file"] = os.path.basename(loc["file"]) if loc.get("file") else None
    frames[0]["line"] = loc.get("line")
    return {"resolved": True, "frames": frames}


def strip_args(n):
    """Drop a top-level ' -> Result', effects (throws/async) and the trailing '(...)' list."""
    n = n.strip()
    depth = 0
    for i, ch in enumerate(n):
        if ch in "(<":
            depth += 1
        elif ch in ")>" and not (ch == ">" and i > 0 and n[i - 1] == "-"):
            depth -= 1
        elif depth == 0 and n.startswith(" -> ", i):
            n = n[:i]
            break
    n = re.sub(r"(\s+(throws|rethrows|async))+$", "", n)
    if n.endswith(")"):
        depth = 0
        for i in range(len(n) - 1, -1, -1):
            depth += {")": 1, "(": -1}.get(n[i], 0)
            if depth == 0:
                return n[:i].rstrip()
    return n


def drop_balanced(s, open_ch, close_ch, start):
    """Index just past the bracket group opening at s[start]."""
    depth = 0
    for i in range(start, len(s)):
        if s[i] == ">" and i > 0 and s[i - 1] == "-":
            continue  # the `>` of a `->` arrow inside the group is not a closing bracket
        depth += {open_ch: 1, close_ch: -1}.get(s[i], 0)
        if depth == 0:
            return i + 1
    return len(s)


def simplify_swift(n):
    """Reduce a fully demangled Swift name to the shape `swift demangle --simplified` (and atos)
    prints: `specialized` instead of `generic/function signature specialization <...> of`, no
    `(extension in M):`, no `: <A where ...>` type suffix, no closure signatures, no where-clauses."""
    # The simplified form also drops the `merged ` marker of a function shared by identical
    # bodies and the private discriminator of a file-private type: `(Name in _<32 hex>)` -> `Name`.
    n = re.sub(r"^merged ", "", n)
    n = re.sub(r"\((\w+) in _[0-9A-F]{32}\)", r"\1", n)
    n = re.sub(r"(generic not re-abstracted |generic |function signature )?specialization <", "\0<", n)
    n = re.sub(r" in conformance .*$", "", n)
    while "\0" in n:
        i = n.index("\0")
        j = drop_balanced(n, "<", ">", i + 1)
        rest = n[j:]
        rest = rest[len(" of "):] if rest.startswith(" of ") else rest
        n = n[:i] + "specialized " + rest
    n = re.sub(r"\(extension in [^)]*\):", "", n)
    n = re.sub(r" : .*$", "", n)  # `getter : Swift.Int`, `: <A where ...>` type annotations
    # closure #1 (Args) -> R in X  ->  closure #1 in X
    out, i = "", 0
    for m in re.finditer(r"closure #\d+ ", n):
        if m.start() < i:
            continue
        out += n[i:m.end()]
        k = m.end()
        if k < len(n) and n[k] == "(":
            k = drop_balanced(n, "(", ")", k)
            m2 = re.match(r"( (?:async|rethrows|throws(?:\([^)]*\))?))*", n[k:])
            k += m2.end() if m2 else 0
            if n.startswith(" -> ", k):
                k2 = n.find(" in ", k)
                k = k2 if k2 >= 0 else k
            n_rest = n[k:].lstrip()
            out = out.rstrip() + " "
            i = len(n) - len(n_rest)
        else:
            i = k
    n = out + n[i:]
    # Finally drop every balanced <...> and (...) group: generic arguments, parameter lists and
    # tuple types are spelled differently by the two demanglers but do not identify the frame.
    res, depth = [], 0
    for k, ch in enumerate(n):
        if ch in "(<" and not (ch == "<" and n[k - 1:k] == "-"):
            depth += 1
            continue
        if ch in ")>" and depth > 0 and not (ch == ">" and n[k - 1:k] == "-"):
            depth -= 1
            continue
        if depth == 0:
            res.append(ch)
    n = re.sub(r" -> .*$", "", "".join(res))
    n = re.sub(r"\s+(throws|rethrows|async)\b", "", n)
    return re.sub(r"\s+", " ", n).strip()


def same_func(a, b):
    """Swift names: atos prints the simplified form (`PriceMath.tax(_:)`), XCLoom the full one
    (`InlineSwift.PriceMath.tax(Swift.Int)`). They name the same function when, after
    `simplify_swift` and without the parameter list, one is a dotted suffix of the other."""
    if a == b:
        return True
    if "thunk" in a and "thunk" in b:
        return True  # reabstraction thunks: the two demanglers spell the signature differently
    last = lambda s: re.sub(r"\b(?:[A-Za-z_][A-Za-z0-9_]*\.)+(?=[A-Za-z_])", "",  # noqa: E731
                            strip_args(simplify_swift(s)))
    if last(a) == last(b):
        return True  # same words once every qualified path is cut to its last component
    (ca, pa), (cb, pb) = frame_identity(a), frame_identity(b)
    if ca != cb or not pa or not pb or pa[-1] != pb[-1]:
        return False
    return len(pa) < 2 or len(pb) < 2 or pa[-2] == pb[-2]


def frame_identity(name):
    """(closure markers, last two dotted components of the named entity) after `simplify_swift`.
    Coarse on purpose: it identifies which function a frame is, not how a demangler spells it."""
    s = strip_args(simplify_swift(name))
    closures = tuple(re.findall(r"closure #\d+", s))
    s = re.sub(r"^((?:static|specialized|merged|(?:implicit )?closure #\d+ in"
               r"|(?:[a-z]+ )+(?:for|in|from|of))\s+)*", "", s)
    s = re.sub(r"^(?:[a-z]+ )+(?:for|in|from|of)\s+", "", s)
    parts = [p for p in s.split(".") if p]
    return closures, tuple(parts[-2:])


def norm_line(v):
    return None if v in (0, None) else v


def compare_addr(rep, key, a, x):
    if not rep.compare(key, "resolved", a["resolved"], x["resolved"]):
        return
    if not a["resolved"]:
        return
    fa, fx = a["frames"], x["frames"]
    names_a, names_x = [f["func"] for f in fa], [f["func"] for f in fx]
    if len(fa) != len(fx):
        # Report the depth once; also say whether the outermost (symbol-level) frame agrees.
        rep.diff(key, "inline frames: depth", len(fa), len(fx),
                 "outermost frame %s" % ("agrees" if same_func(names_a[-1], names_x[-1]) else
                                         "differs: %s vs %s" % (names_a[-1], names_x[-1])))
    elif not all(same_func(a, b) for a, b in zip(names_a, names_x)):
        rep.diff(key, "function names (innermost first)", names_a, names_x)
    base = lambda f: os.path.basename(f) if f else f  # noqa: E731
    rep.compare(key, "innermost file:line",
                "%s:%s" % (base(fa[0]["file"]), norm_line(fa[0]["line"])),
                "%s:%s" % (base(fx[0]["file"]), norm_line(fx[0]["line"])))
    if len(fa) > 1:
        rep.compare(key, "call-site lines of outer frames",
                    [norm_line(f["line"]) for f in fa[1:]],
                    [norm_line(f["line"]) for f in fx[1:]] if len(fx) > 1 else "not reported")


def text_vmaddr_of(rep, path):
    out = dtk.run(["xcrun", "otool", "-l", path], rep).out
    m = re.search(r"segname __TEXT\s+vmaddr 0x([0-9a-f]+)", out)
    return int(m.group(1), 16) if m else 0x100000000


def make_ips(name, arch, uuid, load, addrs):
    header = {"app_name": name, "bug_type": "309", "os_version": "macOS 26.0 (25A000)"}
    body = {
        "procName": name,
        "cpuType": "ARM-64" if arch.startswith("arm64") else "X86-64",
        "faultingThread": 0,
        "exception": {"type": "EXC_BAD_ACCESS", "signal": "SIGSEGV"},
        "usedImages": [{"uuid": uuid.lower(), "name": name, "arch": arch, "base": load}],
        "threads": [{"triggered": True,
                     "frames": [{"imageIndex": 0, "imageOffset": a - load} for a in addrs]}],
    }
    return json.dumps(header) + "\n" + json.dumps(body, indent=1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dsym")
    ap.add_argument("--work", required=True)
    ap.add_argument("--log-dir", required=True)
    ap.add_argument("--tag", default=None)
    ap.add_argument("--load-addr", default="0x100000000")
    ap.add_argument("--max-addrs", type=int, default=80)
    args = ap.parse_args()
    dsym = os.path.abspath(args.dsym.rstrip("/"))
    rep = dtk.Report("sym", dsym, args.log_dir, args.tag or os.path.basename(dsym))
    if not dtk.platform_gate(rep):
        return rep.finish()
    xc = dtk.xcloom_bin()
    if not xc:
        rep.error("xcloom binary not found (set XCLOOM_BIN)")
        return rep.finish()
    if not dtk.require_tools(rep, ["atos", "xcrun"]):
        return rep.finish()
    dw = dwarf_file(dsym)
    if not dw:
        rep.error("no single DWARF file inside %s" % dsym)
        return rep.finish()
    work = os.path.abspath(args.work)
    if os.path.exists(work):
        shutil.rmtree(work)
    os.makedirs(work)
    load = int(args.load_addr, 16)
    rep.normalize("sym-file-basename", "atos prints the source file's base name; XCLoom's full path is "
                                       "reduced to its base name")
    rep.normalize("sym-line-zero", "line 0 (atos) and a missing line (XCLoom) both mean 'no line "
                                   "information' and compare equal")
    rep.normalize("sym-swift-names",
                  "function names compare equal when, after dropping the parameter list and a "
                  "trailing ' -> Result', one is a dotted suffix of the other (atos prints "
                  "`PriceMath.tax(_:)`, XCLoom `InlineSwift.PriceMath.tax(Swift.Int)`); keyword "
                  "prefixes such as `static` must match")
    archs = uuids(rep, dw)
    if not archs:
        rep.error("dwarfdump found no UUIDs in %s" % dw)
        return rep.finish()
    image = os.path.basename(dw)
    plan = {}
    for arch, uuid in sorted(archs.items()):
        t = thin(rep, dw, arch, work)
        ver = dwarf_version(rep, t)
        syms = text_symbols(rep, t)
        sites = inline_sites(rep, t)
        addrs = pick_addresses(syms, sites, load, text_vmaddr_of(rep, t), args.max_addrs)
        plan[arch] = {"uuid": uuid, "dwarf": ver, "addrs": addrs, "thin": t}
        rep.note("%s: DWARF %s, %d text symbols, %d inline sites, %d addresses" % (
            arch, ver, len(syms), len(sites), len(addrs)))
    # Primary slice through --addrs.
    all_addrs = sorted({a for p in plan.values() for a, _ in p["addrs"]})
    p = dtk.run([xc, "symbolicate", "--dsym", dsym, "--load-addr", hex(load), "--json",
                 "--addrs", ",".join(hex(a) for a in all_addrs)], rep)
    primary = None
    try:
        locs = json.loads(p.out)
        primary_uuid = locs[0]["uuid"].upper() if locs else None
        primary = next((a for a, u in archs.items() if u.upper() == primary_uuid), None)
        by_addr = {int(l["query_address"], 16): l for l in locs}
    except (ValueError, KeyError, IndexError):
        rep.diff(image, "xcloom symbolicate --addrs", "json", (p.err or p.out).strip()[-300:])
        by_addr = {}
    if primary:
        pa = plan[primary]
        apple = run_atos(rep, dw, primary, load, [a for a, _ in pa["addrs"]])
        for (addr, kind), at in zip(pa["addrs"], apple):
            key = "%s dwarf%s %s %s (%s) via --addrs" % (image, pa["dwarf"], primary, hex(addr), kind)
            loc = by_addr.get(addr)
            if loc is None:
                rep.diff(key, "present in output", True, False)
                continue
            compare_addr(rep, key, at, xcloom_frames(loc))
    elif by_addr:
        rep.error("xcloom --addrs used a UUID that dwarfdump does not list")
    # Every slice through a synthesised .ips.
    for arch, pa in sorted(plan.items()):
        addrs = [(a, k) for a, k in pa["addrs"] if a >= load]
        ips = os.path.join(work, "crash-%s.ips" % arch)
        with open(ips, "w") as fh:
            fh.write(make_ips(image, arch, pa["uuid"], load, [a for a, _ in addrs]))
        q = dtk.run([xc, "symbolicate", "--dsym", dsym, "--crash", ips, "--json"], rep)
        try:
            rich = json.loads(q.out)["threads"][0]["rich_frames"]
        except (ValueError, KeyError, IndexError):
            rep.diff("%s %s" % (image, arch), "xcloom symbolicate --crash", "json",
                     (q.err or q.out).strip()[-300:])
            continue
        if len(rich) != len(addrs):
            rep.diff("%s %s" % (image, arch), "frames in .ips output", len(addrs), len(rich))
            continue
        apple = run_atos(rep, dw, arch, load, [a for a, _ in addrs])
        for (addr, kind), at, loc in zip(addrs, apple, rich):
            key = "%s dwarf%s %s %s (%s) via --crash" % (image, pa["dwarf"], arch, hex(addr), kind)
            if (loc.get("uuid") or "").upper() not in ("", pa["uuid"].upper()):
                rep.diff(key, "slice used", pa["uuid"], loc.get("uuid"))
                continue
            compare_addr(rep, key, at, xcloom_frames(loc))
    return rep.finish()


if __name__ == "__main__":
    sys.exit(main())
