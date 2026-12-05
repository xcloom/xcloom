#!/usr/bin/env python3
"""Drift check: every unit-bearing number in READMEs, docs/**, and skills/** must have a ledger row.

    python3 scripts/check-claims-ledger.py [--log PATH] [--list] [--readme PATH ...]

Scans README.md, README.zh-CN.md, docs/**/*.md (excluding docs/claims-ledger.md), and
skills/**/*.md for numbers carrying a performance, latency, memory, size, or multiplier unit
(MB/s, seconds, second, secs, sec, min, MiB, KiB, GiB, MB, GB, KB, TB, fps, ms, µs, μs, us,
s, %, ×, x, k, 毫秒, 微秒, 分钟, 秒, 倍), including ranges such as `1.40-1.56s` and prefixes
such as `< 25ms` / `~20s`, and requires each distinct token to appear as the same token
(whitespace-insensitive, exact match, not a substring) somewhere in docs/claims-ledger.md.
Tokens that are format constants or design budgets rather than benchmark claims are listed
in the ledger's constants/docs tables, one claim/constant per row.

Only ledger table rows back a token; prose around the tables does not. A row does not back
the tokens it debunks:
  - a row whose Verdict is Mismatch, Not reproducible or Removed backs only the tokens in
    its "Measured here" / "Result here" column (what was measured), not the claim, the
    evidence or the verdict text;
  - a section G row whose Disposition is Removed or Not measured backs nothing, and in a
    "Replaced" row the old value before each `->` is not backed;
  - in section E only the suggested token backs, not the source-row reference;
  - a row with a Where column backs nothing when Where names no location (a file, a README
    line `EN/ZH`, or an explicit "outside this repository").

Output: a few summary lines; full per-token detail goes to the log file whose path is printed.
Missing tokens are printed as `ERROR CLAIM001 <file:line> ...`.
Exit 1 when any token is missing, 0 otherwise. Explicit entry point only; it is not part of
`cargo test --workspace`.
"""
import argparse
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
READMES = ["README.md", "README.zh-CN.md"]
LEDGER = "docs/claims-ledger.md"

NUM = r"\d[\d,]*(?:\.\d+)?"
UNIT = r"(?:MB/s|seconds|second|secs|sec|min|MiB|KiB|GiB|MB|GB|KB|TB|fps|ms|µs|μs|us|s|%|×|x|k|毫秒|微秒|分钟|秒|倍)"
TOKEN = re.compile(
    rf"(?<![A-Za-z0-9_.#/@-])(?:[<>~]\s*)?{NUM}(?:\s*[-–]\s*{NUM})?\+?\s*{UNIT}(?![A-Za-z0-9_])"
)


def default_targets(root=ROOT):
    targets = list(READMES)
    for subdir in ("docs", "skills"):
        base = os.path.join(root, subdir)
        if not os.path.isdir(base):
            continue
        found = []
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames.sort()
            for fn in sorted(filenames):
                if not fn.endswith(".md"):
                    continue
                rel = os.path.relpath(os.path.join(dirpath, fn), root).replace(os.sep, "/")
                if rel == LEDGER:
                    continue
                found.append(rel)
        targets.extend(sorted(found))
    return targets


def norm(s: str) -> str:
    return re.sub(r"\s+", "", s).replace("–", "-").replace("μ", "µ")


def scan(path, skip_fenced=True):
    out = []
    with open(path, encoding="utf-8") as f:
        for ln, line in enumerate(f, 1):
            out.append((ln, line))
    hits, fenced = [], False
    for ln, line in out:
        if skip_fenced and line.lstrip().startswith("```"):
            fenced = not fenced
            continue
        if fenced:
            continue
        hits.extend((ln, tok) for tok in cell_tokens(line))
    return hits


DEBUNKED_VERDICT = re.compile(r"^\W*(Mismatch|Not reproducible|Removed)", re.IGNORECASE)
DEBUNKED_DISPOSITION = re.compile(r"^\W*(Removed|Rows now \"?Not measured)", re.IGNORECASE)
MEASURED_COLUMNS = ("Measured here", "Result here")
LOCATION = re.compile(
    r"\bEN\b|\bZH\b|outside this repository|[\w.-]+/[\w./-]+|\.(?:md|rs|sh|py|json|toml|swift|ts)\b"
)
ARROW_OLD = re.compile(r"\s*(?:->|→)")


def split_row(line):
    """Cells of a markdown table row; `\\|` inside a cell is not a separator."""
    cells = re.split(r"(?<!\\)\|", line.strip())
    return [c.strip() for c in cells[1:-1]]


def cell_tokens(cell, drop_replaced=False):
    out = []
    for m in TOKEN.finditer(cell):
        tok = m.group(0).strip()
        # `x` / `×` only counts as a unit for multipliers like 2.0x or 27.5-30.7x.
        if tok.endswith(("x", "×")) and not re.search(r"\d\s*[x×]$", tok):
            continue
        if drop_replaced:
            rest = cell[m.end():].lstrip("`* ")
            if ARROW_OLD.match(rest):
                continue
        out.append(tok)
    return out


def row_backing(section, header, cells):
    """Tokens this ledger row backs (see the module docstring for the rules)."""
    col = {name: i for i, name in enumerate(header)}
    if "Where" in col and col["Where"] < len(cells) and not LOCATION.search(cells[col["Where"]]):
        return []
    if section == "G":
        if DEBUNKED_DISPOSITION.match(cells[0]):
            return []
        return [t for c in cells for t in cell_tokens(c, drop_replaced=True)]
    if section == "E":
        return cell_tokens(cells[0])
    if "Verdict" in col and col["Verdict"] < len(cells) and DEBUNKED_VERDICT.match(cells[col["Verdict"]]):
        keep = [col[n] for n in MEASURED_COLUMNS if n in col and col[n] < len(cells)]
        return [t for i in keep for t in cell_tokens(cells[i])]
    return [t for c in cells for t in cell_tokens(c)]


def ledger_tokens(path):
    """Map each normalized token to the ledger lines that back it."""
    backed, section, header = {}, "", None
    with open(path, encoding="utf-8") as f:
        for ln, line in enumerate(f, 1):
            if line.startswith("## "):
                m = re.match(r"##\s+([A-Z])\.", line)
                section, header = (m.group(1) if m else ""), None
                continue
            if not line.lstrip().startswith("|"):
                header = None
                continue
            cells = split_row(line)
            if header is None:
                header = cells
                continue
            if all(set(c) <= set("-: ") for c in cells):
                continue
            for tok in row_backing(section, header, cells):
                backed.setdefault(norm(tok), []).append(ln)
    return backed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", default=os.environ.get("XCLOOM_CLAIMS_LOG", ""))
    ap.add_argument("--list", action="store_true", help="print every token found and exit 0")
    ap.add_argument("--ledger", default="", help="override ledger path (for testing)")
    ap.add_argument("--readme", action="append", default=[],
                    help="scan this file instead of the defaults (repeatable; for testing)")
    a = ap.parse_args()
    t0 = time.time()
    ledger_path = a.ledger or os.path.join(ROOT, LEDGER)
    if not os.path.isfile(ledger_path):
        print(f"ERROR CLAIM000 {ledger_path} missing")
        return 1
    ledger = ledger_tokens(ledger_path)
    log_path = a.log or f"/tmp/xcloom-claims-ledger/{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}.log"
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    mentioned = {norm(t) for _, t in scan(ledger_path, skip_fenced=False)}
    missing, seen, lines = [], {}, []
    readmes = a.readme or default_targets()
    for rd in readmes:
        p = rd if os.path.isabs(rd) else os.path.join(ROOT, rd)
        if not os.path.isfile(p):
            continue
        for ln, tok in scan(p):
            seen.setdefault(norm(tok), []).append(f"{rd}:{ln}")
            ok = norm(tok) in ledger
            why = ("appears in the ledger only in prose or in a row that does not back it"
                   if norm(tok) in mentioned else f"has no row in {LEDGER}")
            lines.append(f"{'OK   ' if ok else 'ERROR CLAIM001'} {rd}:{ln} `{tok}`"
                         + ("" if ok else f" {why}"))
            if not ok:
                missing.append((rd, ln, tok, why))
    if a.list:
        for k, v in sorted(seen.items()):
            print(f"{k}\t{len(v)}\t{v[0]}")
        return 0
    with open(log_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"check-claims-ledger: {len(seen)} distinct unit-bearing tokens in {len(readmes)} files; "
          f"missing={len(missing)} ({time.time() - t0:.2f}s)")
    for rd, ln, tok, why in missing[:20]:
        print(f"ERROR CLAIM001 {rd}:{ln} `{tok}` {why}")
    if len(missing) > 20:
        print(f"... {len(missing) - 20} more")
    print(f"  log: {log_path}")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
