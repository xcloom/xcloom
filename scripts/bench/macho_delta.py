#!/usr/bin/env python3
"""Measure how many bytes it takes to ship a new main Mach-O when the device holds the old one.

Usage: python3 -I scripts/bench/macho_delta.py OLD NEW [--zstd BIN] [--level N]

Prints one JSON object with byte counts for:
  whole_zstd          zstd -LEVEL of NEW alone
  patch_from_zstd     zstd -LEVEL --long --patch-from=OLD NEW (OLD as a long-window prefix)
  fastcdc_new_bytes   bytes of NEW's FastCDC chunks (2/8/64 KiB) that OLD lacks, before compression
  fastcdc_new_zstd    those new chunks concatenated, zstd -LEVEL
  fixed512k_new_bytes bytes of NEW's fixed 512 KiB chunks that OLD lacks (the tunnel's chunk size)
FastCDC follows Xia et al., "FastCDC" (USENIX ATC 2016): gear rolling hash, normalized chunking
with a stricter mask below the average size and a looser one above it.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile

MIN_SIZE = 2 * 1024
AVG_SIZE = 8 * 1024
MAX_SIZE = 64 * 1024
# 8 KiB average: 13 bits; normalization level 2 moves the mask by 2 bits each way.
MASK_S = (1 << 15) - 1
MASK_L = (1 << 11) - 1
MASK64 = (1 << 64) - 1


def gear_table():
    """256 pseudo-random 64-bit values derived from SHA-256 (fixed, so runs are comparable)."""
    out = []
    for i in range(256):
        d = hashlib.sha256(b"xcloom-fastcdc-gear" + bytes([i])).digest()
        out.append(int.from_bytes(d[:8], "little"))
    return out


GEAR = gear_table()


def fastcdc_cut(data, start):
    n = len(data) - start
    if n <= MIN_SIZE:
        return len(data)
    end = start + min(n, MAX_SIZE)
    normal = start + min(n, AVG_SIZE)
    h = 0
    i = start + MIN_SIZE
    gear = GEAR
    while i < normal:
        h = ((h << 1) + gear[data[i]]) & MASK64
        if not (h & MASK_S):
            return i + 1
        i += 1
    while i < end:
        h = ((h << 1) + gear[data[i]]) & MASK64
        if not (h & MASK_L):
            return i + 1
        i += 1
    return end


def fastcdc_chunks(data):
    pos = 0
    while pos < len(data):
        cut = fastcdc_cut(data, pos)
        yield data[pos:cut]
        pos = cut


def fixed_chunks(data, size):
    for pos in range(0, len(data), size):
        yield data[pos : pos + size]


def novel(old_chunks, new_chunks):
    seen = {hashlib.sha256(c).digest() for c in old_chunks}
    return [c for c in new_chunks if hashlib.sha256(c).digest() not in seen]


def zstd_size(zstd, args, data_path):
    out = subprocess.run(
        [zstd, "-q", "-c", *args, data_path], check=True, capture_output=True
    ).stdout
    return len(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("old")
    ap.add_argument("new")
    ap.add_argument("--zstd", default="zstd")
    ap.add_argument("--level", type=int, default=19)
    a = ap.parse_args()

    old = open(a.old, "rb").read()
    new = open(a.new, "rb").read()
    lvl = ["--ultra", f"-{a.level}"] if a.level > 19 else [f"-{a.level}"]
    # In zstd CLI --patch-from mode, zstd sizes the compression frame window from the input,
    # while --long=N sets the CLI memory/decode window limit (and mmap-vs-malloc threshold);
    # sizing --long to cover OLD + NEW (capped at 31) avoids Decoding error (36).
    window_log = max(27, min(31, (len(old) + len(new)).bit_length()))

    fc_old = list(fastcdc_chunks(old))
    fc_new = list(fastcdc_chunks(new))
    fc_novel = novel(fc_old, fc_new)
    fx_novel = novel(fixed_chunks(old, 512 * 1024), list(fixed_chunks(new, 512 * 1024)))

    with tempfile.TemporaryDirectory() as td:
        novel_path = os.path.join(td, "novel.bin")
        with open(novel_path, "wb") as f:
            for c in fc_novel:
                f.write(c)
        result = {
            "old_bytes": len(old),
            "new_bytes": len(new),
            "identical": old == new,
            "zstd_level": a.level,
            "whole_zstd": zstd_size(a.zstd, lvl, a.new),
            "patch_from_zstd": zstd_size(
                a.zstd, [*lvl, f"--long={window_log}", f"--patch-from={a.old}"], a.new
            ),
            "patch_from_window_log": window_log,
            "fastcdc_chunks_new": len(fc_new),
            "fastcdc_chunks_novel": len(fc_novel),
            "fastcdc_new_bytes": sum(len(c) for c in fc_novel),
            "fastcdc_new_zstd": zstd_size(a.zstd, lvl, novel_path) if fc_novel else 0,
            "fixed512k_chunks_novel": len(fx_novel),
            "fixed512k_new_bytes": sum(len(c) for c in fx_novel),
        }
    json.dump(result, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
