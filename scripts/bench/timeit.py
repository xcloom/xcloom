#!/usr/bin/env python3
"""Run a command N times and report wall-clock median / min / max in milliseconds.

Usage:
  timeit.py --name NAME --runs N [--warmup W] [--prepare SHELL_CMD]
            [--out results.jsonl] [--allow-fail] -- CMD [ARGS...]

`--prepare` runs (untimed, via /bin/sh -c) before every run, warmups included,
e.g. to delete the previous output file so each run does the same work.
Prints one line `RESULT <name> median_ms=.. min_ms=.. max_ms=.. runs=..` and
appends a JSON record to `--out`. Exits non-zero when any timed run fails
unless `--allow-fail` is given (failures are still recorded).
"""
import argparse
import json
import statistics
import subprocess
import sys
import time


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True)
    ap.add_argument("--runs", type=int, default=7)
    ap.add_argument("--warmup", type=int, default=1)
    ap.add_argument("--prepare", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--log", default="")
    ap.add_argument("--allow-fail", action="store_true")
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = a.cmd[1:] if a.cmd and a.cmd[0] == "--" else a.cmd
    if not cmd:
        print("ERROR timeit: no command given", file=sys.stderr)
        return 2

    log = open(a.log, "a") if a.log else subprocess.DEVNULL
    samples, codes = [], []
    for i in range(a.warmup + a.runs):
        if a.prepare:
            subprocess.run(["/bin/sh", "-c", a.prepare], check=True)
        t0 = time.perf_counter()
        p = subprocess.run(cmd, stdout=log, stderr=log)
        dt = (time.perf_counter() - t0) * 1000.0
        if i >= a.warmup:
            samples.append(dt)
            codes.append(p.returncode)

    rec = {
        "name": a.name,
        "median_ms": round(statistics.median(samples), 2),
        "min_ms": round(min(samples), 2),
        "max_ms": round(max(samples), 2),
        "runs": a.runs,
        "warmup": a.warmup,
        "exit_codes": sorted(set(codes)),
        "cmd": " ".join(cmd),
    }
    if a.out:
        with open(a.out, "a") as f:
            f.write(json.dumps(rec) + "\n")
    failed = any(c != 0 for c in codes)
    prefix = "ERROR" if failed and not a.allow_fail else "RESULT"
    print(
        f"{prefix} {a.name} median_ms={rec['median_ms']} min_ms={rec['min_ms']} "
        f"max_ms={rec['max_ms']} runs={a.runs} exit={rec['exit_codes']}"
    )
    return 1 if failed and not a.allow_fail else 0


if __name__ == "__main__":
    sys.exit(main())
