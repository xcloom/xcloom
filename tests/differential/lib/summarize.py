#!/usr/bin/env python3
"""Collapse every <log-dir>/*.json report into one Markdown digest: per report, the status and
the differences grouped by kind (addresses/indices stripped), with counts, one example each,
known-defect labels and the approved differences that were applied.

Usage: summarize.py <log-dir>   (writes Markdown to stdout)
"""
import glob
import json
import os
import re
import sys


def kind(d):
    key = re.sub(r"0x[0-9a-f]+", "<addr>", d["key"])
    key = re.sub(r"\b\d+(\.\d+)?x\b", "<n>x", key)
    key = re.sub(r"\.(default|en|zh-Hans)$", "", key)
    field = re.sub(r"\[[^\]]*\]", "[..]", d["field"])
    return key.split(" ")[0] if key.startswith(("probe", "rendition")) else key, field


def short(v, n=120):
    s = v if isinstance(v, str) else json.dumps(v, sort_keys=True, default=str)
    return (s[: n - 3] + "...") if len(s) > n else s


def main():
    log_dir = sys.argv[1]
    out = ["# Differential run digest", ""]
    for path in sorted(glob.glob(os.path.join(log_dir, "*.json"))):
        try:
            with open(path) as fh:
                r = json.load(fh)
        except ValueError:
            continue
        if "check" not in r:
            continue
        label = r["check"] + ("[" + r["tag"] + "]" if r.get("tag") else "")
        out.append("## %s: %s (%d differences, %d approved, %d errors)" % (
            label, r["status"].upper(), len(r["differences"]), len(r["approved_differences"]),
            len(r["errors"])))
        out.append("")
        out.append("- target: `%s`" % r["target"])
        for e in r["errors"]:
            out.append("- ERROR %s" % e)
        if r.get("skip_reason"):
            out.append("- SKIP %s" % r["skip_reason"])
        groups = {}
        for d in r["differences"]:
            k = kind(d)
            g = groups.setdefault(k, {"n": 0, "ex": d, "known": set()})
            g["n"] += 1
            g["known"].update(d.get("known_defect", []))
        if groups:
            out.append("")
            out.append("| count | where | field | example apple | example xcloom | known |")
            out.append("|---|---|---|---|---|---|")
            for (k, f), g in sorted(groups.items(), key=lambda kv: -kv[1]["n"]):
                out.append("| %d | %s | %s | %s | %s | %s |" % (
                    g["n"], short(k, 60).replace("|", "/"), short(f, 60).replace("|", "/"),
                    short(g["ex"]["apple"]).replace("|", "/"), short(g["ex"]["xcloom"]).replace("|", "/"),
                    ",".join(sorted(g["known"])) or "-"))
        appr = {}
        for d in r["approved_differences"]:
            appr[d["approved_by"]] = appr.get(d["approved_by"], 0) + 1
        if appr:
            out.append("")
            out.append("Approved: " + ", ".join("%s x%d" % kv for kv in sorted(appr.items())))
        out.append("")
    print("\n".join(out))


if __name__ == "__main__":
    main()
