"""Summary table for scripts/bench/worktree-cache.sh results (results*.tsv / ablation.tsv).

usage: bench_report.py <results.tsv> [<results-round2.tsv> ...]

One line per scenario, one column per configuration: wall seconds, cache hits / misses and
executed tasks. With several rounds, the wall time is the median (min-max across rounds); counts
come from the first round (they are deterministic). Scenario E lists each of the two concurrent
builds and their combined wall time.
"""
import csv
import statistics
import sys

ORDER = ["A", "B", "H", "C", "D", "E1", "E2", "E"]
TITLES = {
    "A": "A  cold, first worktree",
    "B": "B  no-change rebuild",
    "H": "H  no-change rebuild, other session env",
    "C": "C  first build, new worktree",
    "D": "D  one-line edit, rebuild",
    "E1": "E  concurrent build #1 (new worktree)",
    "E2": "E  concurrent build #2 (new worktree)",
    "E": "E  both concurrent builds (wall)",
}


def main():
    rounds = [list(csv.DictReader(open(p), delimiter="\t")) for p in sys.argv[1:]]
    configs = []
    for r in rounds[0]:
        if r["config"] not in configs:
            configs.append(r["config"])
    first = {(r["config"], r["scenario"]): r for r in rounds[0]}
    walls = {}
    for rows in rounds:
        for r in rows:
            try:
                walls.setdefault((r["config"], r["scenario"]), []).append(float(r["wall_s"]))
            except ValueError:
                pass
    scen = [s for s in ORDER if any((c, s) in first for c in configs)]
    width = max(30, max(len(c) for c in configs) + 2)
    print("\n%-40s" % "scenario" + "".join("%-*s" % (width, c) for c in configs))
    for s in scen:
        line = "%-40s" % TITLES.get(s, s)
        for c in configs:
            r = first.get((c, s))
            if not r:
                cell = "-"
            else:
                w = walls.get((c, s), [])
                if len(w) > 1:
                    wall = "%.1fs(%.0f-%.0f)" % (statistics.median(w), min(w), max(w))
                else:
                    wall = "%ss" % r["wall_s"]
                if s == "E":
                    cell = wall
                else:
                    fail = "" if r["rc"] == "0" else " FAILED(rc=%s)" % r["rc"]
                    cell = "%s %s/%s t=%s%s" % (wall, r["hits"], r["misses"], r["tasks"], fail)
            line += "%-*s" % (width, cell)
        print(line)
    note = "median wall (min-max) over %d rounds, " % len(rounds) if len(rounds) > 1 else ""
    print("\ncell = %swall seconds, cache hits/misses, executed tasks (t)" % note)


if __name__ == "__main__":
    main()
