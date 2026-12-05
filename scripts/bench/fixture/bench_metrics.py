"""Per-build metrics for scripts/bench/worktree-cache.sh (same rules for every configuration).

usage: bench_metrics.py <config> <xcodebuild.log> <xcloom.json>
prints: tasks<TAB>cacheable<TAB>hits<TAB>misses<TAB>uncached_task_seconds

* tasks       executed target tasks (`.. (in target 'T' from project 'P')`) plus module
              precompilation tasks, excluding cache-query pseudo blocks
              (`SwiftCompile .. Compiling\\ X`), SwiftDriverJobDiscovery and the cache machinery's
              own bookkeeping (SwiftCaching*/ClangCaching* key queries and materializers)
* hits/misses `Cache hit` / `Cache miss` lines (one per cacheable task)
* uncached_s  task-seconds of task types without cache outcomes, from -showBuildTimingSummary
              ("-" when the configuration does not print the summary)
"""
import json
import re
import sys

HEADER = re.compile(r"^([A-Z][A-Za-z0-9]+) ")
SINGLE = {"Ld", "Copy", "Touch", "Libtool", "Strip", "Lipo", "Validate", "Ditto", "Preprocess", "Analyze"}
NOT_TASK = ("Build ", "Prepare ", "Resolve ", "Command ", "Cache ", "Writing ", "User ", "Showing ",
            "Computing ", "Fetching ", "Cloning ", "Resolved ", "Creating ", "Updating ", "Note ", "Run ", "Testing ")
# Module precompilation tasks have no "(in target ..)" suffix but are real compiler work.
MODULE_TASKS = {"SwiftExplicitDependencyGeneratePcm", "PrecompileModule"}
TIMING = re.compile(r"^(\w+) \((\d+) tasks?\) \| ([\d.]+) seconds$")


def is_header(line):
    m = HEADER.match(line)
    if not m or line.startswith(NOT_TASK):
        return None
    w = m.group(1)
    humps = sum(1 for c in w if c.isupper())
    return w if (humps >= 2 or w in SINGLE) else None


def main():
    _cfg, log_path = sys.argv[1:3]
    json_path = sys.argv[3] if len(sys.argv) > 3 else ""
    if json_path:
        try:
            data = json.load(open(json_path, encoding="utf-8"))
            if isinstance(data, dict) and data.get("engine") == "direct":
                hits = int(data.get("cas_hits", 0))
                misses = int(data.get("cas_misses", 0))
                total = hits + misses
                print(f"{total}\t{total}\t{hits}\t{misses}\t-")
                return
        except (OSError, ValueError, TypeError):
            pass
    try:
        text = open(log_path, errors="replace").read()
    except OSError:
        print("-\t-\t-\t-\t-")
        return
    tasks = hits = misses = 0
    cache_kinds = set()
    timing = {}
    in_timing = False
    for block in re.split(r"\n\s*\n", text):
        lines = [l.rstrip() for l in block.split("\n") if l.strip()]
        if not lines:
            continue
        for l in lines:
            m = TIMING.match(l)
            if l == "Build Timing Summary":
                in_timing = True
            elif in_timing and m:
                timing[m.group(1)] = (int(m.group(2)), float(m.group(3)))
        if in_timing:
            continue
        headers = [(l, is_header(l)) for l in lines if not l.startswith(" ") and is_header(l)]
        n_hit, n_miss = lines.count("Cache hit"), lines.count("Cache miss")
        hits += n_hit
        misses += n_miss
        for line, kind in headers:
            if n_hit + n_miss:
                cache_kinds.add(kind)
            pseudo = (n_hit + n_miss) > 0 and ("Compiling\\ " in line or "Emitting\\ module" in line)
            target_task = "(in target '" in line or kind in MODULE_TASKS
            if target_task and kind != "SwiftDriverJobDiscovery" and not pseudo:
                tasks += 1
    if timing:
        uncached = sum(s for k, (_, s) in timing.items() if k not in cache_kinds)
        uncached_s = f"{uncached:.1f}"
    else:
        uncached_s = "-"
    print(f"{tasks}\t{hits + misses}\t{hits}\t{misses}\t{uncached_s}")


if __name__ == "__main__":
    main()
