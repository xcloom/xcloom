"""Result model, logging and process helpers for the XCLoom E2E ladder.

Output contract (designed for agents):
- the terminal gets a few lines: one row per app with PASS/FAIL/SKIP + seconds
  per level, one `ERROR ...` line per failed check with the reason on the same
  line, and a precomputed TOTAL line;
- full command transcripts go to per-(app, level) log files whose paths are
  printed; `summary.json` / `summary.txt` sit next to them.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import threading
import time
from dataclasses import dataclass, field

PASS, FAIL, SKIP, BLOCKED = "PASS", "FAIL", "SKIP", "BLOCKED"
_RANK = {PASS: 0, SKIP: 1, BLOCKED: 2, FAIL: 3}


class CheckFailed(Exception):
    pass


class CheckSkipped(Exception):
    pass


@dataclass
class CmdResult:
    argv: list
    code: int
    out: str
    seconds: float

    def tail(self, n: int = 1) -> str:
        """Last meaningful line(s), preferring compiler/tool `error:` lines."""
        lines = [l.strip() for l in self.out.splitlines() if l.strip()]
        errs = [l for l in lines if re.search(r"(^|\s)error[:\s]", l, re.I) and "warning:" not in l]
        pick = errs[:n] if errs else lines[-n:]
        text = " | ".join(pick)
        return text[:400]


@dataclass
class Check:
    name: str
    status: str = PASS
    reason: str = ""
    seconds: float = 0.0
    evidence: dict = field(default_factory=dict)
    known: str = ""


@dataclass
class LevelResult:
    app: str
    level: str
    log_path: str
    checks: list = field(default_factory=list)
    seconds: float = 0.0
    note: str = ""

    @property
    def status(self) -> str:
        if not self.checks:
            return SKIP
        worst = max((c.status for c in self.checks), key=lambda s: _RANK[s])
        return FAIL if worst == BLOCKED else worst


class Level:
    """Collects checks for one (app, level) and owns its log file."""

    def __init__(self, ctx, app: str, level: str):
        self.ctx = ctx
        self.result = LevelResult(app, level, os.path.join(ctx.run_dir, f"{app}.{level}.log"))
        self._fh = open(self.result.log_path, "a", encoding="utf-8")
        self._t0 = time.monotonic()
        self.failed: set[str] = set()

    def log(self, text: str) -> None:
        self._fh.write(text if text.endswith("\n") else text + "\n")
        self._fh.flush()

    def run(self, argv, cwd=None, env=None, timeout=1800, input_text=None) -> CmdResult:
        argv = [str(a) for a in argv]
        t0 = time.monotonic()
        self.log(f"\n$ {shlex.join(argv)}" + (f"   (cwd={cwd})" if cwd else ""))
        try:
            p = subprocess.run(
                argv,
                cwd=cwd,
                env=env,
                input=input_text,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=timeout,
            )
            res = CmdResult(argv, p.returncode, p.stdout, time.monotonic() - t0)
        except subprocess.TimeoutExpired as e:
            out = e.stdout if isinstance(e.stdout, str) else (e.stdout or b"").decode("utf-8", "replace")
            res = CmdResult(argv, 124, out + f"\nerror: timed out after {timeout}s", time.monotonic() - t0)
        except FileNotFoundError as e:
            res = CmdResult(argv, 127, f"error: {e}", time.monotonic() - t0)
        self.log(res.out.rstrip())
        self.log(f"[exit {res.code} in {res.seconds:.1f}s]")
        return res

    def step(self, name: str, needs: tuple = ()):
        """Decorator that runs the decorated check body immediately.

        A check whose `needs` failed (or were blocked/skipped) is recorded as
        BLOCKED without running, so one root failure yields one ERROR cause.
        """

        def deco(fn):
            self._run_step(name, fn, needs)
            return fn

        return deco

    def _run_step(self, name: str, fn, needs: tuple) -> None:
        check = Check(name)
        self.log(f"\n=== check {name}")
        blockers = [n for n in needs if n in self.failed]
        t0 = time.monotonic()
        if blockers:
            check.status = BLOCKED
            check.reason = f"blocked by {', '.join(blockers)}"
        else:
            sc = StepCtx(self, check)
            try:
                fn(sc)
                check.status = PASS
            except CheckSkipped as e:
                check.status, check.reason = SKIP, str(e)
            except CheckFailed as e:
                check.status, check.reason = FAIL, str(e)
            except Exception as e:  # harness bug or unexpected tool output: still a failure, never a pass
                check.status, check.reason = FAIL, f"harness exception {type(e).__name__}: {e}"
        check.seconds = time.monotonic() - t0
        if check.status != PASS:
            self.failed.add(name)
        if check.status in (FAIL, BLOCKED):
            check.known = self.ctx.known_defect(self.result.app, self.result.level, name, check)
        self.result.checks.append(check)
        self.log(f"=== {name}: {check.status} {check.reason}".rstrip())

    def close(self) -> LevelResult:
        self.result.seconds = time.monotonic() - self._t0
        self._fh.close()
        return self.result


class StepCtx:
    def __init__(self, level: Level, check: Check):
        self.level = level
        self.check = check

    def require(self, cond, reason: str):
        if not cond:
            raise CheckFailed(reason)

    def fail(self, reason: str):
        raise CheckFailed(reason)

    def skip(self, reason: str):
        raise CheckSkipped(reason)

    def evidence(self, **kw):
        self.check.evidence.update(kw)

    def run(self, *a, **kw) -> CmdResult:
        return self.level.run(*a, **kw)

    def log(self, text: str) -> None:
        self.level.log(text)


# ---------------------------------------------------------------------------


class Ctx:
    def __init__(self, tier: str, work: str, run_dir: str, xcloom_bin: str, repo: str, known: dict, strict_skips: bool):
        self.tier = tier
        self.work = work
        self.run_dir = run_dir
        self.xcloom = xcloom_bin
        self.repo = repo
        self.known = known
        self.strict_skips = strict_skips
        self.sim_lock = threading.Lock()
        self.print_lock = threading.Lock()
        self.sandbox_home = os.path.join(work, "sandbox-home")
        os.makedirs(self.sandbox_home, exist_ok=True)

    # Environment for every xcloom invocation: never the owner's ASC keys,
    # remote cluster config or ~/.cache/xcloom.
    def xcloom_env(self, home_sandbox: bool, **extra) -> dict:
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("ASC_", "APP_STORE_CONNECT", "VELOX_", "XCLOOM_"))
        }
        env["XCLOOM_CONFIG"] = os.path.join(self.sandbox_home, "no-such-config.json")
        env["XCLOOM_LOCAL_CACHE_DIR"] = os.path.join(self.work, "xcloom-cache")
        if home_sandbox:
            env["HOME"] = self.sandbox_home
        env.update({k: str(v) for k, v in extra.items()})
        return env

    def known_defect(self, app: str, level: str, check: str, c: Check) -> str:
        for k in self.known.get("defects", []):
            if k.get("check") == check and (k.get("apps") in (None, "*") or app in k.get("apps", [])):
                return k.get("id", "")
        return ""


def parse_json_tail(text: str):
    """Parse the last top-level JSON object/array in mixed tool output."""
    dec = json.JSONDecoder()
    found = None
    pos = 0
    for line in text.splitlines(keepends=True):
        if line[:1] in ("{", "["):
            try:
                found, _ = dec.raw_decode(text, pos)
            except json.JSONDecodeError:
                pass
        pos += len(line)
    if found is None:
        raise ValueError("no JSON document in output")
    return found


def fmt_secs(s: float) -> str:
    if s >= 60:
        return f"{int(s // 60)}m{int(s % 60):02d}s"
    return f"{s:.1f}s"


def summarize(ctx: Ctx, results: list, wall: float, plan: dict) -> dict:
    checks = [c for r in results for c in r.checks]
    counts = {s: sum(1 for c in checks if c.status == s) for s in (PASS, FAIL, SKIP, BLOCKED)}
    cells = {s: sum(1 for r in results if r.status == s) for s in (PASS, FAIL, SKIP)}
    skip_reasons = sorted({f"{r.app}/{r.level}/{c.name}: {c.reason}" for r in results for c in r.checks if c.status == SKIP})
    ok = counts[FAIL] == 0 and counts[BLOCKED] == 0 and not (ctx.strict_skips and counts[SKIP])
    known_failing = sorted({c.known for c in checks if c.known and c.status in (FAIL, BLOCKED)})
    # A known defect "did not reproduce" only if its check ran somewhere and always passed.
    not_reproduced = []
    for k in ctx.known.get("defects", []):
        ran = [c for c in checks if c.name == k.get("check")]
        if ran and all(c.status == PASS for c in ran):
            not_reproduced.append(k["id"])
    summary = {
        "tier": ctx.tier,
        "result": "PASS" if ok else "FAIL",
        "wall_seconds": round(wall, 1),
        "plan": plan,
        "strict_skips": ctx.strict_skips,
        "levels": {"pass": cells[PASS], "fail": cells[FAIL], "skip": cells[SKIP]},
        "checks": {k.lower(): v for k, v in counts.items()},
        "skip_reasons": skip_reasons,
        "known_defects_failing": known_failing,
        "known_defects_not_reproduced": sorted(not_reproduced),
        "run_dir": ctx.run_dir,
        "results": [
            {
                "app": r.app,
                "level": r.level,
                "status": r.status,
                "seconds": round(r.seconds, 1),
                "log": r.log_path,
                "note": r.note,
                "checks": [
                    {
                        "name": c.name,
                        "status": c.status,
                        "seconds": round(c.seconds, 1),
                        "reason": c.reason,
                        "known_defect": c.known or None,
                        "evidence": c.evidence,
                    }
                    for c in r.checks
                ],
            }
            for r in results
        ],
    }
    return summary


def render_text(summary: dict) -> str:
    lines = []
    plan = summary["plan"]
    lines.append(
        f"xcloom e2e {summary['tier']}  apps={len(plan['apps'])} levels={','.join(plan['levels'])}"
        f"{'  fast(seed=' + str(plan['seed']) + ')' if plan.get('fast') else ''}  run_dir={summary['run_dir']}"
    )
    by_app: dict[str, list] = {}
    for r in summary["results"]:
        by_app.setdefault(r["app"], []).append(r)
    width = max([len(a) for a in by_app] + [8])
    for app, rows in by_app.items():
        cells = "   ".join(f"{r['level']} {r['status']:<4} {fmt_secs(r['seconds']):>6}" for r in rows)
        lines.append(f"{app:<{width}}  {cells}")
    for r in summary["results"]:
        for c in r["checks"]:
            if c["status"] in (FAIL, BLOCKED):
                known = f" [known defect: {c['known_defect']}]" if c["known_defect"] else ""
                lines.append(f"ERROR {summary['tier']} {r['app']} {r['level']} {c['name']}: {c['reason']}{known} (log: {r['log']})")
            elif c["status"] == SKIP:
                tag = "ERROR" if summary["strict_skips"] else "SKIP"
                why = " (T1 requires zero skips on macOS: a missing judge is a failure)" if summary["strict_skips"] else ""
                lines.append(f"{tag} {summary['tier']} {r['app']} {r['level']} {c['name']}: skipped: {c['reason']}{why}")
    for kid in summary["known_defects_not_reproduced"]:
        if kid:
            lines.append(f"NOTE known defect {kid} did not reproduce in this run; if it is fixed, drop it from tests/e2e/known-defects.json")
    ch, lv = summary["checks"], summary["levels"]
    lines.append(
        f"TOTAL levels pass={lv['pass']} fail={lv['fail']} skip={lv['skip']} | checks pass={ch['pass']} fail={ch['fail']} "
        f"blocked={ch['blocked']} skip={ch['skip']} | known-defect failures={len(summary['known_defects_failing'])} "
        f"| wall={fmt_secs(summary['wall_seconds'])} | RESULT={summary['result']}"
    )
    lines.append(f"logs: {summary['run_dir']}  (summary.json, summary.txt, <app>.<level>.log)")
    return "\n".join(lines)
