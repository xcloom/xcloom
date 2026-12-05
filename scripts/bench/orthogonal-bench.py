#!/usr/bin/env python3
"""Manifest-driven orthogonal benchmark runner for XCLoom.

Supports both the public open-source manifest (`benchmarks/public.json`) and
external out-of-tree manifests (`--manifest <path>`), with strict per-engine
DerivedData/CAS/SwiftPM isolation, host-load noise control, honest `xcode-mcp`
availability probing, and owner-PID-bound RAII simulator leasing.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import platform
import re
import select
import shlex
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = REPO_ROOT / "benchmarks" / "public.json"
COMPETING_PROCESS_NAMES = frozenset({"swift-frontend", "xcodebuild"})
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
ALLOWED_TIERS = {1, 2}

BUILD_PHASE_TIMEOUT_SECS = 600.0
TEST_SIM_PHASE_TIMEOUT_SECS = 180.0

BUILD_PHASES = frozenset(
    {
        "cold",
        "noop_stamp_skip",
        "noop",
        "wt2_cas_hit",
        "one_line_body_edit",
        "add_file_regen_incremental",
        "release_build",
        "metal_cold_build",
        "metal_warm_rebuild",
        "metal_edit_rebuild",
        "parallel_build_xcodegen_3x",
        "hot_patch_dylib_1line",
        "archive_and_pack",
    }
)

DIRECT_SUPPORTED_PHASES = frozenset(
    {
        "cold",
        "noop_stamp_skip",
        "noop",
        "wt2_cas_hit",
        "one_line_body_edit",
        "add_file_regen_incremental",
        "release_build",
        "xray",
        "preflight",
        "codesign_verify",
        "metal_cold_build",
        "metal_warm_rebuild",
        "metal_edit_rebuild",
        "single_swift_testing",
        "standalone_ui_testing",
        "slim_lease_boot",
        "daemon_tree_latency",
        "daemon_tap_latency",
        "daemon_screenshot_latency",
        "matrix_4state_probe",
        "diff_ui_compare",
        "ux_explore_animated_cow",
        "ux_report_html_pack",
        "ux_verify_pack",
        "parallel_build_xcodegen_3x",
        "parallel_sim_lease_test_2x",
        "hot_patch_dylib_1line",
        "archive_and_pack",
    }
)

XCODEBUILD_SUPPORTED_PHASES = frozenset(
    {
        "cold",
        "noop_stamp_skip",
        "noop",
        "wt2_cas_hit",
        "one_line_body_edit",
        "add_file_regen_incremental",
        "release_build",
        "metal_cold_build",
        "metal_warm_rebuild",
        "metal_edit_rebuild",
        "single_swift_testing",
        "standalone_ui_testing",
        "parallel_build_xcodegen_3x",
        "archive_and_pack",
    }
)

XCODEBUILD_UNAVAILABLE_REASONS: dict[str, str] = {
    "xray": "xcodebuild has no built-in binary size or LinkMap xray command",
    "preflight": "xcodebuild has no offline App Store ITMS preflight command",
    "codesign_verify": "xcodebuild simulator build runs with CODE_SIGNING_ALLOWED=NO (unsigned)",
    "slim_lease_boot": "xcodebuild has no slim simulator lease command",
    "daemon_tree_latency": "xcodebuild has no resident simulator accessibility tree daemon",
    "daemon_tap_latency": "xcodebuild has no resident simulator HID tap daemon",
    "daemon_screenshot_latency": "xcodebuild has no resident simulator screenshot daemon",
    "matrix_4state_probe": "xcodebuild has no 4-state UI matrix probe command",
    "diff_ui_compare": "xcodebuild has no visual diff-ui regression gate",
    "ux_explore_animated_cow": "xcodebuild has no state-tree UX explorer",
    "ux_report_html_pack": "xcodebuild has no offline UX HTML report generator",
    "ux_verify_pack": "xcodebuild has no UX repro pack verifier",
    "parallel_sim_lease_test_2x": "xcodebuild has no built-in simulator lease queue for concurrent workers",
    "hot_patch_dylib_1line": "xcodebuild does not provide single-file .dylib hot patching",
}

ALL_KNOWN_PHASES = DIRECT_SUPPORTED_PHASES | XCODEBUILD_SUPPORTED_PHASES | frozenset(
    XCODEBUILD_UNAVAILABLE_REASONS.keys()
)

LOCAL_COPY_IGNORE = shutil.ignore_patterns(
    "*.xcodeproj",
    ".build",
    ".xcloom",
    "DerivedData",
)


class ManifestError(ValueError):
    """Raised when a benchmark manifest fails schema or integrity checks."""


@dataclass
class PhaseMeasurement:
    scenario_id: str
    tier: int
    repo_id: str
    engine: str
    phase: str
    status: str  # "ok" | "failed" | "fallback" | "error" | "unavailable" | "not_applicable"
    samples_ms: list[float] = field(default_factory=list)
    fallback_samples_ms: list[float] = field(default_factory=list)
    reason: str | None = None
    note: str | None = None
    engine_used: str | None = None
    engine_fallback_reason: str | None = None
    cache_hits: int | None = None
    cache_misses: int | None = None
    tests_executed: int | None = None

    def summary_dict(self) -> dict[str, Any]:
        stats = summarize_samples(self.samples_ms)
        return {
            "scenario_id": self.scenario_id,
            "tier": self.tier,
            "repo_id": self.repo_id,
            "engine": self.engine,
            "phase": self.phase,
            "status": self.status,
            "samples_ms": [round(x, 2) for x in self.samples_ms],
            "fallback_samples_ms": [round(x, 2) for x in self.fallback_samples_ms],
            "median_ms": stats["median_ms"],
            "min_ms": stats["min_ms"],
            "max_ms": stats["max_ms"],
            "p95_ms": stats["p95_ms"],
            "engine_used": self.engine_used,
            "engine_fallback_reason": self.engine_fallback_reason,
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
            "tests_executed": self.tests_executed,
            "note": self.note,
            "reason": self.reason,
        }


def phase_timeout_secs(phase: str) -> float:
    return BUILD_PHASE_TIMEOUT_SECS if phase in BUILD_PHASES else TEST_SIM_PHASE_TIMEOUT_SECS


def summarize_samples(samples_ms: list[float]) -> dict[str, float | None]:
    """Return median, min, max, and nearest-rank p95 in ms, or None when empty."""
    if not samples_ms:
        return {
            "median_ms": None,
            "min_ms": None,
            "max_ms": None,
            "p95_ms": None,
        }
    ordered = sorted(float(x) for x in samples_ms)
    p95_idx = max(0, min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1))
    return {
        "median_ms": round(float(statistics.median(ordered)), 2),
        "min_ms": round(ordered[0], 2),
        "max_ms": round(ordered[-1], 2),
        "p95_ms": round(ordered[p95_idx], 2),
    }


def load_manifest(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ManifestError(f"manifest file not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ManifestError(f"invalid JSON in manifest {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ManifestError("manifest root must be a JSON object")
    validate_manifest(raw)
    return raw


def validate_manifest(manifest: dict[str, Any]) -> None:
    if manifest.get("schema_version") != 1:
        raise ManifestError(
            f"unsupported manifest schema_version: {manifest.get('schema_version')!r} (expected 1)"
        )
    engines = manifest.get("engines")
    if not isinstance(engines, dict) or not engines:
        raise ManifestError("manifest requires a non-empty 'engines' object")
    for eng_name, eng_cfg in engines.items():
        if not isinstance(eng_name, str) or not eng_name.strip():
            raise ManifestError("engine names must be non-empty strings")
        if not isinstance(eng_cfg, dict) or eng_cfg.get("kind") not in {
            "xcloom",
            "xcodebuild",
            "xcode-mcp",
        }:
            raise ManifestError(
                f"engine '{eng_name}' must declare kind in xcloom|xcodebuild|xcode-mcp"
            )

    repos = manifest.get("repos")
    if not isinstance(repos, dict) or not repos:
        raise ManifestError("manifest requires a non-empty 'repos' object")
    for repo_id, repo_cfg in repos.items():
        if not isinstance(repo_cfg, dict):
            raise ManifestError(f"repo '{repo_id}' must be an object")
        kind = repo_cfg.get("kind")
        if kind == "local":
            if not isinstance(repo_cfg.get("path"), str) or not repo_cfg["path"].strip():
                raise ManifestError(f"local repo '{repo_id}' requires non-empty 'path'")
        elif kind == "git":
            url = repo_cfg.get("url")
            commit = repo_cfg.get("commit")
            if not isinstance(url, str) or not url.strip():
                raise ManifestError(f"git repo '{repo_id}' requires non-empty 'url'")
            if not isinstance(commit, str) or not SHA40_RE.match(commit):
                raise ManifestError(
                    f"git repo '{repo_id}' must pin a full 40-char lowercase hex commit SHA"
                )
        else:
            raise ManifestError(f"repo '{repo_id}' has unsupported kind: {kind!r}")
        if not isinstance(repo_cfg.get("scheme"), str) or not repo_cfg["scheme"].strip():
            raise ManifestError(f"repo '{repo_id}' requires non-empty 'scheme'")

    scenarios = manifest.get("scenarios")
    if not isinstance(scenarios, list) or not scenarios:
        raise ManifestError("manifest requires a non-empty 'scenarios' list")
    seen_ids: set[str] = set()
    for sc in scenarios:
        if not isinstance(sc, dict):
            raise ManifestError("each scenario entry must be an object")
        sc_id = sc.get("id")
        if not isinstance(sc_id, str) or not sc_id.strip():
            raise ManifestError("scenario requires non-empty string 'id'")
        if sc_id in seen_ids:
            raise ManifestError(f"duplicate scenario id '{sc_id}' in manifest")
        seen_ids.add(sc_id)

        tier = sc.get("tier")
        if tier not in ALLOWED_TIERS:
            raise ManifestError(f"scenario '{sc_id}' tier must be 1 or 2 (got {tier!r})")

        sc_repos = sc.get("repos")
        if not isinstance(sc_repos, list) or not sc_repos:
            raise ManifestError(f"scenario '{sc_id}' requires non-empty 'repos' list")
        for rid in sc_repos:
            if rid not in repos:
                raise ManifestError(f"scenario '{sc_id}' references unknown repo '{rid}'")

        sc_engines = sc.get("engines")
        if not isinstance(sc_engines, list) or not sc_engines:
            raise ManifestError(f"scenario '{sc_id}' requires non-empty 'engines' list")
        for eng in sc_engines:
            if eng not in engines:
                raise ManifestError(f"scenario '{sc_id}' references unknown engine '{eng}'")

        phases = sc.get("phases")
        if not isinstance(phases, list) or not phases:
            raise ManifestError(f"scenario '{sc_id}' requires non-empty 'phases' list")
        if len(set(phases)) != len(phases):
            raise ManifestError(f"scenario '{sc_id}' contains duplicate phase names")
        for phase in phases:
            if phase not in ALL_KNOWN_PHASES:
                raise ManifestError(f"scenario '{sc_id}' references unknown phase '{phase}'")


def select_scenarios(
    manifest: dict[str, Any],
    tier_arg: str,
    scenario_filters: list[str],
    requested_engines: list[str],
) -> list[dict[str, Any]]:
    all_engines = set(manifest["engines"].keys())
    unknown_engines = [e for e in requested_engines if e not in all_engines]
    if unknown_engines:
        raise ManifestError(
            f"unknown engine(s): {', '.join(unknown_engines)} "
            f"(available: {', '.join(sorted(all_engines))})"
        )

    wanted_ids: set[str] = set()
    for item in scenario_filters:
        for piece in item.split(","):
            t = piece.strip()
            if t:
                wanted_ids.add(t)

    known_ids = {s["id"] for s in manifest["scenarios"]}
    missing_ids = sorted(wanted_ids - known_ids)
    if missing_ids:
        raise ManifestError(
            f"unknown scenario id(s): {', '.join(missing_ids)} "
            f"(available: {', '.join(sorted(known_ids))})"
        )

    selected: list[dict[str, Any]] = []
    for sc in manifest["scenarios"]:
        if wanted_ids:
            if sc["id"] not in wanted_ids:
                continue
        elif tier_arg != "all":
            if sc["tier"] != int(tier_arg):
                continue
        eff_engines = [e for e in requested_engines if e in sc["engines"]]
        if not eff_engines:
            continue
        copy_sc = dict(sc)
        copy_sc["selected_engines"] = eff_engines
        selected.append(copy_sc)
    return selected


def engines_for_round(selected_engines: list[str], round_idx: int) -> list[str]:
    """Alternate engine ordering on even rounds to reduce cache/thermal order bias."""
    if round_idx % 2 == 0:
        return list(reversed(selected_engines))
    return list(selected_engines)


def isolated_paths(
    run_root: Path,
    engine: str,
    scenario_id: str,
    repo_id: str,
    round_idx: int,
) -> dict[str, Path]:
    """Return strictly isolated per-(engine, scenario, repo, round) directories."""
    base = run_root / "isolated" / engine / scenario_id / repo_id / f"r{round_idx}"
    return {
        "base": base,
        "wt1": base / "wt1",
        "wt2": base / "wt2",
        "derived_data": base / "DerivedData",
        "derived_data_wt2": base / "DerivedData-wt2",
        "spm_cache": base / "spm-cache",
        "spm_cloned": base / "spm-cloned",
        "spm_cache_wt2": base / "spm-cache-wt2",
        "spm_cloned_wt2": base / "spm-cloned-wt2",
        "cache_dir": base / "xcloom-cache",
        "artifacts": base / "artifacts",
    }


def isolated_env(cache_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env["XCLOOM_LOCAL_CACHE_DIR"] = str(cache_dir)
    env["XCLOOM_NO_GLOBAL_CAS"] = "1"
    if extra:
        env.update(extra)
    return env


def list_competing_processes(ps_output: str | None = None) -> list[str]:
    """Return active competing compiler/build processes (`swift-frontend`, `xcodebuild`)."""
    if ps_output is None:
        proc = subprocess.run(
            ["ps", "-Ao", "comm="],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return []
        ps_output = proc.stdout
    found: list[str] = []
    for line in ps_output.splitlines():
        name = Path(line.strip()).name
        if name in COMPETING_PROCESS_NAMES:
            found.append(name)
    return found


def wait_for_quiet_host(
    max_load: float,
    label: str,
    max_wait_secs: float = 600.0,
    poll_secs: float = 5.0,
) -> dict[str, Any]:
    """Wait until 1-minute host load < max_load and zero competing compiler processes run."""
    if max_load <= 0:
        return {"waited_secs": 0.0, "load_1m": os.getloadavg()[0], "competing": []}
    started = time.monotonic()
    while True:
        load_1m = os.getloadavg()[0]
        competing = list_competing_processes()
        if load_1m < max_load and not competing:
            return {
                "waited_secs": round(time.monotonic() - started, 2),
                "load_1m": round(load_1m, 2),
                "competing": [],
            }
        elapsed = time.monotonic() - started
        if elapsed >= max_wait_secs:
            raise RuntimeError(
                f"timed out waiting for quiet host before {label}: "
                f"load_1m={load_1m:.2f} (limit {max_load}), competing={competing}"
            )
        print(
            f"[orthogonal-bench] waiting ({label}): load_1m={load_1m:.2f} "
            f"(limit {max_load}), competing={len(competing)}",
            file=sys.stderr,
        )
        time.sleep(poll_secs)


def probe_xcode_mcp(bridge_cmd: list[str], timeout_secs: float = 4.0) -> tuple[bool, str]:
    """Probe whether `xcrun mcpbridge` reaches an active Xcode MCP session.

    Uses `Popen` and reads one newline-delimited JSON-RPC reply before closing
    stdin so long-lived stdio MCP bridges respond without premature EOF. Never
    fabricates availability: returns `(False, reason)` when Xcode MCP is
    missing, closed, or times out.
    """
    if not bridge_cmd:
        return False, "xcode-mcp bridge_cmd is empty"
    if shutil.which(bridge_cmd[0]) is None:
        return False, f"bridge binary '{bridge_cmd[0]}' not found in PATH"
    if bridge_cmd[:2] == ["xcrun", "mcpbridge"]:
        try:
            find_proc = subprocess.run(
                ["xcrun", "--find", "mcpbridge"],
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout_secs,
            )
        except subprocess.TimeoutExpired:
            return False, "xcrun --find mcpbridge timed out"
        if find_proc.returncode != 0:
            return False, f"xcrun --find mcpbridge failed: {find_proc.stderr.strip()}"

    init_req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "xcloom-orthogonal-bench", "version": "1.0"},
            },
        }
    ) + "\n"

    try:
        proc = subprocess.Popen(
            bridge_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
    except OSError as exc:
        return False, f"failed to launch {bridge_cmd[0]}: {exc}"

    deadline = time.monotonic() + timeout_secs
    try:
        assert proc.stdin is not None and proc.stdout is not None
        try:
            proc.stdin.write(init_req)
            proc.stdin.flush()
        except BrokenPipeError:
            pass

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False, "xcrun mcpbridge timed out waiting for an active Xcode MCP session"
            ready, _, _ = select.select([proc.stdout], [], [], remaining)
            if not ready:
                return False, "xcrun mcpbridge timed out waiting for an active Xcode MCP session"
            line = proc.stdout.readline()
            if not line:
                stderr_text = proc.stderr.read().strip() if proc.stderr else ""
                code = proc.poll()
                detail = stderr_text or (f"exit {code}" if code is not None else "EOF")
                return False, f"xcode-mcp unavailable: {detail}"
            stripped = line.strip()
            if not stripped:
                continue
            try:
                resp = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if not isinstance(resp, dict) or resp.get("id") != 1:
                continue
            if "result" in resp:
                return True, "active"
            if "error" in resp:
                return False, f"xcode-mcp initialize error: {resp['error']}"
    finally:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=1.0)


def build_sim_lease_acquire_cmd(
    xcloom_bin: str | Path,
    device_type: str,
    ttl_secs: int,
    stock: bool = False,
    owner_pid: int | None = None,
) -> list[str]:
    """Build an owner-PID-bound `xcloom sim lease` command (never `--ttl-only`)."""
    pid = os.getpid() if owner_pid is None else owner_pid
    cmd = [
        str(xcloom_bin),
        "sim",
        "lease",
        "--device-type",
        device_type,
        "--owner-pid",
        str(pid),
        "--ttl-secs",
        str(ttl_secs),
        "--json",
    ]
    if stock:
        cmd.append("--stock")
    return cmd


class SimulatorLeaseContext:
    """RAII simulator lease manager bound to this runner's PID (no orphaned TTL leases)."""

    def __init__(self, xcloom_bin: Path, device_type: str, ttl_secs: int) -> None:
        self.xcloom_bin = xcloom_bin
        self.device_type = device_type
        self.ttl_secs = ttl_secs
        self._leased: dict[str, tuple[str, float]] = {}  # mode -> (udid, boot_ms)

    def acquire(self, stock: bool = False) -> tuple[str, float]:
        mode = "stock" if stock else "slim"
        if mode in self._leased:
            return self._leased[mode]
        # Keep at most one simulator booted per bench run by releasing the other mode first.
        self.release_all()
        cmd = build_sim_lease_acquire_cmd(
            self.xcloom_bin,
            self.device_type,
            self.ttl_secs,
            stock=stock,
            owner_pid=os.getpid(),
        )
        t0 = time.perf_counter()
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=180)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if proc.returncode != 0:
            raise RuntimeError(
                f"sim lease ({mode}) failed (exit {proc.returncode}): "
                f"{(proc.stderr or proc.stdout).strip()}"
            )
        doc = parse_last_json_object(proc.stdout)
        udid = doc.get("udid") or (doc.get("lease") or {}).get("udid")
        if not isinstance(udid, str) or not udid:
            raise RuntimeError(f"sim lease ({mode}) JSON missing udid: {proc.stdout[:400]}")
        self._leased[mode] = (udid, elapsed_ms)
        return udid, elapsed_ms

    def release_all(self) -> None:
        for mode, (udid, _) in list(self._leased.items()):
            try:
                proc = subprocess.run(
                    [str(self.xcloom_bin), "sim", "lease", "--release", udid, "--json"],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=60,
                )
                if proc.returncode != 0:
                    detail = (proc.stderr or proc.stdout).strip() or f"exit {proc.returncode}"
                    print(
                        f"[orthogonal-bench] warning: failed to release sim lease {udid} ({mode}): {detail}",
                        file=sys.stderr,
                    )
            except Exception as exc:
                print(
                    f"[orthogonal-bench] warning: exception releasing sim lease {udid} ({mode}): {exc}",
                    file=sys.stderr,
                )
            finally:
                self._leased.pop(mode, None)

    def __enter__(self) -> SimulatorLeaseContext:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release_all()


def parse_last_json_object(text: str) -> dict[str, Any]:
    """Extract the last top-level JSON object from CLI stdout."""
    stripped = text.strip()
    if not stripped:
        return {}
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    decoder = json.JSONDecoder()
    last_obj: dict[str, Any] = {}
    idx = 0
    while idx < len(stripped):
        pos = stripped.find("{", idx)
        if pos == -1:
            break
        try:
            obj, end = decoder.raw_decode(stripped, pos)
            if isinstance(obj, dict):
                last_obj = obj
            idx = end
        except json.JSONDecodeError:
            idx = pos + 1
    return last_obj


def extract_build_telemetry(doc: dict[str, Any]) -> dict[str, Any]:
    cache_rep = doc.get("cache_report") or {}
    hits = cache_rep.get("hits")
    misses = cache_rep.get("misses")
    return {
        "engine_used": doc.get("engine") or doc.get("engine_used"),
        "engine_fallback_reason": doc.get("engine_fallback_reason"),
        "cache_hits": int(hits) if isinstance(hits, int) else None,
        "cache_misses": int(misses) if isinstance(misses, int) else None,
        "app_path": doc.get("app_path"),
    }


def extract_executed_test_count(
    engine: str,
    stdout: str,
    stderr: str,
    doc: dict[str, Any],
) -> int | None:
    """Return executed test count reported by `xcloom test` or `xcodebuild test`, or None if unparseable."""
    if engine == "direct" and doc:
        for key in ("tests_run", "executed", "total", "total_tests"):
            val = doc.get(key)
            if isinstance(val, int):
                return val
        if isinstance(doc.get("passed"), int) and isinstance(doc.get("failed"), int):
            return int(doc["passed"]) + int(doc["failed"])
        summary = doc.get("summary")
        if isinstance(summary, dict):
            for key in ("total", "executed", "tests_run"):
                val = summary.get(key)
                if isinstance(val, int):
                    return val
            if isinstance(summary.get("passed"), int) and isinstance(summary.get("failed"), int):
                return int(summary["passed"]) + int(summary["failed"])
        for list_key in ("tests", "results", "cases"):
            seq = doc.get(list_key)
            if isinstance(seq, list):
                return len(seq)

    combined = f"{stdout}\n{stderr}"
    # Swift Testing: "Test run with 1 test in 1 suite passed"
    st_matches = [int(m) for m in re.findall(r"Test run with (\d+) tests?\b", combined)]
    if st_matches:
        return sum(st_matches)
    # XCTest: "Executed 1 test, with 0 failures"
    xc_matches = [int(m) for m in re.findall(r"Executed (\d+) tests?\b", combined)]
    if xc_matches:
        return sum(xc_matches)
    return None


def find_built_app(
    config: str,
    search_roots: list[Path],
    scheme: str,
    known: dict[str, Path] | None = None,
) -> Path | None:
    """Locate a built `<scheme>.app` strictly matching `config` (Debug vs Release)."""
    cfg_key = config.lower()
    if known:
        cached = known.get(cfg_key)
        if cached and cached.exists():
            return cached
    for root in search_roots:
        if not root.exists():
            continue
        for candidate in sorted(root.rglob(f"{scheme}.app")):
            if candidate.is_dir() and cfg_key in str(candidate).lower():
                return candidate
    return None


def resolve_xcloom_binary(explicit: str | None) -> Path | None:
    if explicit:
        return Path(explicit).expanduser().resolve()
    for candidate in (
        REPO_ROOT / "target" / "release" / "xcloom",
        REPO_ROOT / "target" / "debug" / "xcloom",
    ):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which("xcloom")
    return Path(found).resolve() if found else None


def resolve_local_repo_path(manifest_path: Path, raw_path: str) -> Path:
    p = Path(raw_path)
    if p.is_absolute():
        return p
    from_repo = (REPO_ROOT / p).resolve()
    if from_repo.exists():
        return from_repo
    return (manifest_path.parent / p).resolve()


def container_args(repo_cfg: dict[str, Any], repo_dir: Path) -> list[str]:
    flag = "-workspace" if repo_cfg.get("container_kind") == "workspace" else "-project"
    rel = repo_cfg.get("container_path", f"{repo_cfg['scheme']}.xcodeproj")
    return [flag, str(repo_dir / rel)]


def classify_phase(
    engine: str,
    repo_cfg: dict[str, Any],
    phase: str,
) -> tuple[str, str | None]:
    """Classify a `(engine, repo, phase)` triple as `run`, `unavailable`, or `not_applicable`.

    Raises `ValueError` on any unknown phase or engine (never falls through silently).
    """
    if phase not in ALL_KNOWN_PHASES:
        raise ValueError(f"unsupported phase {phase!r} for engine {engine!r}")
    if phase == "add_file_regen_incremental" and not repo_cfg.get("generator"):
        return "not_applicable", "repo does not declare a project generator (no project.yml)"
    if engine == "xcode-mcp":
        return "unavailable", "xcode-mcp bridge requires active Xcode GUI session"
    if engine == "xcodebuild":
        if phase in XCODEBUILD_UNAVAILABLE_REASONS:
            return "unavailable", XCODEBUILD_UNAVAILABLE_REASONS[phase]
        if phase in XCODEBUILD_SUPPORTED_PHASES:
            return "run", None
        raise ValueError(f"unsupported phase {phase!r} for engine 'xcodebuild'")
    if engine == "direct":
        if phase in DIRECT_SUPPORTED_PHASES:
            return "run", None
        raise ValueError(f"unsupported phase {phase!r} for engine 'direct'")
    raise ValueError(f"unsupported engine {engine!r}")


def build_parallel_build_worker_cmd(
    engine: str,
    engine_flag: str,
    repo_cfg: dict[str, Any],
    work_dir: Path,
    xcloom_bin: str,
    destination: str,
) -> list[str]:
    scheme = repo_cfg["scheme"]
    if engine == "direct":
        return [
            xcloom_bin,
            "build",
            "--local",
            "--engine",
            engine_flag,
            "--repo",
            str(work_dir),
            "--scheme",
            scheme,
            "--platform",
            "ios-simulator",
            "--json",
        ]
    if engine == "xcodebuild":
        return (
            ["xcodebuild"]
            + container_args(repo_cfg, work_dir)
            + [
                "-scheme",
                scheme,
                "-destination",
                destination,
                "-derivedDataPath",
                str(work_dir / "DerivedData"),
                "-packageCachePath",
                str(work_dir / "spm-cache"),
                "-clonedSourcePackagesDirPath",
                str(work_dir / "spm-cloned"),
                "-configuration",
                "Debug",
                "CODE_SIGNING_ALLOWED=NO",
                "ARCHS=arm64",
                "ONLY_ACTIVE_ARCH=YES",
                "build",
            ]
        )
    raise ValueError(f"parallel_build_xcodegen_3x unsupported for engine {engine!r}")


def build_parallel_sim_worker_cmd(
    engine_flag: str,
    repo_cfg: dict[str, Any],
    work_dir: Path,
    xcloom_bin: str,
) -> list[str]:
    return [
        xcloom_bin,
        "test",
        "--local",
        "--engine",
        engine_flag,
        "--repo",
        str(work_dir),
        "--scheme",
        repo_cfg["scheme"],
        "--filter",
        repo_cfg.get("unit_test_filter", ""),
        "--shutdown-after",
        "--json",
    ]


def plan_phase_command(
    engine: str,
    scenario: dict[str, Any],
    repo_id: str,
    repo_cfg: dict[str, Any],
    phase: str,
    paths: dict[str, Path],
    xcloom_bin: str,
    destination: str,
    engine_cfg: dict[str, Any] | None = None,
    defaults: dict[str, Any] | None = None,
) -> list[str] | None:
    """Return the exact command planned for a phase, or None when unavailable/not_applicable.

    Raises `ValueError` on any unknown phase or engine (never silently falls through).
    """
    status, _ = classify_phase(engine, repo_cfg, phase)
    if status != "run":
        return None

    scheme = repo_cfg["scheme"]
    wt1 = str(paths["wt1"])
    wt2 = str(paths["wt2"])
    dd = str(paths["derived_data"])
    spm_flags_wt1 = [
        "-packageCachePath",
        str(paths["spm_cache"]),
        "-clonedSourcePackagesDirPath",
        str(paths["spm_cloned"]),
    ]
    spm_flags_wt2 = [
        "-packageCachePath",
        str(paths["spm_cache_wt2"]),
        "-clonedSourcePackagesDirPath",
        str(paths["spm_cloned_wt2"]),
    ]

    if engine == "xcodebuild":
        base_xb = (
            ["xcodebuild"]
            + container_args(repo_cfg, paths["wt1"])
            + [
                "-scheme",
                scheme,
                "-destination",
                destination,
                "-derivedDataPath",
                dd,
            ]
            + spm_flags_wt1
            + [
                "CODE_SIGNING_ALLOWED=NO",
                "ARCHS=arm64",
                "ONLY_ACTIVE_ARCH=YES",
            ]
        )
        if phase in {
            "cold",
            "noop_stamp_skip",
            "noop",
            "one_line_body_edit",
            "metal_cold_build",
            "metal_warm_rebuild",
            "metal_edit_rebuild",
        }:
            return base_xb + ["-configuration", "Debug", "build"]
        if phase == "wt2_cas_hit":
            return (
                ["xcodebuild"]
                + container_args(repo_cfg, paths["wt2"])
                + [
                    "-scheme",
                    scheme,
                    "-destination",
                    destination,
                    "-derivedDataPath",
                    str(paths["derived_data_wt2"]),
                ]
                + spm_flags_wt2
                + [
                    "-configuration",
                    "Debug",
                    "CODE_SIGNING_ALLOWED=NO",
                    "ARCHS=arm64",
                    "ONLY_ACTIVE_ARCH=YES",
                    "build",
                ]
            )
        if phase == "add_file_regen_incremental":
            gen = repo_cfg["generator"]
            xb_cmd = shlex.join(base_xb + ["-configuration", "Debug", "build"])
            return ["sh", "-c", f"{gen} && {xb_cmd}"]
        if phase == "release_build":
            return base_xb + ["-configuration", "Release", "build"]
        if phase == "single_swift_testing":
            return (
                ["xcodebuild"]
                + container_args(repo_cfg, paths["wt1"])
                + [
                    "-scheme",
                    scheme,
                    "-destination",
                    "platform=iOS Simulator,id=<leased_slim_udid>",
                    "-derivedDataPath",
                    dd,
                ]
                + spm_flags_wt1
                + [
                    "CODE_SIGNING_ALLOWED=NO",
                    "ARCHS=arm64",
                    "ONLY_ACTIVE_ARCH=YES",
                    "-configuration",
                    "Debug",
                    f"-only-testing:{repo_cfg.get('unit_test_filter', scheme + 'Tests')}",
                    "test",
                ]
            )
        if phase == "standalone_ui_testing":
            return (
                ["xcodebuild"]
                + container_args(repo_cfg, paths["wt1"])
                + [
                    "-scheme",
                    scheme,
                    "-destination",
                    "platform=iOS Simulator,id=<leased_stock_udid>",
                    "-derivedDataPath",
                    dd,
                ]
                + spm_flags_wt1
                + [
                    "CODE_SIGNING_ALLOWED=NO",
                    "ARCHS=arm64",
                    "ONLY_ACTIVE_ARCH=YES",
                    "-configuration",
                    "Debug",
                    f"-only-testing:{repo_cfg.get('ui_test_filter', scheme + 'UITests')}",
                    "test",
                ]
            )
        if phase == "parallel_build_xcodegen_3x":
            return build_parallel_build_worker_cmd(
                engine="xcodebuild",
                engine_flag="xcodebuild",
                repo_cfg=repo_cfg,
                work_dir=paths["base"] / "pwt1",
                xcloom_bin=xcloom_bin,
                destination=destination,
            )
        if phase == "archive_and_pack":
            return (
                ["xcodebuild"]
                + container_args(repo_cfg, paths["wt1"])
                + [
                    "-scheme",
                    scheme,
                    "-destination",
                    "generic/platform=iOS",
                    "-derivedDataPath",
                    dd,
                ]
                + spm_flags_wt1
                + [
                    "CODE_SIGNING_ALLOWED=NO",
                    "ARCHS=arm64",
                    "ONLY_ACTIVE_ARCH=YES",
                    "-configuration",
                    "Release",
                    "-archivePath",
                    str(paths["artifacts"] / f"{scheme}.xcarchive"),
                    "archive",
                ]
            )
        raise ValueError(f"unsupported phase {phase!r} for engine 'xcodebuild'")

    # engine == "direct" (xcloom)
    engine_flag = str((engine_cfg or {}).get("engine_flag") or "direct")
    dfl = defaults or {}
    sim_device_type = str(dfl.get("sim_device_type", "iPhone"))
    sim_ttl = int(dfl.get("sim_lease_ttl_secs", 900))

    if phase in {
        "cold",
        "noop_stamp_skip",
        "noop",
        "one_line_body_edit",
        "add_file_regen_incremental",
        "metal_cold_build",
        "metal_warm_rebuild",
        "metal_edit_rebuild",
    }:
        return [
            xcloom_bin,
            "build",
            "--local",
            "--engine",
            engine_flag,
            "--repo",
            wt1,
            "--scheme",
            scheme,
            "--platform",
            "ios-simulator",
            "--json",
        ]
    if phase == "wt2_cas_hit":
        return [
            xcloom_bin,
            "build",
            "--local",
            "--engine",
            engine_flag,
            "--repo",
            wt2,
            "--scheme",
            scheme,
            "--platform",
            "ios-simulator",
            "--json",
        ]
    if phase == "release_build":
        return [
            xcloom_bin,
            "build",
            "--local",
            "--engine",
            engine_flag,
            "--repo",
            wt1,
            "--scheme",
            scheme,
            "--platform",
            "ios-simulator",
            "--configuration",
            "Release",
            "--json",
        ]
    if phase == "xray":
        return [xcloom_bin, "xray", "<built_release_app>", "--json"]
    if phase == "preflight":
        return [
            xcloom_bin,
            "preflight",
            "<built_release_app>",
            "--method",
            "app-store",
            "--simulator-precheck",
            "--json",
        ]
    if phase == "codesign_verify":
        return ["codesign", "--verify", "--deep", "--strict", "<built_release_app>"]
    if phase == "single_swift_testing":
        return [
            xcloom_bin,
            "test",
            "--local",
            "--engine",
            engine_flag,
            "--repo",
            wt1,
            "--scheme",
            scheme,
            "--filter",
            repo_cfg.get("unit_test_filter", ""),
            "--udid",
            "<leased_slim_udid>",
            "--json",
        ]
    if phase == "standalone_ui_testing":
        # Standalone bundle.ui-testing targets intentionally delegate via `--engine auto`.
        return [
            xcloom_bin,
            "test",
            "--local",
            "--engine",
            "auto",
            "--repo",
            wt1,
            "--scheme",
            scheme,
            "--filter",
            repo_cfg.get("ui_test_filter", ""),
            "--udid",
            "<leased_stock_udid>",
            "--json",
        ]
    if phase == "slim_lease_boot":
        return build_sim_lease_acquire_cmd(
            xcloom_bin, sim_device_type, sim_ttl, stock=False, owner_pid=os.getpid()
        )
    if phase == "daemon_tree_latency":
        return [xcloom_bin, "sim", "snapshot", "--udid", "<leased_slim_udid>", "--json"]
    if phase == "daemon_tap_latency":
        return [xcloom_bin, "sim", "tap", "id:submit_form_btn", "--udid", "<leased_slim_udid>", "--json"]
    if phase == "daemon_screenshot_latency":
        return [
            xcloom_bin,
            "sim",
            "screenshot",
            str(paths["artifacts"] / "daemon-shot.png"),
            "--udid",
            "<leased_slim_udid>",
            "--json",
        ]
    if phase == "matrix_4state_probe":
        return [
            xcloom_bin,
            "matrix",
            "--app",
            "<built_debug_app>",
            "--bundle-id",
            repo_cfg.get("bundle_id", ""),
            "--out",
            str(paths["artifacts"] / "matrix"),
            "--json",
        ]
    if phase == "diff_ui_compare":
        return [
            xcloom_bin,
            "diff-ui",
            "--base-dir",
            str(paths["artifacts"] / "matrix-base"),
            "--head-dir",
            str(paths["artifacts"] / "matrix"),
            "--out-dir",
            str(paths["artifacts"] / "diff-ui"),
            "--json",
        ]
    if phase == "ux_explore_animated_cow":
        return [
            xcloom_bin,
            "ux",
            "explore",
            "--app",
            "<built_debug_app>",
            "--bundle-id",
            repo_cfg.get("bundle_id", ""),
            "--udid",
            "<leased_slim_udid>",
            "--out",
            str(paths["artifacts"] / "ux-explore"),
            "--max-depth",
            "2",
            "--max-nodes",
            "6",
            "--max-edges",
            "8",
            "--json",
        ]
    if phase == "ux_report_html_pack":
        return [
            xcloom_bin,
            "ux",
            "report",
            str(paths["artifacts"] / "ux-explore" / "ux-graph.json"),
            "--out",
            str(paths["artifacts"] / "ux-report"),
            "--repro-pack",
            str(paths["artifacts"] / "ux-report" / "showcase.uxpack.tar.gz"),
            "--json",
        ]
    if phase == "ux_verify_pack":
        return [
            xcloom_bin,
            "ux",
            "verify-pack",
            str(paths["artifacts"] / "ux-report" / "showcase.uxpack.tar.gz"),
            "--json",
        ]
    if phase == "parallel_build_xcodegen_3x":
        return build_parallel_build_worker_cmd(
            engine="direct",
            engine_flag=engine_flag,
            repo_cfg=repo_cfg,
            work_dir=paths["base"] / "pwt1",
            xcloom_bin=xcloom_bin,
            destination=destination,
        )
    if phase == "parallel_sim_lease_test_2x":
        return build_parallel_sim_worker_cmd(
            engine_flag=engine_flag,
            repo_cfg=repo_cfg,
            work_dir=paths["base"] / "simwt1",
            xcloom_bin=xcloom_bin,
        )
    if phase == "hot_patch_dylib_1line":
        return [
            xcloom_bin,
            "hot",
            "--local",
            "--engine",
            engine_flag,
            "--repo",
            wt1,
            "--scheme",
            scheme,
            "--file",
            repo_cfg.get("edit_file", ""),
            "--platform",
            "ios-simulator",
            "--json",
        ]
    if phase == "archive_and_pack":
        return [
            xcloom_bin,
            "archive",
            "--local",
            "--engine",
            engine_flag,
            "--repo",
            wt1,
            "--scheme",
            scheme,
            "--platform",
            "ios",
            "--adhoc-inspect",
            # Earlier phases edit and add files in wt1; archive that working tree as it is.
            "--dirty",
            "--archive-out",
            str(paths["artifacts"] / f"{scheme}.xcarchive"),
            "--overwrite",
            "--json",
        ]
    raise ValueError(f"unsupported phase {phase!r} for engine 'direct'")


def build_execution_plan(
    manifest: dict[str, Any],
    selected: list[dict[str, Any]],
    rounds: int,
    run_root: Path,
    xcloom_bin: str,
) -> list[dict[str, Any]]:
    defaults = manifest.get("defaults", {})
    destination = defaults.get("destination", "generic/platform=iOS Simulator")
    plan: list[dict[str, Any]] = []
    for sc in selected:
        for repo_id in sc["repos"]:
            repo_cfg = manifest["repos"][repo_id]
            for engine in sc["selected_engines"]:
                eng_cfg = manifest["engines"][engine]
                paths = isolated_paths(run_root, engine, sc["id"], repo_id, 1)
                phase_cmds = []
                for phase in sc["phases"]:
                    status, reason = classify_phase(engine, repo_cfg, phase)
                    cmd = plan_phase_command(
                        engine=engine,
                        scenario=sc,
                        repo_id=repo_id,
                        repo_cfg=repo_cfg,
                        phase=phase,
                        paths=paths,
                        xcloom_bin=xcloom_bin,
                        destination=destination,
                        engine_cfg=eng_cfg,
                        defaults=defaults,
                    )
                    entry: dict[str, Any] = {
                        "phase": phase,
                        "status": status,
                        "timeout_secs": phase_timeout_secs(phase),
                        "command": cmd,
                    }
                    if reason:
                        entry["reason"] = reason
                    phase_cmds.append(entry)
                plan.append(
                    {
                        "scenario_id": sc["id"],
                        "tier": sc["tier"],
                        "title": sc.get("title", sc["id"]),
                        "repo_id": repo_id,
                        "engine": engine,
                        "rounds": rounds,
                        "requires_simulator": bool(sc.get("requires_simulator", False)),
                        "isolated_derived_data": str(paths["derived_data"]),
                        "isolated_cache_dir": str(paths["cache_dir"]),
                        "isolated_spm_cache": str(paths["spm_cache"]),
                        "phases": phase_cmds,
                    }
                )
    return plan


def ensure_shared_git_cache(
    repo_id: str,
    repo_cfg: dict[str, Any],
    shared_cache_root: Path,
    project_root: Path | None,
) -> Path:
    """Clone a remote OSS repo once into a shared cache dir (reusing `--project-root` when present)."""
    if project_root:
        existing = project_root / repo_id
        if existing.is_dir():
            return existing
    cached = shared_cache_root / repo_id
    if cached.is_dir():
        return cached
    shared_cache_root.mkdir(parents=True, exist_ok=True)
    clone_cmd = ["git", "clone", "--no-checkout"]
    if repo_cfg.get("submodules"):
        clone_cmd.append("--recurse-submodules")
    clone_cmd.extend([repo_cfg["url"], str(cached)])
    subprocess.run(clone_cmd, check=True, capture_output=True, text=True, timeout=600)
    return cached


def prepare_repo_checkout(
    manifest_path: Path,
    repo_id: str,
    repo_cfg: dict[str, Any],
    dest_dir: Path,
    project_root: Path | None,
    shared_cache_root: Path,
) -> None:
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    if repo_cfg["kind"] == "local":
        src = resolve_local_repo_path(manifest_path, repo_cfg["path"])
        if not src.is_dir():
            raise RuntimeError(f"local fixture directory missing for '{repo_id}': {src}")
        shutil.copytree(src, dest_dir, ignore=LOCAL_COPY_IGNORE)
    else:
        commit = repo_cfg["commit"]
        source_clone = ensure_shared_git_cache(repo_id, repo_cfg, shared_cache_root, project_root)
        subprocess.run(
            ["git", "clone", "--no-checkout", str(source_clone), str(dest_dir)],
            check=True,
            capture_output=True,
            text=True,
            timeout=300,
        )
        subprocess.run(
            ["git", "-C", str(dest_dir), "checkout", "--detach", commit],
            check=True,
            capture_output=True,
            text=True,
            timeout=300,
        )
        if repo_cfg.get("submodules"):
            subprocess.run(
                ["git", "-C", str(dest_dir), "submodule", "update", "--init", "--recursive"],
                check=True,
                capture_output=True,
                text=True,
                timeout=600,
            )
    if repo_cfg.get("prep_cmd"):
        subprocess.run(
            ["sh", "-c", repo_cfg["prep_cmd"]],
            cwd=dest_dir,
            check=True,
            capture_output=True,
            text=True,
            timeout=300,
        )
    if repo_cfg.get("generator"):
        subprocess.run(
            ["sh", "-c", repo_cfg["generator"]],
            cwd=dest_dir,
            check=True,
            capture_output=True,
            text=True,
            timeout=180,
        )


def cleanup_round_worktrees(paths: dict[str, Path]) -> None:
    """Delete heavy per-round worktrees, DerivedData, and SwiftPM caches while keeping artifacts."""
    base = paths["base"]
    for key in (
        "wt1",
        "wt2",
        "derived_data",
        "derived_data_wt2",
        "spm_cache",
        "spm_cloned",
        "spm_cache_wt2",
        "spm_cloned_wt2",
    ):
        target = paths.get(key)
        if target and target.exists():
            shutil.rmtree(target, ignore_errors=True)
    if base.is_dir():
        for child in base.iterdir():
            if child.name.startswith(("pwt", "simwt")) and child.is_dir():
                shutil.rmtree(child, ignore_errors=True)


def apply_one_line_swift_edit(repo_dir: Path, rel_file: str, tag: str) -> None:
    target = repo_dir / rel_file
    if not target.is_file():
        raise RuntimeError(f"edit_file not found: {target}")
    orig = target.read_text(encoding="utf-8")
    target.write_text(
        orig + f"\nprivate let _xcloomBenchMarker_{tag} = \"{tag}\"\n",
        encoding="utf-8",
    )


def apply_one_line_metal_edit(repo_dir: Path, rel_file: str, tag: str) -> None:
    target = repo_dir / rel_file
    if not target.is_file():
        raise RuntimeError(f"metal_file not found: {target}")
    orig = target.read_text(encoding="utf-8")
    target.write_text(orig + f"\n// xcloom-bench-metal-{tag}\n", encoding="utf-8")


def run_timed_cmd(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str],
    timeout_secs: float = BUILD_PHASE_TIMEOUT_SECS,
) -> tuple[float, int, str, str]:
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout_secs,
        )
    except subprocess.TimeoutExpired:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return elapsed_ms, 124, "", f"command timed out after {timeout_secs:.0f}s"
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return elapsed_ms, proc.returncode, proc.stdout, proc.stderr


def execute_scenario_round(
    manifest_path: Path,
    manifest: dict[str, Any],
    scenario: dict[str, Any],
    repo_id: str,
    engine: str,
    round_idx: int,
    run_root: Path,
    xcloom_bin: Path,
    project_root: Path | None,
    sim_ctx: SimulatorLeaseContext,
    mcp_status: tuple[bool, str],
    bucket: dict[tuple[str, str, str, str], PhaseMeasurement],
    keep_worktrees: bool = False,
) -> None:
    sc_id = scenario["id"]
    tier = scenario["tier"]
    repo_cfg = manifest["repos"][repo_id]
    eng_cfg = manifest["engines"][engine]
    engine_flag = str(eng_cfg.get("engine_flag") or "direct")
    defaults = manifest.get("defaults", {})
    destination = defaults.get("destination", "generic/platform=iOS Simulator")
    shared_cache_root = run_root / "repo-cache"

    def get_rec(phase: str) -> PhaseMeasurement:
        key = (sc_id, repo_id, engine, phase)
        if key not in bucket:
            bucket[key] = PhaseMeasurement(
                scenario_id=sc_id,
                tier=tier,
                repo_id=repo_id,
                engine=engine,
                phase=phase,
                status="ok",
            )
        return bucket[key]

    if engine == "xcode-mcp":
        ok, reason = mcp_status
        for phase in scenario["phases"]:
            rec = get_rec(phase)
            rec.status = "unavailable"
            rec.reason = (
                reason
                if not ok
                else "xcode-mcp bridge active; scenario runner uses CLI automation only"
            )
        return

    paths = isolated_paths(run_root, engine, sc_id, repo_id, round_idx)
    paths["artifacts"].mkdir(parents=True, exist_ok=True)
    paths["cache_dir"].mkdir(parents=True, exist_ok=True)
    paths["derived_data"].mkdir(parents=True, exist_ok=True)
    paths["spm_cache"].mkdir(parents=True, exist_ok=True)
    paths["spm_cloned"].mkdir(parents=True, exist_ok=True)
    env = isolated_env(paths["cache_dir"])

    try:
        prepare_repo_checkout(
            manifest_path, repo_id, repo_cfg, paths["wt1"], project_root, shared_cache_root
        )
        if any(p == "wt2_cas_hit" for p in scenario["phases"]):
            prepare_repo_checkout(
                manifest_path, repo_id, repo_cfg, paths["wt2"], project_root, shared_cache_root
            )

        built_apps: dict[str, Path] = {}
        search_roots = [paths["derived_data"], paths["wt1"] / ".xcloom"]
        daemon_app_launched = False

        def record_cmd(
            phase: str,
            cmd: list[str],
            cwd: Path,
            build_config: str | None = None,
            check_test_count: bool = False,
            allow_engine_fallback: bool = False,
        ) -> dict[str, Any]:
            rec = get_rec(phase)
            elapsed_ms, code, stdout, stderr = run_timed_cmd(
                cmd, cwd, env, timeout_secs=phase_timeout_secs(phase)
            )
            if code != 0:
                rec.status = "failed"
                rec.reason = (stderr or stdout).strip()[:300] or f"exit {code}"
                return {}
            doc = parse_last_json_object(stdout)
            if doc:
                tel = extract_build_telemetry(doc)
                if tel["engine_used"]:
                    rec.engine_used = str(tel["engine_used"])
                if tel["engine_fallback_reason"]:
                    rec.engine_fallback_reason = str(tel["engine_fallback_reason"])
                if tel["cache_hits"] is not None:
                    rec.cache_hits = tel["cache_hits"]
                if tel["cache_misses"] is not None:
                    rec.cache_misses = tel["cache_misses"]
                if tel["app_path"] and build_config:
                    built_apps[build_config.lower()] = Path(tel["app_path"])
                if (
                    engine == "direct"
                    and not allow_engine_fallback
                    and (
                        tel["engine_fallback_reason"]
                        or (
                            tel["engine_used"]
                            and "xcodebuild" in str(tel["engine_used"]).lower()
                        )
                    )
                ):
                    rec.status = "fallback"
                    rec.fallback_samples_ms.append(elapsed_ms)
                    rec.reason = (
                        tel["engine_fallback_reason"]
                        or f"unexpected fallback to {tel['engine_used']}"
                    )
                    return doc
            if check_test_count:
                executed = extract_executed_test_count(engine, stdout, stderr, doc)
                rec.tests_executed = executed
                if executed is not None and executed <= 0:
                    rec.status = "failed"
                    rec.reason = "0 tests executed (test filter matched no test cases)"
                    return doc
            rec.samples_ms.append(elapsed_ms)
            return doc

        def ensure_debug_app() -> Path | None:
            app = find_built_app("Debug", search_roots, repo_cfg["scheme"], built_apps)
            if app:
                return app
            bcmd = plan_phase_command(
                "direct",
                scenario,
                repo_id,
                repo_cfg,
                "cold",
                paths,
                str(xcloom_bin),
                destination,
                engine_cfg=manifest["engines"].get("direct"),
                defaults=defaults,
            )
            assert bcmd is not None
            bdoc = record_cmd("_prep_debug_build", bcmd, paths["wt1"], build_config="Debug")
            if bdoc.get("app_path"):
                built_apps["debug"] = Path(bdoc["app_path"])
            return find_built_app("Debug", search_roots, repo_cfg["scheme"], built_apps)

        for phase in scenario["phases"]:
            status, reason = classify_phase(engine, repo_cfg, phase)
            if status != "run":
                rec = get_rec(phase)
                rec.status = status
                rec.reason = reason
                continue

            if phase == "archive_and_pack":
                rec = get_rec(phase)
                rec.note = (
                    "adhoc-signed direct .xcarchive (--adhoc-inspect)"
                    if engine == "direct"
                    else "unsigned xcodebuild .xcarchive (CODE_SIGNING_ALLOWED=NO)"
                )

            if phase == "one_line_body_edit" and repo_cfg.get("edit_file"):
                apply_one_line_swift_edit(paths["wt1"], repo_cfg["edit_file"], f"r{round_idx}")
            elif phase == "add_file_regen_incremental":
                add_dir = paths["wt1"] / repo_cfg.get("add_file_dir", "App")
                if not add_dir.is_dir():
                    raise RuntimeError(
                        f"configured add_file_dir does not exist for '{repo_id}': {add_dir}"
                    )
                (add_dir / f"BenchAddedR{round_idx}.swift").write_text(
                    f"enum BenchAddedR{round_idx} {{ static let value = {round_idx} }}\n",
                    encoding="utf-8",
                )
            elif phase == "metal_edit_rebuild" and repo_cfg.get("metal_file"):
                apply_one_line_metal_edit(paths["wt1"], repo_cfg["metal_file"], f"r{round_idx}")
            elif phase == "hot_patch_dylib_1line" and repo_cfg.get("edit_file"):
                base_cmd = plan_phase_command(
                    engine,
                    scenario,
                    repo_id,
                    repo_cfg,
                    "cold",
                    paths,
                    str(xcloom_bin),
                    destination,
                    engine_cfg=eng_cfg,
                    defaults=defaults,
                )
                assert base_cmd is not None
                _, prep_code, prep_out, prep_err = run_timed_cmd(
                    base_cmd, paths["wt1"], env, timeout_secs=BUILD_PHASE_TIMEOUT_SECS
                )
                if prep_code != 0:
                    rec = get_rec(phase)
                    rec.status = "failed"
                    rec.reason = f"baseline build before hot-patch failed: {(prep_err or prep_out).strip()[:200]}"
                    continue
                apply_one_line_swift_edit(paths["wt1"], repo_cfg["edit_file"], f"hot_r{round_idx}")
            elif phase == "slim_lease_boot":
                rec = get_rec(phase)
                sim_ctx.release_all()
                daemon_app_launched = False
                _, boot_ms = sim_ctx.acquire(stock=False)
                rec.samples_ms.append(boot_ms)
                continue
            elif phase in {"daemon_tree_latency", "daemon_tap_latency", "daemon_screenshot_latency"}:
                rec = get_rec(phase)
                udid, _ = sim_ctx.acquire(stock=False)
                if not daemon_app_launched and repo_cfg.get("bundle_id"):
                    app = ensure_debug_app()
                    if not app:
                        raise RuntimeError("debug .app artifact unavailable for daemon launch")
                    _, inst_code, inst_out, inst_err = run_timed_cmd(
                        [str(xcloom_bin), "sim", "install", str(app), "--udid", udid],
                        paths["wt1"],
                        env,
                        timeout_secs=TEST_SIM_PHASE_TIMEOUT_SECS,
                    )
                    if inst_code != 0:
                        raise RuntimeError(
                            f"sim install failed: {(inst_err or inst_out).strip()[:200]}"
                        )
                    _, launch_code, launch_out, launch_err = run_timed_cmd(
                        [
                            str(xcloom_bin),
                            "sim",
                            "launch",
                            repo_cfg["bundle_id"],
                            "--udid",
                            udid,
                            "--json",
                        ],
                        paths["wt1"],
                        env,
                        timeout_secs=TEST_SIM_PHASE_TIMEOUT_SECS,
                    )
                    if launch_code != 0:
                        raise RuntimeError(
                            f"sim launch failed: {(launch_err or launch_out).strip()[:200]}"
                        )
                    daemon_app_launched = True
                iters = int(scenario.get("daemon_iterations", 5))
                raw_cmd = plan_phase_command(
                    engine,
                    scenario,
                    repo_id,
                    repo_cfg,
                    phase,
                    paths,
                    str(xcloom_bin),
                    destination,
                    engine_cfg=eng_cfg,
                    defaults=defaults,
                )
                assert raw_cmd is not None
                cmd = [tok.replace("<leased_slim_udid>", udid) for tok in raw_cmd]
                for _ in range(iters):
                    ms, code, out, err = run_timed_cmd(
                        cmd, paths["wt1"], env, timeout_secs=TEST_SIM_PHASE_TIMEOUT_SECS
                    )
                    if code != 0:
                        rec.status = "failed"
                        rec.reason = (err or out).strip()[:300]
                        break
                    rec.samples_ms.append(ms)
                continue
            elif phase == "matrix_4state_probe":
                # `xcloom matrix` acquires and releases its own Shutdown slim simulator.
                sim_ctx.release_all()
                daemon_app_launched = False
            elif phase == "diff_ui_compare":
                base_dir = paths["artifacts"] / "matrix-base"
                head_dir = paths["artifacts"] / "matrix"
                if not base_dir.exists() and head_dir.is_dir():
                    shutil.copytree(head_dir, base_dir)
            elif phase == "parallel_build_xcodegen_3x":
                rec = get_rec(phase)
                workers = int(scenario.get("parallel_worktrees", 3))
                work_dirs = [paths["base"] / f"pwt{i + 1}" for i in range(workers)]
                for wd in work_dirs:
                    prepare_repo_checkout(
                        manifest_path, repo_id, repo_cfg, wd, project_root, shared_cache_root
                    )

                def run_build_worker(wd: Path) -> tuple[int, str]:
                    c = build_parallel_build_worker_cmd(
                        engine=engine,
                        engine_flag=engine_flag,
                        repo_cfg=repo_cfg,
                        work_dir=wd,
                        xcloom_bin=str(xcloom_bin),
                        destination=destination,
                    )
                    _, code, out, err = run_timed_cmd(
                        c, wd, env, timeout_secs=BUILD_PHASE_TIMEOUT_SECS
                    )
                    return code, (err or out).strip()[:200]

                t0 = time.perf_counter()
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    results = list(pool.map(run_build_worker, work_dirs))
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                failed = [msg for code, msg in results if code != 0]
                if failed:
                    rec.status = "failed"
                    rec.reason = "; ".join(failed)[:300]
                else:
                    rec.samples_ms.append(elapsed_ms)
                continue
            elif phase == "parallel_sim_lease_test_2x":
                rec = get_rec(phase)
                sim_ctx.release_all()
                daemon_app_launched = False
                workers = int(scenario.get("parallel_sim_workers", 2))
                work_dirs = [paths["base"] / f"simwt{i + 1}" for i in range(workers)]
                for wd in work_dirs:
                    prepare_repo_checkout(
                        manifest_path, repo_id, repo_cfg, wd, project_root, shared_cache_root
                    )

                def run_sim_worker(wd: Path) -> tuple[int, str]:
                    c = build_parallel_sim_worker_cmd(
                        engine_flag=engine_flag,
                        repo_cfg=repo_cfg,
                        work_dir=wd,
                        xcloom_bin=str(xcloom_bin),
                    )
                    _, code, out, err = run_timed_cmd(
                        c, wd, env, timeout_secs=TEST_SIM_PHASE_TIMEOUT_SECS
                    )
                    return code, (err or out).strip()[:200]

                t0 = time.perf_counter()
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    results = list(pool.map(run_sim_worker, work_dirs))
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                failed = [msg for code, msg in results if code != 0]
                if failed:
                    rec.status = "failed"
                    rec.reason = "; ".join(failed)[:300]
                else:
                    rec.samples_ms.append(elapsed_ms)
                continue

            raw_cmd = plan_phase_command(
                engine,
                scenario,
                repo_id,
                repo_cfg,
                phase,
                paths,
                str(xcloom_bin),
                destination,
                engine_cfg=eng_cfg,
                defaults=defaults,
            )
            assert raw_cmd is not None
            cmd = list(raw_cmd)
            if any("<built_release_app>" in tok for tok in cmd):
                app = find_built_app("Release", search_roots, repo_cfg["scheme"], built_apps)
                if not app:
                    rec = get_rec(phase)
                    rec.status = "failed"
                    rec.reason = "release .app artifact not found from prior release_build phase"
                    continue
                cmd = [tok.replace("<built_release_app>", str(app)) for tok in cmd]
            if any("<built_debug_app>" in tok for tok in cmd):
                app = ensure_debug_app()
                if not app:
                    rec = get_rec(phase)
                    rec.status = "failed"
                    rec.reason = "debug .app artifact unavailable"
                    continue
                cmd = [tok.replace("<built_debug_app>", str(app)) for tok in cmd]
            if any("<leased_slim_udid>" in tok for tok in cmd):
                udid, _ = sim_ctx.acquire(stock=False)
                cmd = [tok.replace("<leased_slim_udid>", udid) for tok in cmd]
            if any("<leased_stock_udid>" in tok for tok in cmd):
                udid, _ = sim_ctx.acquire(stock=True)
                cmd = [tok.replace("<leased_stock_udid>", udid) for tok in cmd]

            cwd = paths["wt2"] if phase == "wt2_cas_hit" else paths["wt1"]
            cfg_hint = (
                "Release"
                if phase == "release_build"
                else ("Debug" if phase in BUILD_PHASES else None)
            )
            record_cmd(
                phase,
                cmd,
                cwd,
                build_config=cfg_hint,
                check_test_count=(phase in {"single_swift_testing", "standalone_ui_testing"}),
                allow_engine_fallback=(phase == "standalone_ui_testing"),
            )
    finally:
        if not keep_worktrees:
            cleanup_round_worktrees(paths)


def render_summary_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = [
        f"# Orthogonal Benchmark Summary ({report['manifest_name']})",
        "",
        f"- Generated (UTC): `{report['generated_at_utc']}`",
        f"- Host: `{report['host']['platform']}` ({report['host']['machine']}, `{report['host']['cpu_count']}` cores)",
        f"- Rounds: `{report['rounds']}` | Tier filter: `{report['tier']}` | Engines: `{', '.join(report['engines'])}` | Alternating order: `{report.get('alternating_engine_order', True)}`",
        "",
        "| Tier | Scenario | Repo | Engine | Phase | Status | Median (ms) | Min-Max (ms) | p95 (ms) | Cache (H/M) | Notes |",
        "| --- | --- | --- | --- | --- | --- | ---: | ---: | ---: | --- | --- |",
    ]
    for row in report["results"]:
        med = f"{row['median_ms']:.1f}" if row["median_ms"] is not None else "n/a"
        mm = (
            f"{row['min_ms']:.1f}-{row['max_ms']:.1f}"
            if row["min_ms"] is not None and row["max_ms"] is not None
            else "n/a"
        )
        p95 = f"{row['p95_ms']:.1f}" if row["p95_ms"] is not None else "n/a"
        cache_str = (
            f"{row['cache_hits']}/{row['cache_misses']}"
            if row["cache_hits"] is not None or row["cache_misses"] is not None
            else "-"
        )
        notes_parts: list[str] = []
        if row.get("engine_used"):
            notes_parts.append(f"engine={row['engine_used']}")
        if row.get("engine_fallback_reason"):
            notes_parts.append(f"fallback={row['engine_fallback_reason']}")
        if row.get("tests_executed") is not None:
            notes_parts.append(f"tests={row['tests_executed']}")
        if row.get("note"):
            notes_parts.append(str(row["note"]).replace("|", "/"))
        if row.get("reason"):
            notes_parts.append(str(row["reason"]).replace("|", "/"))
        notes = "; ".join(notes_parts) if notes_parts else "-"
        lines.append(
            f"| T{row['tier']} | `{row['scenario_id']}` | `{row['repo_id']}` | "
            f"`{row['engine']}` | `{row['phase']}` | {row['status']} | "
            f"{med} | {mm} | {p95} | {cache_str} | {notes} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_reports(out_dir: Path, report: dict[str, Any]) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "results.json"
    md_path = out_dir / "summary.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_summary_markdown(report), encoding="utf-8")
    return json_path, md_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run or dry-run XCLoom's manifest-driven orthogonal benchmark matrix."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help=f"Path to benchmark manifest JSON (default: {DEFAULT_MANIFEST})",
    )
    parser.add_argument(
        "--tier",
        choices=["1", "2", "all"],
        default="1",
        help="Scenario tier to select: 1, 2, or all (default: 1)",
    )
    parser.add_argument(
        "--scenario",
        action="append",
        default=[],
        help="Explicit scenario ID(s) (comma-separated or repeatable; overrides --tier)",
    )
    parser.add_argument(
        "--engines",
        default="direct,xcodebuild",
        help="Comma-separated engines to compare (default: direct,xcodebuild; supports xcode-mcp)",
    )
    parser.add_argument(
        "--xcloom",
        default=None,
        help="Path to xcloom binary (defaults to target/release/xcloom, target/debug/xcloom, or PATH)",
    )
    parser.add_argument(
        "--rounds",
        type=int,
        default=3,
        help="Number of isolated rounds per scenario (default: 3)",
    )
    parser.add_argument(
        "--wait-load",
        type=float,
        default=15.0,
        help="Wait until 1-minute host load < MAX and zero competing builds run (0 disables; default: 15.0)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Directory to write results.json and summary.md",
    )
    parser.add_argument(
        "--project-root",
        type=Path,
        default=None,
        help="Optional local cache directory holding pre-cloned remote OSS repositories",
    )
    parser.add_argument(
        "--keep-worktrees",
        action="store_true",
        help="Retain per-round worktrees and DerivedData after each round (deleted by default to save disk space)",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="Validate manifest and list all matching scenarios without running builds",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate manifest and print exact isolated plan and commands without executing",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.rounds < 1:
        print("error: --rounds must be >= 1", file=sys.stderr)
        return 2

    manifest_path = args.manifest.expanduser().resolve()
    try:
        manifest = load_manifest(manifest_path)
        requested_engines = [e.strip() for e in args.engines.split(",") if e.strip()]
        if not requested_engines:
            raise ManifestError("--engines must specify at least one engine")
        selected = select_scenarios(manifest, args.tier, args.scenario, requested_engines)
    except ManifestError as exc:
        print(f"manifest error: {exc}", file=sys.stderr)
        return 2

    if args.list:
        print(f"Manifest: {manifest['name']} ({manifest_path})")
        for sc in selected:
            print(
                f"  T{sc['tier']}  {sc['id']:<28} repos={','.join(sc['repos']):<28} "
                f"engines={','.join(sc['selected_engines']):<26} phases={len(sc['phases'])}"
            )
        print(f"Total selected scenarios: {len(selected)}")
        return 0

    xcloom_path = resolve_xcloom_binary(args.xcloom)
    xcloom_str = str(xcloom_path) if xcloom_path else "xcloom"

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out_dir = (
        args.out_dir.expanduser().resolve()
        if args.out_dir
        else Path(tempfile.gettempdir()) / "xcloom-orthogonal-bench" / stamp
    )

    if args.dry_run:
        plan = build_execution_plan(
            manifest=manifest,
            selected=selected,
            rounds=args.rounds,
            run_root=out_dir / "work",
            xcloom_bin=xcloom_str,
        )
        print(
            json.dumps(
                {
                    "ok": True,
                    "dry_run": True,
                    "manifest": manifest["name"],
                    "manifest_path": str(manifest_path),
                    "tier": args.tier,
                    "engines": requested_engines,
                    "rounds": args.rounds,
                    "alternating_engine_order": True,
                    "scenario_count": len(selected),
                    "plan_entries": len(plan),
                    "plan": plan,
                },
                indent=2,
            )
        )
        return 0

    if not xcloom_path or not xcloom_path.is_file():
        print(
            "error: executable xcloom binary not found (pass --xcloom <path> or build target/release/xcloom)",
            file=sys.stderr,
        )
        return 1

    mcp_status = (False, "not requested")
    if "xcode-mcp" in requested_engines:
        bridge_cmd = manifest["engines"]["xcode-mcp"].get("bridge_cmd", ["xcrun", "mcpbridge"])
        mcp_status = probe_xcode_mcp(bridge_cmd)

    defaults = manifest.get("defaults", {})
    sim_device_type = str(defaults.get("sim_device_type", "iPhone"))
    sim_ttl = int(defaults.get("sim_lease_ttl_secs", 900))
    run_root = out_dir / "work"
    bucket: dict[tuple[str, str, str, str], PhaseMeasurement] = {}

    with SimulatorLeaseContext(xcloom_path, sim_device_type, sim_ttl) as sim_ctx:
        prev_sigint = signal.getsignal(signal.SIGINT)
        prev_sigterm = signal.getsignal(signal.SIGTERM)

        def _handle_signal(signum: int, _frame: Any) -> None:
            print(
                f"[orthogonal-bench] signal {signum} received; releasing simulator leases",
                file=sys.stderr,
            )
            sim_ctx.release_all()
            raise SystemExit(128 + signum)

        signal.signal(signal.SIGINT, _handle_signal)
        signal.signal(signal.SIGTERM, _handle_signal)
        try:
            for round_idx in range(1, args.rounds + 1):
                for sc in selected:
                    round_engines = engines_for_round(sc["selected_engines"], round_idx)
                    for repo_id in sc["repos"]:
                        for engine in round_engines:
                            try:
                                if engine != "xcode-mcp":
                                    wait_for_quiet_host(
                                        args.wait_load,
                                        f"r{round_idx}/{sc['id']}/{repo_id}/{engine}",
                                    )
                                execute_scenario_round(
                                    manifest_path=manifest_path,
                                    manifest=manifest,
                                    scenario=sc,
                                    repo_id=repo_id,
                                    engine=engine,
                                    round_idx=round_idx,
                                    run_root=run_root,
                                    xcloom_bin=xcloom_path,
                                    project_root=args.project_root,
                                    sim_ctx=sim_ctx,
                                    mcp_status=mcp_status,
                                    bucket=bucket,
                                    keep_worktrees=args.keep_worktrees,
                                )
                            except Exception as exc:
                                err_msg = str(exc)[:300]
                                print(
                                    f"[orthogonal-bench] error in r{round_idx}/{sc['id']}/{repo_id}/{engine}: {err_msg}",
                                    file=sys.stderr,
                                )
                                for phase in sc["phases"]:
                                    key = (sc["id"], repo_id, engine, phase)
                                    if key not in bucket:
                                        bucket[key] = PhaseMeasurement(
                                            scenario_id=sc["id"],
                                            tier=sc["tier"],
                                            repo_id=repo_id,
                                            engine=engine,
                                            phase=phase,
                                            status="error",
                                            reason=err_msg,
                                        )
                                    elif not bucket[key].samples_ms and bucket[key].status == "ok":
                                        bucket[key].status = "error"
                                        bucket[key].reason = err_msg
        finally:
            signal.signal(signal.SIGINT, prev_sigint)
            signal.signal(signal.SIGTERM, prev_sigterm)

    rows = [
        rec.summary_dict()
        for rec in bucket.values()
        if not rec.phase.startswith("_prep_")
    ]
    report = {
        "schema_version": 1,
        "manifest_name": manifest["name"],
        "manifest_path": str(manifest_path),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "tier": args.tier,
        "engines": requested_engines,
        "rounds": args.rounds,
        "alternating_engine_order": True,
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count() or 0,
        },
        "results": rows,
    }
    json_path, md_path = write_reports(out_dir, report)
    print(f"Wrote {json_path} and {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
