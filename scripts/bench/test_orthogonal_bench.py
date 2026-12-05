#!/usr/bin/env python3
"""Unit tests for the manifest-driven orthogonal benchmark harness."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "bench" / "orthogonal-bench.py"
PUBLIC_MANIFEST = REPO_ROOT / "benchmarks" / "public.json"

_SPEC = importlib.util.spec_from_file_location("orthogonal_bench", SCRIPT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
bench = importlib.util.module_from_spec(_SPEC)
sys.modules["orthogonal_bench"] = bench
_SPEC.loader.exec_module(bench)


class OrthogonalBenchTests(unittest.TestCase):
    def test_public_manifest_is_valid_orthogonal_and_open_source_clean(self) -> None:
        raw_text = PUBLIC_MANIFEST.read_text(encoding="utf-8")
        runner_text = SCRIPT_PATH.read_text(encoding="utf-8")
        # Ensure zero workstation-specific paths or private paths leak into git.
        for blob in (raw_text, runner_text):
            self.assertNotIn("/Volumes/", blob)
            self.assertNotIn("/Users/", blob)

        manifest = bench.load_manifest(PUBLIC_MANIFEST)
        self.assertEqual(manifest["engines"]["direct"]["engine_flag"], "direct")
        self.assertTrue(
            manifest["repos"]["bench-showcase"]["unit_test_filter"].endswith("()"),
            "Swift Testing filter must include trailing () for xcodebuild -only-testing",
        )
        self.assertTrue(manifest["repos"]["signal-ios"].get("submodules"))

        scenarios = manifest["scenarios"]
        tier1 = [s for s in scenarios if s["tier"] == 1]
        tier2 = [s for s in scenarios if s["tier"] == 2]
        self.assertEqual(len(tier1), 7)
        self.assertEqual(len(tier2), 3)

        ids = [s["id"] for s in scenarios]
        self.assertEqual(len(ids), len(set(ids)), "scenario IDs must be unique")

        # Verify local showcase fixture exists on disk with gitignore and Metal shader.
        showcase_path = bench.resolve_local_repo_path(
            PUBLIC_MANIFEST, manifest["repos"]["bench-showcase"]["path"]
        )
        self.assertTrue((showcase_path / "project.yml").is_file())
        self.assertTrue((showcase_path / ".xcloom.json").is_file())
        self.assertTrue((showcase_path / ".gitignore").is_file())
        self.assertTrue(
            (
                showcase_path
                / "Packages"
                / "ShowcaseShaders"
                / "Sources"
                / "ShowcaseShaders"
                / "RippleShader.metal"
            ).is_file()
        )

    def test_manifest_validation_rejects_duplicates_missing_repos_unpinned_and_unknown_phases(
        self,
    ) -> None:
        manifest = bench.load_manifest(PUBLIC_MANIFEST)

        dup = json.loads(json.dumps(manifest))
        dup["scenarios"].append(dict(dup["scenarios"][0]))
        with self.assertRaises(bench.ManifestError):
            bench.validate_manifest(dup)

        missing_repo = json.loads(json.dumps(manifest))
        missing_repo["scenarios"][0]["repos"] = ["does-not-exist"]
        with self.assertRaises(bench.ManifestError):
            bench.validate_manifest(missing_repo)

        unpinned = json.loads(json.dumps(manifest))
        unpinned["repos"]["food-truck"]["commit"] = "main"
        with self.assertRaises(bench.ManifestError):
            bench.validate_manifest(unpinned)

        unknown_phase = json.loads(json.dumps(manifest))
        unknown_phase["scenarios"][0]["phases"].append("invented_phase")
        with self.assertRaises(bench.ManifestError):
            bench.validate_manifest(unknown_phase)

        with self.assertRaises(bench.ManifestError):
            bench.select_scenarios(manifest, "all", [], ["nonexistent-engine"])

    def test_plan_phase_command_covers_all_scenarios_without_silent_fallthrough(self) -> None:
        manifest = bench.load_manifest(PUBLIC_MANIFEST)
        defaults = manifest["defaults"]
        destination = defaults["destination"]
        root = Path("/tmp/bench-plan-check")

        for sc in manifest["scenarios"]:
            for repo_id in sc["repos"]:
                repo_cfg = manifest["repos"][repo_id]
                for engine in sc["engines"]:
                    eng_cfg = manifest["engines"][engine]
                    paths = bench.isolated_paths(root, engine, sc["id"], repo_id, 1)
                    for phase in sc["phases"]:
                        status, reason = bench.classify_phase(engine, repo_cfg, phase)
                        cmd = bench.plan_phase_command(
                            engine=engine,
                            scenario=sc,
                            repo_id=repo_id,
                            repo_cfg=repo_cfg,
                            phase=phase,
                            paths=paths,
                            xcloom_bin="/usr/local/bin/xcloom",
                            destination=destination,
                            engine_cfg=eng_cfg,
                            defaults=defaults,
                        )
                        if status != "run":
                            self.assertIsNone(cmd)
                            self.assertTrue(reason)
                            continue
                        assert cmd is not None
                        joined = " ".join(cmd)
                        self.assertNotIn("xcodebuild ... build", joined)
                        self.assertNotEqual(cmd, ["/usr/local/bin/xcloom", "--version"])
                        self.assertNotIn("bash", cmd)
                        if engine == "xcodebuild":
                            self.assertIn("-packageCachePath", joined)
                            self.assertIn("-clonedSourcePackagesDirPath", joined)
                            if repo_cfg.get("container_kind") == "workspace":
                                self.assertIn("-workspace", joined)
                            else:
                                self.assertIn("-project", joined)
                        if engine == "direct":
                            if phase in {"cold", "release_build", "archive_and_pack", "hot_patch_dylib_1line"}:
                                self.assertIn("--engine direct", joined)
                            if phase == "standalone_ui_testing":
                                self.assertIn("--engine auto", joined)

        # Verify S2 xcodebuild gates are explicitly marked unavailable (never fall through to build).
        showcase = manifest["repos"]["bench-showcase"]
        for gate in ("xray", "preflight", "codesign_verify"):
            st, reason = bench.classify_phase("xcodebuild", showcase, gate)
            self.assertEqual(st, "unavailable")
            self.assertTrue(reason)

        # Verify food-truck (no generator) marks add_file_regen_incremental not_applicable.
        food_truck = manifest["repos"]["food-truck"]
        for eng in ("direct", "xcodebuild"):
            st, _ = bench.classify_phase(eng, food_truck, "add_file_regen_incremental")
            self.assertEqual(st, "not_applicable")

        # Verify unknown phases raise ValueError for both direct and xcodebuild.
        paths = bench.isolated_paths(root, "direct", "S1_xcodegen_lifecycle", "bench-showcase", 1)
        for eng in ("direct", "xcodebuild"):
            with self.assertRaises(ValueError):
                bench.plan_phase_command(
                    engine=eng,
                    scenario=manifest["scenarios"][0],
                    repo_id="bench-showcase",
                    repo_cfg=showcase,
                    phase="totally_unknown_phase",
                    paths=paths,
                    xcloom_bin="/usr/local/bin/xcloom",
                    destination=destination,
                )

    def test_find_built_app_separates_debug_and_release_strictly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            debug_app = root / "Build" / "Products" / "Debug-iphonesimulator" / "BenchShowcase.app"
            debug_app.mkdir(parents=True)

            # Must NEVER return a Debug .app when Release was requested!
            self.assertEqual(
                bench.find_built_app("Debug", [root], "BenchShowcase"),
                debug_app,
            )
            self.assertIsNone(bench.find_built_app("Release", [root], "BenchShowcase"))

            release_app = (
                root / "Build" / "Products" / "Release-iphonesimulator" / "BenchShowcase.app"
            )
            release_app.mkdir(parents=True)
            self.assertEqual(
                bench.find_built_app("Release", [root], "BenchShowcase"),
                release_app,
            )

    def test_sim_lease_command_uses_owner_pid_never_ttl_only(self) -> None:
        cmd = bench.build_sim_lease_acquire_cmd(
            "/usr/local/bin/xcloom", "iPhone", 900, stock=False, owner_pid=4242
        )
        self.assertNotIn("--ttl-only", cmd)
        self.assertIn("--owner-pid", cmd)
        self.assertEqual(cmd[cmd.index("--owner-pid") + 1], "4242")
        self.assertNotIn("--stock", cmd)

        stock_cmd = bench.build_sim_lease_acquire_cmd(
            "/usr/local/bin/xcloom", "iPhone", 900, stock=True, owner_pid=4242
        )
        self.assertIn("--stock", stock_cmd)
        self.assertNotIn("--ttl-only", stock_cmd)

    def test_probe_xcode_mcp_reads_jsonrpc_over_stdio_and_handles_errors(self) -> None:
        # Mock an active MCP server that reads 1 JSON-RPC initialize line and replies on stdout,
        # staying open until EOF/SIGTERM (simulating real stdio MCP servers).
        ok_script = (
            "import json, sys, time; "
            "req = json.loads(sys.stdin.readline()); "
            "print(json.dumps({'jsonrpc': '2.0', 'id': req['id'], 'result': {'capabilities': {}}}), flush=True); "
            "time.sleep(5)"
        )
        ok, reason = bench.probe_xcode_mcp([sys.executable, "-c", ok_script], timeout_secs=3.0)
        self.assertTrue(ok, reason)
        self.assertEqual(reason, "active")

        err_script = (
            "import json, sys; "
            "req = json.loads(sys.stdin.readline()); "
            "print(json.dumps({'jsonrpc': '2.0', 'id': req['id'], 'error': {'code': -1, 'message': 'no session'}}), flush=True)"
        )
        ok_err, reason_err = bench.probe_xcode_mcp(
            [sys.executable, "-c", err_script], timeout_secs=3.0
        )
        self.assertFalse(ok_err)
        self.assertIn("initialize error", reason_err)

        missing_ok, missing_reason = bench.probe_xcode_mcp(
            ["definitely_not_a_real_binary_xyz"], timeout_secs=1.0
        )
        self.assertFalse(missing_ok)
        self.assertIn("not found", missing_reason)

    def test_extract_executed_test_count_detects_zero_and_nonzero_runs(self) -> None:
        self.assertEqual(
            bench.extract_executed_test_count("direct", "", "", {"passed": 1, "failed": 0}),
            1,
        )
        self.assertEqual(
            bench.extract_executed_test_count("direct", "", "", {"passed": 0, "failed": 0}),
            0,
        )
        self.assertEqual(
            bench.extract_executed_test_count(
                "xcodebuild",
                "Test run with 1 test in 1 suite passed after 0.002 seconds.",
                "",
                {},
            ),
            1,
        )
        self.assertEqual(
            bench.extract_executed_test_count(
                "xcodebuild",
                "Executed 0 tests, with 0 failures (0 unexpected) in 0.000 (0.000) seconds",
                "",
                {},
            ),
            0,
        )

    def test_isolated_paths_and_alternating_engine_order(self) -> None:
        root = Path("/tmp/bench-isolation-check")
        p_direct_r1 = bench.isolated_paths(root, "direct", "S1_xcodegen_lifecycle", "bench-showcase", 1)
        p_xb_r1 = bench.isolated_paths(root, "xcodebuild", "S1_xcodegen_lifecycle", "bench-showcase", 1)
        p_direct_r2 = bench.isolated_paths(root, "direct", "S1_xcodegen_lifecycle", "bench-showcase", 2)

        self.assertNotEqual(p_direct_r1["derived_data"], p_xb_r1["derived_data"])
        self.assertNotEqual(p_direct_r1["cache_dir"], p_xb_r1["cache_dir"])
        self.assertNotEqual(p_direct_r1["spm_cache"], p_xb_r1["spm_cache"])
        self.assertNotEqual(p_direct_r1["derived_data"], p_direct_r2["derived_data"])
        self.assertNotEqual(p_direct_r1["wt1"], p_direct_r1["wt2"])

        self.assertEqual(bench.engines_for_round(["direct", "xcodebuild"], 1), ["direct", "xcodebuild"])
        self.assertEqual(bench.engines_for_round(["direct", "xcodebuild"], 2), ["xcodebuild", "direct"])

        env = bench.isolated_env(p_direct_r1["cache_dir"])
        self.assertEqual(env["XCLOOM_LOCAL_CACHE_DIR"], str(p_direct_r1["cache_dir"]))
        self.assertEqual(env["XCLOOM_NO_GLOBAL_CAS"], "1")

    def test_summarize_samples_and_report_rendering_preserve_unavailable_and_fallback(self) -> None:
        empty = bench.summarize_samples([])
        self.assertEqual(
            empty,
            {"median_ms": None, "min_ms": None, "max_ms": None, "p95_ms": None},
        )

        stats = bench.summarize_samples([120.0, 100.0, 200.0, 140.0, 110.0])
        self.assertEqual(stats["median_ms"], 120.0)
        self.assertEqual(stats["min_ms"], 100.0)
        self.assertEqual(stats["max_ms"], 200.0)
        self.assertEqual(stats["p95_ms"], 200.0)

        m_ok = bench.PhaseMeasurement(
            scenario_id="S1_xcodegen_lifecycle",
            tier=1,
            repo_id="bench-showcase",
            engine="direct",
            phase="cold",
            status="ok",
            samples_ms=[910.0, 890.0, 950.0],
            engine_used="direct",
            cache_hits=12,
            cache_misses=2,
        )
        m_unavail = bench.PhaseMeasurement(
            scenario_id="S1_xcodegen_lifecycle",
            tier=1,
            repo_id="bench-showcase",
            engine="xcode-mcp",
            phase="cold",
            status="unavailable",
            samples_ms=[],
            reason="xcrun mcpbridge timed out waiting for an active Xcode MCP session",
        )
        m_fb = bench.PhaseMeasurement(
            scenario_id="L3_hot_and_pack",
            tier=2,
            repo_id="bench-showcase",
            engine="direct",
            phase="archive_and_pack",
            status="fallback",
            samples_ms=[],
            fallback_samples_ms=[3200.0],
            engine_used="xcodebuild",
            engine_fallback_reason="unsupported script phase",
            note="adhoc-signed direct .xcarchive (--adhoc-inspect)",
        )
        report = {
            "schema_version": 1,
            "manifest_name": "test-manifest",
            "manifest_path": "/tmp/test.json",
            "generated_at_utc": "2026-11-25T00:00:00+00:00",
            "tier": "all",
            "engines": ["direct", "xcode-mcp"],
            "rounds": 3,
            "alternating_engine_order": True,
            "host": {"platform": "macOS", "machine": "arm64", "cpu_count": 10},
            "results": [m_ok.summary_dict(), m_unavail.summary_dict(), m_fb.summary_dict()],
        }

        with tempfile.TemporaryDirectory() as td:
            json_path, md_path = bench.write_reports(Path(td), report)
            loaded = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["results"][0]["median_ms"], 910.0)
            self.assertEqual(loaded["results"][1]["status"], "unavailable")
            self.assertEqual(loaded["results"][2]["status"], "fallback")
            self.assertIsNone(loaded["results"][2]["median_ms"])
            self.assertEqual(loaded["results"][2]["fallback_samples_ms"], [3200.0])

            md = md_path.read_text(encoding="utf-8")
            self.assertIn("`S1_xcodegen_lifecycle`", md)
            self.assertIn("unavailable", md)
            self.assertIn("fallback=unsupported script phase", md)
            self.assertIn("12/2", md)

    def test_cli_list_dry_run_and_custom_external_manifest(self) -> None:
        list_proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--list", "--tier", "all"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(list_proc.returncode, 0, list_proc.stderr)
        self.assertIn("S1_xcodegen_lifecycle", list_proc.stdout)
        self.assertIn("L3_hot_and_pack", list_proc.stdout)
        self.assertIn("Total selected scenarios: 10", list_proc.stdout)

        dry_proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                "--dry-run",
                "--tier",
                "all",
                "--engines",
                "direct,xcodebuild,xcode-mcp",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(dry_proc.returncode, 0, dry_proc.stderr)
        plan_doc = json.loads(dry_proc.stdout)
        self.assertTrue(plan_doc["ok"])
        self.assertTrue(plan_doc["dry_run"])
        self.assertTrue(plan_doc["alternating_engine_order"])
        self.assertEqual(plan_doc["scenario_count"], 10)
        self.assertGreaterEqual(plan_doc["plan_entries"], 18)

        # Custom out-of-tree manifest loads cleanly without modifying public.json.
        with tempfile.TemporaryDirectory() as td:
            custom_manifest = Path(td) / "private-example.json"
            custom_manifest.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "name": "custom-out-of-tree",
                        "engines": {
                            "direct": {"kind": "xcloom", "engine_flag": "direct"},
                            "xcodebuild": {"kind": "xcodebuild"},
                        },
                        "repos": {
                            "my-local-app": {
                                "kind": "local",
                                "path": str(REPO_ROOT / "tests" / "fixtures" / "bench-showcase"),
                                "container_kind": "project",
                                "container_path": "BenchShowcase.xcodeproj",
                                "scheme": "BenchShowcase",
                            }
                        },
                        "scenarios": [
                            {
                                "id": "C1_custom_smoke",
                                "tier": 1,
                                "repos": ["my-local-app"],
                                "engines": ["direct", "xcodebuild"],
                                "phases": ["cold", "noop"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            custom_proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--manifest",
                    str(custom_manifest),
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(custom_proc.returncode, 0, custom_proc.stderr)
            custom_doc = json.loads(custom_proc.stdout)
            self.assertEqual(custom_doc["manifest"], "custom-out-of-tree")
            self.assertEqual(custom_doc["scenario_count"], 1)

    def test_detects_competing_compiler_processes(self) -> None:
        sample_ps = "\n".join(
            [
                "/sbin/launchd",
                "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/swift-frontend",
                "/usr/bin/xcodebuild",
                "/usr/bin/python3",
            ]
        )
        found = bench.list_competing_processes(sample_ps)
        self.assertEqual(found, ["swift-frontend", "xcodebuild"])
        self.assertEqual(bench.list_competing_processes("/sbin/launchd\n/usr/bin/python3\n"), [])


if __name__ == "__main__":
    unittest.main()
