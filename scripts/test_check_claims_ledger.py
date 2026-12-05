#!/usr/bin/env python3
"""Unit tests for scripts/check-claims-ledger.py (stdlib unittest only)."""
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "check-claims-ledger.py")
SPEC = importlib.util.spec_from_file_location("check_claims_ledger", SCRIPT_PATH)
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class CheckClaimsLedgerTests(unittest.TestCase):
    def test_scans_english_and_chinese_units_without_false_positives(self):
        with tempfile.TemporaryDirectory() as td:
            doc = os.path.join(td, "sample.md")
            with open(doc, "w", encoding="utf-8") as f:
                f.write(
                    "\n".join(
                        [
                            "English: 9.87s/build, 12 sec, 3.5 seconds, 42 µs, 16 KB, 0.1 GiB, 2.7×.",
                            "Chinese: 15 秒内完成，300 毫秒延迟，2.7 倍任务，20 微秒，5 分钟。",
                            "Ignore non-claims: v0.10.0, 2026-11-20, 3954a769e99f, 44×44pt, @3x, /tmp/12s/x.",
                            "```sh",
                            "echo 999.9s 888秒",
                            "```",
                        ]
                    )
                    + "\n"
                )
            got = [MOD.norm(tok) for _, tok in MOD.scan(doc)]
            for expected in [
                "9.87s",
                "12sec",
                "3.5seconds",
                "42µs",
                "16KB",
                "0.1GiB",
                "2.7×",
                "15秒",
                "300毫秒",
                "2.7倍",
                "20微秒",
                "5分钟",
            ]:
                self.assertIn(expected, got, f"expected {expected} in {got}")
            for unwanted in ["44×", "3x", "12s", "999.9s", "888秒"]:
                self.assertNotIn(unwanted, got, f"unexpected false positive {unwanted} in {got}")

    def test_default_targets_recursively_cover_docs_and_skills_excluding_ledger(self):
        with tempfile.TemporaryDirectory() as td:
            for rel in [
                "README.md",
                "README.zh-CN.md",
                "docs/claims-ledger.md",
                "docs/worktree-cache.md",
                "docs/sub/deep.md",
                "skills/xcloom/SKILL.md",
                "skills/xcloom/references/build-and-cluster.md",
            ]:
                full = os.path.join(td, rel)
                os.makedirs(os.path.dirname(full), exist_ok=True)
                with open(full, "w", encoding="utf-8") as f:
                    f.write("# stub\n")
            targets = MOD.default_targets(td)
            self.assertIn("README.md", targets)
            self.assertIn("README.zh-CN.md", targets)
            self.assertIn("docs/worktree-cache.md", targets)
            self.assertIn("docs/sub/deep.md", targets)
            self.assertIn("skills/xcloom/SKILL.md", targets)
            self.assertIn("skills/xcloom/references/build-and-cluster.md", targets)
            self.assertNotIn("docs/claims-ledger.md", targets)

    def test_cli_fails_on_unbacked_chinese_doc_or_skill_claim(self):
        with tempfile.TemporaryDirectory() as td:
            ledger = os.path.join(td, "claims-ledger.md")
            with open(ledger, "w", encoding="utf-8") as f:
                f.write("| Token | Verdict |\n| --- | --- |\n| `1.5 s` | Reproduced |\n")
            for label, line in [
                ("chinese", "耗时 9.87 秒完成。\n"),
                ("skill", "Archive packs in 4.32 sec for 16 KB.\n"),
                ("per_build", "Rebuild latency is 9.87s/build.\n"),
            ]:
                doc = os.path.join(td, f"{label}.md")
                with open(doc, "w", encoding="utf-8") as f:
                    f.write(line)
                proc = subprocess.run(
                    [sys.executable, "-I", SCRIPT_PATH, "--ledger", ledger, "--readme", doc],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(proc.returncode, 0, f"{label} must fail: {proc.stdout}")
                self.assertIn("ERROR CLAIM001", proc.stdout, f"{label}: {proc.stdout}")

    def test_cli_passes_when_tokens_present_in_ledger(self):
        with tempfile.TemporaryDirectory() as td:
            ledger = os.path.join(td, "claims-ledger.md")
            doc = os.path.join(td, "doc.md")
            with open(ledger, "w", encoding="utf-8") as f:
                f.write("| Token | Verdict |\n| --- | --- |\n| `9.87 秒` | Reproduced |\n| `16 KB` | Reproduced |\n")
            with open(doc, "w", encoding="utf-8") as f:
                f.write("构建耗时 9.87 秒，页大小 16 KB。\n")
            proc = subprocess.run(
                [sys.executable, "-I", SCRIPT_PATH, "--ledger", ledger, "--readme", doc],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def _run(self, td, ledger_text, doc_text):
        ledger = os.path.join(td, "claims-ledger.md")
        doc = os.path.join(td, "doc.md")
        with open(ledger, "w", encoding="utf-8") as f:
            f.write(ledger_text)
        with open(doc, "w", encoding="utf-8") as f:
            f.write(doc_text)
        return subprocess.run(
            [sys.executable, "-I", SCRIPT_PATH, "--ledger", ledger, "--readme", doc,
             "--log", os.path.join(td, "out.log")],
            capture_output=True,
            text=True,
        )

    LEDGER_A = (
        "## A. Performance numbers\n\n"
        "| Claim (verbatim) | Where | Evidence | Measured here | Verdict |\n"
        "| --- | --- | --- | --- | --- |\n"
        "| Pack `1.48s` | EN/ZH 22 | `scripts/bench/x.sh` | 0.70 s | Mismatch: measured 0.70 s, ratio 31x |\n"
        "| Upload `~20s` | EN/ZH 22 | none | — | Not reproducible here: needs ASC |\n"
        "| Sign `0.43s` | EN/ZH 22 | `scripts/bench/y.sh` | 0.43 s | Reproduced |\n"
    )

    def test_debunked_verdict_backs_only_measured_column(self):
        with tempfile.TemporaryDirectory() as td:
            for label, doc, want_ok in [
                ("mismatch claim", "Packs in 1.48s.\n", False),
                ("mismatch verdict text", "Ratio 31x.\n", False),
                ("not reproducible claim", "Uploads in ~20s.\n", False),
                ("mismatch measured column", "Packs in 0.70 s.\n", True),
                ("reproduced claim", "Signs in 0.43s.\n", True),
            ]:
                proc = self._run(td, self.LEDGER_A, doc)
                if want_ok:
                    self.assertEqual(proc.returncode, 0, f"{label}: {proc.stdout}")
                else:
                    self.assertNotEqual(proc.returncode, 0, f"{label} must fail: {proc.stdout}")
                    self.assertIn("does not back it", proc.stdout, label)

    def test_removed_and_replaced_dispositions_do_not_back_old_values(self):
        ledger = (
            "## G. README alignment summary\n\n"
            "| Disposition | Numbers | Current place |\n"
            "| --- | --- | --- |\n"
            "| Replaced by measured values | `pack` `1.48s` -> `0.70s`; scan `59ms` → `85ms` | README |\n"
            "| Removed (no script) | `10–15 min`, `~31s` | removed from READMEs |\n"
        )
        with tempfile.TemporaryDirectory() as td:
            for doc, want_ok in [
                ("Packs in 0.70s.\n", True),
                ("Scans in 85ms.\n", True),
                ("Packs in 1.48s.\n", False),
                ("Scans in 59ms.\n", False),
                ("Ships in 10–15 min.\n", False),
                ("Regenerates in ~31s.\n", False),
            ]:
                proc = self._run(td, ledger, doc)
                self.assertEqual(proc.returncode == 0, want_ok, f"{doc!r}: {proc.stdout}")

    def test_catch_all_row_without_location_and_prose_do_not_back(self):
        ledger = (
            "Re-run takes ~10 min warm.\n\n"
            "## I. Additional docs\n\n"
            "| Token | Where | Classification & Provenance |\n"
            "| --- | --- | --- |\n"
            "| `15s` / `95%` | Non-benchmark design targets and reference figures | not claims |\n"
            "| `150ms` | `docs/telemetry.md` | Implementation constant |\n"
            "| `120s` | Hosted constants (outside this repository) | not claims |\n"
            "\n## E. Rounded values\n\n"
            "| Suggested token | Source row |\n"
            "| --- | --- |\n"
            "| `0.35s` | A: signing `0.43s` |\n"
        )
        with tempfile.TemporaryDirectory() as td:
            for doc, want_ok in [
                ("Budget 15s.\n", False),
                ("Hit rate 95%.\n", False),
                ("Re-run ~10 min.\n", False),
                ("Signs in 0.43s.\n", False),
                ("Signs in 0.35s.\n", True),
                ("Timeout 150ms.\n", True),
                ("Aging step 120s.\n", True),
            ]:
                proc = self._run(td, ledger, doc)
                self.assertEqual(proc.returncode == 0, want_ok, f"{doc!r}: {proc.stdout}")

    def test_escaped_pipe_does_not_shift_columns(self):
        cells = MOD.split_row("| `--display=primary\\|primary-1` | EN/ZH 3 | x | 2 s | Reproduced |\n")
        self.assertEqual(len(cells), 5, cells)
        self.assertEqual(cells[3], "2 s")


if __name__ == "__main__":
    unittest.main()
