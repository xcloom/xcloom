#!/usr/bin/env python3
"""Unit tests for scripts/render-homebrew-formula.py."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "render-homebrew-formula.py"
TEMPLATE_PATH = REPO_ROOT / "packaging" / "homebrew" / "xcloom.rb"

spec = importlib.util.spec_from_file_location("render_homebrew_formula", SCRIPT_PATH)
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


SAMPLE_CHECKSUMS = "\n".join(
    [
        "1" * 64 + "  xcloom-aarch64-apple-darwin.tar.gz",
        "2" * 64 + "  xcloom-x86_64-apple-darwin.tar.gz",
        "3" * 64 + "  xcloom-aarch64-unknown-linux-gnu.tar.gz",
        "4" * 64 + "  ./xcloom-x86_64-unknown-linux-gnu.tar.gz",
    ]
) + "\n"


class RenderHomebrewFormulaTests(unittest.TestCase):
    def test_renders_repo_template_with_zero_placeholders_and_valid_ruby_syntax(self) -> None:
        template_text = TEMPLATE_PATH.read_text(encoding="utf-8")
        rendered = mod.render_formula(template_text, SAMPLE_CHECKSUMS, "v0.10.1")

        self.assertIn('version "0.10.1"', rendered)
        self.assertNotIn("REPLACE_WITH_SHA256", rendered)
        for ch in ("1", "2", "3", "4"):
            self.assertIn(f'sha256 "{ch * 64}"', rendered)

        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "Formula" / "xcloom.rb"
            cs = Path(td) / "checksums.txt"
            cs.write_text(SAMPLE_CHECKSUMS, encoding="utf-8")
            cmd = [
                sys.executable,
                "-I",
                str(SCRIPT_PATH),
                "--template",
                str(TEMPLATE_PATH),
                "--checksums",
                str(cs),
                "--version",
                "v0.10.1",
                "--output",
                str(out),
            ]
            if shutil.which("ruby"):
                cmd.append("--check-ruby")
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr} stdout={proc.stdout}")
            self.assertTrue(out.is_file())
            self.assertEqual(out.read_text(encoding="utf-8"), rendered)

    def test_rejects_missing_platform_checksum(self) -> None:
        incomplete = "\n".join(SAMPLE_CHECKSUMS.splitlines()[:3]) + "\n"
        with self.assertRaisesRegex(ValueError, "xcloom-x86_64-unknown-linux-gnu.tar.gz"):
            mod.render_formula(TEMPLATE_PATH.read_text(encoding="utf-8"), incomplete, "v0.10.1")

    def test_rejects_invalid_sha256(self) -> None:
        bad = SAMPLE_CHECKSUMS.replace("1" * 64, "not-a-sha256")
        with self.assertRaisesRegex(ValueError, "invalid SHA-256"):
            mod.render_formula(TEMPLATE_PATH.read_text(encoding="utf-8"), bad, "v0.10.1")

    def test_rejects_invalid_version(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid release version"):
            mod.render_formula(TEMPLATE_PATH.read_text(encoding="utf-8"), SAMPLE_CHECKSUMS, "main")

    def test_rejects_unreplaced_leftover_placeholder(self) -> None:
        extra = TEMPLATE_PATH.read_text(encoding="utf-8") + '\n# REPLACE_WITH_SHA256_EXTRA\n'
        with self.assertRaisesRegex(ValueError, "REPLACE_WITH_SHA256_EXTRA"):
            mod.render_formula(extra, SAMPLE_CHECKSUMS, "v0.10.1")


if __name__ == "__main__":
    unittest.main()
