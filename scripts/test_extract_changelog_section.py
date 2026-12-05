#!/usr/bin/env python3
"""Unit tests for scripts/extract-changelog-section.py."""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "extract-changelog-section.py"

spec = importlib.util.spec_from_file_location("extract_changelog_section", SCRIPT_PATH)
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

SAMPLE = """# Changelog

Intro text.

## [0.10.10] - 2026-12-09

- Tenth patch.

## [0.10.2] - 2026-12-03

### CLI

- Second patch, first line.
- Second patch, second line.

## [0.10.1] - 2026-12-02

- First patch.
"""


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT_PATH), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class ExtractChangelogSectionTests(unittest.TestCase):
    def test_middle_section_stops_at_next_heading(self) -> None:
        body = mod.extract_section(SAMPLE, "0.10.2")
        self.assertEqual(
            body,
            "### CLI\n\n- Second patch, first line.\n- Second patch, second line.\n",
        )

    def test_last_section_runs_to_end_of_file(self) -> None:
        self.assertEqual(mod.extract_section(SAMPLE, "0.10.1"), "- First patch.\n")

    def test_version_prefix_does_not_match_a_longer_version(self) -> None:
        self.assertEqual(mod.extract_section(SAMPLE, "0.10.1"), "- First patch.\n")
        self.assertEqual(mod.extract_section(SAMPLE, "0.10.10"), "- Tenth patch.\n")

    def test_missing_section_is_an_error(self) -> None:
        with self.assertRaises(mod.SectionError):
            mod.extract_section(SAMPLE, "0.10.3")

    def test_empty_section_is_an_error(self) -> None:
        with self.assertRaises(mod.SectionError):
            mod.extract_section("## [1.0.0]\n\n\n## [0.9.0]\n\n- x\n", "1.0.0")

    def test_tag_prefix_is_stripped_and_garbage_rejected(self) -> None:
        self.assertEqual(mod.normalize_version("v0.10.2"), "0.10.2")
        for bad in ("main", "v0.10", "refs/tags/v0.10.2", ""):
            with self.assertRaises(mod.SectionError, msg=bad):
                mod.normalize_version(bad)

    def test_cli_writes_notes_and_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            changelog = Path(tmp) / "CHANGELOG.md"
            changelog.write_text(SAMPLE, encoding="utf-8")
            out = Path(tmp) / "notes.md"

            ok = run_cli("--changelog", str(changelog), "--version", "v0.10.2", "--out", str(out))
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertTrue(out.read_text(encoding="utf-8").startswith("### CLI\n"))

            missing = run_cli("--changelog", str(changelog), "--version", "v9.9.9")
            self.assertEqual(missing.returncode, 1)
            self.assertIn("no '## [9.9.9]' section", missing.stderr)
            self.assertEqual(missing.stdout, "")

    def test_repository_changelog_has_notes_for_the_workspace_version(self) -> None:
        cargo = (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")
        workspace = cargo[cargo.index("[workspace.package]") :]
        match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', workspace)
        self.assertIsNotNone(match, "workspace version not found in Cargo.toml")
        changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        body = mod.extract_section(changelog, match.group(1))
        self.assertTrue(body.strip())


if __name__ == "__main__":
    unittest.main()
