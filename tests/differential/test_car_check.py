#!/usr/bin/env python3
"""Unit tests for tests/differential/checks/car.py."""
import io
import json
import os
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
for p in (os.path.join(HERE, "checks"), os.path.join(HERE, "lib")):
    if p not in sys.path:
        sys.path.insert(0, p)

import car  # noqa: E402
import dtk  # noqa: E402


def _make_min_xcassets(root):
    xc = os.path.join(root, "Sample.xcassets")
    os.makedirs(xc, exist_ok=True)
    with open(os.path.join(xc, "Contents.json"), "w") as fh:
        json.dump({"info": {"author": "xcode", "version": 1}}, fh)
    return xc


class CarCheckUnitTests(unittest.TestCase):
    def _run_car(self, tmp, tag):
        xc = _make_min_xcassets(tmp)
        work = os.path.join(tmp, "work-" + tag)
        logs = os.path.join(tmp, "logs-" + tag)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = car.main([xc, "--work", work, "--log-dir", logs, "--tag", tag])
        report_path = os.path.join(logs, "car-%s.json" % tag)
        with open(report_path) as fh:
            report = json.load(fh)
        return rc, report, buf.getvalue().strip()

    def test_actool_fails_and_xcloom_succeeds_fails_as_mismatch(self):
        with tempfile.TemporaryDirectory(prefix="car_unit_mismatch_") as tmp:
            with mock.patch.object(dtk, "platform_gate", return_value=True), \
                 mock.patch.object(dtk, "xcloom_bin", return_value="/fake/xcloom"), \
                 mock.patch.object(dtk, "require_tools", return_value=True), \
                 mock.patch.object(car, "tool_path", return_value="/fake/coreui_dump"), \
                 mock.patch.object(
                     car, "actool",
                     return_value=(False, False, "error: Distill failed for unknown reasons."),
                 ), \
                 mock.patch.object(
                     car, "xcloom_compile",
                     return_value=(True, True, [""]),
                 ):
                rc, report, line = self._run_car(tmp, "mismatch")

            self.assertEqual(rc, 1)
            self.assertEqual(report["status"], "fail")
            self.assertEqual(report["errors"], [])
            self.assertEqual(len(report["differences"]), 1)
            diff = report["differences"][0]
            self.assertEqual(diff["key"], "catalog")
            self.assertEqual(diff["field"], "compile")
            self.assertIn("rejected by actool", diff["apple"])
            self.assertIn("ok", diff["xcloom"])
            self.assertIn("while xcloom accepted it", diff.get("detail", ""))
            self.assertNotIn("oracle unusable", line)

    def test_both_succeed_with_matching_renditions_passes(self):
        with tempfile.TemporaryDirectory(prefix="car_unit_pass_") as tmp:
            def fake_actool(_rep, _xcassets, out, _plat, _min_os, _icon):
                os.makedirs(out, exist_ok=True)
                with open(os.path.join(out, "Assets.car"), "wb") as fh:
                    fh.write(b"BOMStore")
                return True, True, ""

            def fake_xcloom(_rep, _xc, _xcassets, out, _plat, _min_os, _icon):
                os.makedirs(out, exist_ok=True)
                with open(os.path.join(out, "Assets.car"), "wb") as fh:
                    fh.write(b"BOMStore")
                return True, True, [""]

            matching_assetutil = [
                {
                    "Platform": "ios",
                    "PlatformVersion": "17.0",
                    "Key Format": ["kCRThemeIdentifierName"],
                    "Appearances": {"UIAppearanceAny": 0},
                    "Localizations": {},
                    "SchemaVersion": 2,
                    "StorageVersion": 17,
                },
                {
                    "AssetType": "Image",
                    "Name": "Photo",
                    "Idiom": "universal",
                    "Scale": 1,
                    "PixelWidth": 16,
                    "PixelHeight": 16,
                    "Encoding": "JPEG",
                    "Opaque": True,
                },
            ]

            def fake_dtk_run(cmd, _rep=None, **_kwargs):
                if cmd[0] == "/fake/coreui_dump":
                    dump_dir = cmd[2]
                    os.makedirs(dump_dir, exist_ok=True)
                    with open(os.path.join(dump_dir, "coreui.json"), "w") as fh:
                        json.dump(
                            {
                                "enumerated": {"Photo": ["CUINamedImage"]},
                                "probes": {
                                    "image.Photo.1x": {
                                        "kind": "image",
                                        "class": "CUINamedImage",
                                        "scale": 1.0,
                                        "width": 16,
                                        "height": 16,
                                        "pixel_sha256": "a" * 64,
                                    }
                                },
                            },
                            fh,
                        )
                    return types.SimpleNamespace(returncode=0, out="", err="")
                raise AssertionError("unexpected dtk.run command: %r" % (cmd,))

            with mock.patch.object(dtk, "platform_gate", return_value=True), \
                 mock.patch.object(dtk, "xcloom_bin", return_value="/fake/xcloom"), \
                 mock.patch.object(dtk, "require_tools", return_value=True), \
                 mock.patch.object(car, "tool_path", return_value="/fake/coreui_dump"), \
                 mock.patch.object(car, "actool", side_effect=fake_actool), \
                 mock.patch.object(car, "xcloom_compile", side_effect=fake_xcloom), \
                 mock.patch.object(car, "assetutil", return_value=(matching_assetutil, None)), \
                 mock.patch.object(dtk, "run", side_effect=fake_dtk_run):
                rc, report, line = self._run_car(tmp, "match")

            self.assertEqual(rc, 0)
            self.assertEqual(report["status"], "pass")
            self.assertEqual(report["differences"], [])
            self.assertEqual(report["errors"], [])
            self.assertTrue(line.startswith("PASS car[match]"), line)

    def test_both_fail_cleanly_is_non_pass_without_mismatch(self):
        with tempfile.TemporaryDirectory(prefix="car_unit_bothfail_") as tmp:
            with mock.patch.object(dtk, "platform_gate", return_value=True), \
                 mock.patch.object(dtk, "xcloom_bin", return_value="/fake/xcloom"), \
                 mock.patch.object(dtk, "require_tools", return_value=True), \
                 mock.patch.object(car, "tool_path", return_value="/fake/coreui_dump"), \
                 mock.patch.object(
                     car, "actool",
                     return_value=(False, False, "error: Distill failed for unknown reasons."),
                 ), \
                 mock.patch.object(
                     car, "xcloom_compile",
                     return_value=(False, False, ["XCLOOM-CAR-UNSUPPORTED: corrupt JPEG SOF"]),
                 ):
                rc, report, _line = self._run_car(tmp, "bothfail")

            self.assertEqual(rc, 1)
            self.assertEqual(report["status"], "fail")
            self.assertEqual(report["differences"], [])
            self.assertEqual(len(report["errors"]), 1)
            self.assertIn("both actool and xcloom rejected", report["errors"][0])
            self.assertTrue(
                any("xcloom also rejected" in n for n in report["notes"]),
                report["notes"],
            )

    def test_actool_env_tool_absence_does_not_misclassify_as_mismatch(self):
        with tempfile.TemporaryDirectory(prefix="car_unit_env_") as tmp:
            with mock.patch.object(dtk, "platform_gate", return_value=True), \
                 mock.patch.object(dtk, "xcloom_bin", return_value="/fake/xcloom"), \
                 mock.patch.object(dtk, "require_tools", return_value=True), \
                 mock.patch.object(car, "tool_path", return_value="/fake/coreui_dump"), \
                 mock.patch.object(
                     car, "actool",
                     return_value=(
                         False,
                         False,
                         'xcrun: error: unable to find utility "actool", not a developer tool or in PATH',
                     ),
                 ), \
                 mock.patch.object(car, "xcloom_compile") as xcloom_mock:
                rc, report, _line = self._run_car(tmp, "enverr")

            self.assertEqual(rc, 1)
            self.assertEqual(report["status"], "fail")
            self.assertEqual(report["differences"], [])
            self.assertEqual(len(report["errors"]), 1)
            self.assertIn("actool unavailable", report["errors"][0])
            xcloom_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
