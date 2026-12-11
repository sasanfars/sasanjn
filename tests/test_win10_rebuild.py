#!/usr/bin/env python3
"""Tests for tools/win10_driver_rebuild.py

Run:  python3 -m pytest tests -q      (or)   python3 tests/test_win10_rebuild.py
"""

import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import win10_driver_rebuild as drv  # noqa: E402

FIXTURE = ROOT / "tests" / "fixtures" / "tplink_usb_adsl.inf"


def make_package(tmp: Path) -> Path:
    """Build a fake vendor .zip that looks like TD-8817_V7_USB_Driver.zip."""
    src = tmp / "pkg"
    (src / "Driver" / "WinXP_Vista_Win7").mkdir(parents=True)
    inf = src / "Driver" / "WinXP_Vista_Win7" / "tplink_usb_adsl.inf"
    shutil.copy(FIXTURE, inf)
    (inf.parent / "adslbus.sys").write_bytes(b"MZ fake driver")
    (inf.parent / "tplinkcoinst.dll").write_bytes(b"MZ fake dll")
    (inf.parent / "tplink_adsl.cat").write_bytes(b"\x00fakecat")
    (src / "Setup.exe").write_bytes(b"MZ fake setup")
    (src / "readme.txt").write_text("TP-LINK TD-8817 V7 USB Driver\n", encoding="utf-8")
    zip_path = tmp / "TD-8817_V7_USB_Driver.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        for p in src.rglob("*"):
            if p.is_file():
                zf.write(p, p.relative_to(src))
    return zip_path


class InfParserTests(unittest.TestCase):
    def test_sections_and_entries(self):
        inf = drv.Inf(FIXTURE.read_text())
        self.assertTrue(inf.has("Manufacturer"))
        self.assertEqual(inf.entries("TPLINK.NTx86")[0][0], "%ADSL.DeviceDesc%")
        self.assertEqual(inf.kv("Version")["class"], "Ports")

    def test_comment_stripping_keeps_quoted_semicolons(self):
        self.assertEqual(drv.strip_comment('a = "x;y" ; tail').strip(), 'a = "x;y"')

    def test_continuation_lines_are_merged(self):
        inf = drv.Inf("[Manufacturer]\n%V% = M, NTx86, \\\n NTamd64\n")
        self.assertEqual(inf.entries("Manufacturer")[0][1], "M, NTx86, NTamd64")

    def test_detect_arches(self):
        inf = drv.Inf(FIXTURE.read_text())
        self.assertEqual(drv.detect_arches(inf), ["amd64", "x86"])


class ConversionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="win10test-"))
        cls.zip = make_package(cls.tmp)
        cls.out = cls.tmp / "out"
        cls.code = drv.main([str(cls.zip), "-o", str(cls.out)])
        cls.inf_text = (cls.out / "x64" / "Driver" / "WinXP_Vista_Win7"
                        / "tplink_usb_adsl.inf").read_text(encoding="utf-8-sig")
        cls.inf = drv.Inf(cls.inf_text)
        cls.report = drv.ReportDict = __import__("json").loads(
            (cls.out / "report.json").read_text(encoding="utf-8"))[0]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_exit_code(self):
        self.assertEqual(self.code, 0)

    def test_win10_model_sections_added(self):
        self.assertTrue(self.inf.has("TPLINK.NTamd64.10.0"))
        self.assertTrue(self.inf.has("TPLINK.NTx86.10.0"))
        self.assertEqual(self.inf.entries("TPLINK.NTamd64.10.0")[0][1].split(",")[0],
                         "ADSL_Install")

    def test_win10_install_and_services(self):
        self.assertTrue(self.inf.has("ADSL_Install.NTamd64.10.0"))
        self.assertTrue(self.inf.has("ADSL_Install.NTamd64.10.0.Services"))
        self.assertTrue(self.inf.has("ADSL_Install.NTamd64.10.0.HW"))
        svc = self.inf.entries("ADSL_Install.NTamd64.10.0.Services")
        self.assertEqual(svc[0][0].lower(), "addservice")

    def test_coinstaller_removed_from_win10_copy_only(self):
        self.assertFalse(self.inf.has("ADSL_Install.NTamd64.10.0.CoInstallers"))
        # legacy Vista/7 install section keeps it
        self.assertTrue(self.inf.has("ADSL_Install.NT.CoInstallers"))

    def test_catalog_dropped(self):
        self.assertNotIn("catalogfile", self.inf.kv("Version"))
        self.assertEqual(list((self.out / "x64").rglob("*.cat")), [])

    def test_driverver_bumped(self):
        dv = self.inf.kv("Version")["driverver"]
        self.assertTrue(dv.startswith(("12/", "11/")) or "," in dv)
        self.assertNotIn("2011", dv)

    def test_legacy_sections_preserved(self):
        self.assertTrue(self.inf.has("ADSL_Install.NT"))
        self.assertTrue(self.inf.has("TPLINK.NTx86"))
        self.assertIn("mdmcpq.inf", self.inf_text)

    def test_arch_folders_and_helpers(self):
        for arch in ("x64", "x86"):
            self.assertTrue((self.out / arch / "install.bat").is_file())
            self.assertTrue((self.out / arch / "sign-and-enable-testsigning.ps1").is_file())
            self.assertTrue((self.out / arch / "Setup.exe").is_file())
        self.assertTrue((self.out / "README-win10.md").is_file())

    def test_report_contains_hwid(self):
        self.assertIn("USB\\VID_0BDA&PID_0102", self.report["hardware_ids"])

    def test_idempotent(self):
        """Running the tool over its own output must not duplicate sections."""
        out2 = self.tmp / "out2"
        drv.main([str(self.out / "x64"), "-o", str(out2), "--no-bump"])
        text = (out2 / "x64" / "Driver" / "WinXP_Vista_Win7"
                / "tplink_usb_adsl.inf").read_text(encoding="utf-8-sig")
        self.assertEqual(text.count("[TPLINK.NTamd64.10.0]"), 1)
        self.assertEqual(text.count("[ADSL_Install.NTamd64.10.0]"), 1)


class ValidationTests(unittest.TestCase):
    def test_detects_missing_file(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            inf_path = tmp / "x.inf"
            inf_path.write_text(FIXTURE.read_text())
            res = drv.convert_inf(inf_path)
            self.assertTrue(any("adslbus.sys" in i for i in res["report"]["issues"]))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_clean_inf_has_no_issues(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            inf_path = tmp / "x.inf"
            inf_path.write_text(FIXTURE.read_text())
            for name in ("adslbus.sys", "tplinkcoinst.dll"):
                (tmp / name).write_bytes(b"x")
            res = drv.convert_inf(inf_path)
            self.assertEqual(res["report"]["issues"], [])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class ZipSlipTests(unittest.TestCase):
    def test_malicious_zip_member_is_not_written(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            z = tmp / "evil.zip"
            with zipfile.ZipFile(z, "w") as zf:
                zf.writestr("../../escaped.inf", "[Version]\n")
            folder, _ = drv.materialise(z, tmp / "work")
            self.assertFalse((tmp / "escaped.inf").exists())
            self.assertTrue(folder.is_dir())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
