"""Plug-and-play UX and PyPI wheel safety tests for cqur-lang v1.0.4."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from auto_guard import wrap_mcp_config


class TestUxPlugAndPlay(unittest.TestCase):
    def test_01_no_args_prints_friendly_quickstart(self) -> None:
        r = subprocess.run([sys.executable, "cqurc.py"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--doctor", r.stdout)
        self.assertIn("--init", r.stdout)
        self.assertIn("--auto-guard", r.stdout)

    def test_02_doctor_runs_cleanly_and_checks_system(self) -> None:
        r = subprocess.run([sys.executable, "cqurc.py", "--doctor"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Self-verification: 5/5", r.stdout)
        self.assertIn("Presets: 6/6", r.stdout)

    def test_03_init_creates_valid_starter_policy_and_refuses_clobber(self) -> None:
        with tempfile.TemporaryDirectory(dir=".") as td:
            pol = Path(td) / "my_policy.cqur"
            r1 = subprocess.run([sys.executable, "cqurc.py", "--init", str(pol)], capture_output=True, text=True)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertIn("INIT_OK:", r1.stdout)
            raw = pol.read_bytes()
            self.assertFalse(any(b > 127 for b in raw))

            r_chk = subprocess.run([sys.executable, "cqurc.py", str(pol), "--check"], capture_output=True, text=True)
            self.assertEqual(r_chk.returncode, 0, r_chk.stderr)
            self.assertIn("CHECK_OK:", r_chk.stdout)

            r_clobber = subprocess.run([sys.executable, "cqurc.py", "--init", str(pol)], capture_output=True, text=True)
            self.assertNotEqual(r_clobber.returncode, 0)

            r_force = subprocess.run([sys.executable, "cqurc.py", "--init", str(pol), "--force"], capture_output=True, text=True)
            self.assertEqual(r_force.returncode, 0, r_force.stderr)

    def test_04_auto_guard_uses_writable_policy_dir_and_valid_command(self) -> None:
        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            cfg = tdp / "mcp.json"
            aud = tdp / "cqur_home"
            fake_repo = tdp / "readonly_site_packages"
            fake_repo.mkdir()
            cfg.write_text(json.dumps({
                "mcpServers": {
                    "custom-app": {"command": "python", "args": ["srv.py"]}
                }
            }), encoding="utf-8")
            wrap_mcp_config(cfg, fake_repo, audit_dir=aud)
            wrapped = json.loads(cfg.read_text(encoding="utf-8"))
            entry = wrapped["mcpServers"]["custom-app"]
            pol_path = Path(entry["args"][0])
            self.assertTrue(pol_path.exists())
            self.assertEqual(pol_path.parent.resolve(), (aud / "policies").resolve())
            self.assertNotIn("readonly_site_packages", entry["command"])

    def test_05_utf8_bom_mcp_config_is_handled_cleanly(self) -> None:
        from auto_guard import inspect_mcp_status

        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            cfg = tdp / "bom_mcp.json"
            aud = tdp / "aud"
            payload = json.dumps({"mcpServers": {"bom-srv": {"command": "python", "args": ["s.py"]}}})
            cfg.write_bytes(b"\xef\xbb\xbf" + payload.encode("utf-8"))
            st = inspect_mcp_status([cfg])
            self.assertEqual(st["configs_found"], 1)
            self.assertEqual(st["clients"][0]["unprotected"], ["bom-srv"])
            res = wrap_mcp_config(cfg, Path(".").resolve(), audit_dir=aud)
            self.assertEqual(res["wrapped"], 1)


if __name__ == "__main__":
    unittest.main()
