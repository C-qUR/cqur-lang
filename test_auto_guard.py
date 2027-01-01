import json, subprocess, sys, tempfile, unittest
from pathlib import Path

class TestAutoGuard(unittest.TestCase):
    def test_01_auto_guard_wraps_and_restores_mcp_config(self):
        with tempfile.TemporaryDirectory(dir=".") as td:
            cfg = Path(td) / "claude_desktop_config.json"
            orig = {
                "mcpServers": {
                    "blender": {"command": "python", "args": ["blender_mcp.py"]},
                    "custom-tool": {"command": "node", "args": ["server.js"]},
                }
            }
            cfg.write_text(json.dumps(orig, indent=2), encoding="utf-8")
            r1 = subprocess.run([sys.executable, "cqurc.py", "--auto-guard", "--config", str(cfg)], capture_output=True, text=True, check=True)
            summary = json.loads(r1.stdout)
            self.assertEqual(summary["wrapped"], 2)
            self.assertIn("blender(blender)", summary["servers"])
            self.assertIn("custom-tool(safe-default)", summary["servers"])
            wrapped = json.loads(cfg.read_text(encoding="utf-8"))
            self.assertIn("--guard-mcp", wrapped["mcpServers"]["blender"]["args"])
            self.assertIn("python blender_mcp.py", wrapped["mcpServers"]["blender"]["args"])
            # Idempotent second run does not double-wrap
            r2 = subprocess.run([sys.executable, "cqurc.py", "--auto-guard", "--config", str(cfg)], capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(r2.stdout)["wrapped"], 0)
            # Restore brings back exact original config
            subprocess.run([sys.executable, "cqurc.py", "--restore-mcp", "--config", str(cfg)], capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(cfg.read_text(encoding="utf-8")), orig)

    def test_02_preset_flag_runs_without_cqur_file(self):
        r = subprocess.run([sys.executable, "cqurc.py", "--preset", "blender", "--check"], capture_output=True, text=True, check=True)
        self.assertIn("CHECK_OK: preset:blender", r.stdout)


    def test_03_status_reports_protection_coverage(self):
        with tempfile.TemporaryDirectory(dir=".") as td:
            cfg = Path(td) / "mcp.json"
            cfg.write_text(json.dumps({"mcpServers": {"git": {"command": "uvx", "args": ["mcp-server-git"]}}}), encoding="utf-8")
            s1 = json.loads(subprocess.run([sys.executable, "cqurc.py", "--status", "--config", str(cfg)], capture_output=True, text=True, check=True).stdout)
            self.assertEqual(s1["clients"][0]["unprotected"], ["git"])
            subprocess.run([sys.executable, "cqurc.py", "--auto-guard", "--config", str(cfg)], capture_output=True, text=True, check=True)
            s2 = json.loads(subprocess.run([sys.executable, "cqurc.py", "--status", "--config", str(cfg)], capture_output=True, text=True, check=True).stdout)
            self.assertEqual(s2["clients"][0]["protected"], ["git"])

if __name__ == "__main__":
    unittest.main()
