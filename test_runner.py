import json, subprocess, sys, tempfile, unittest
from pathlib import Path
OUTSIDE_PATH = r'C:\Windows\System32\drivers\etc\hosts' if sys.platform == 'win32' else '/etc/passwd'
from bandpass_checker import verify_and_lower
from hopper_runner import HopperRuntimeError, run_governed_pipeline, verify_audit_log
from lexer import tokenize
from parser import Parser

MOCK_MCP = 'import json, sys\nfor ln in sys.stdin:\n    m = json.loads(ln)\n    print(json.dumps({"jsonrpc":"2.0","id":m["id"],"result":{"ok":True}}), flush=True)\n'

class TestGovernedRunner(unittest.TestCase):
    def test_01_cli_run_and_root_containment(self):
        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            good = tdp / "sample.txt"
            good.write_bytes(b"hello hopper")
            res = subprocess.run([sys.executable, "cqurc.py", "examples/fs_guard.cqur", "--run", str(good)], capture_output=True, text=True, check=True)
            receipt = json.loads(res.stdout)
            self.assertEqual(receipt["status"], "SEALED")
            self.assertEqual(receipt["bytes"], 12)

            bad = subprocess.run([sys.executable, "cqurc.py", "examples/fs_guard.cqur", "--run", OUTSIDE_PATH], capture_output=True, text=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("ROOT_ESCAPE", bad.stderr)

    def test_02_live_mcp_pipeline_execution_with_audit(self):
        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            srv, pkt, audit = tdp / "srv.py", tdp / "pkt.bin", tdp / "audit.jsonl"
            srv.write_text(MOCK_MCP, encoding="utf-8"); pkt.write_bytes(b"payload")
            ir = verify_and_lower(Parser(tokenize(Path("examples/mcp_pipeline.cqur").read_text(encoding="utf-8"))).parse_program())
            out = run_governed_pipeline(ir, str(pkt), mcp_cmd=[sys.executable, str(srv)], audit_path=str(audit))
            self.assertEqual(out["status"], "SEALED")
            self.assertEqual(out["mcp_calls"], 1)
            self.assertEqual(verify_audit_log(str(audit)), 2)

    def test_03_cli_mcp_cmd_and_persistent_state(self):
        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            srv, pkt, st, aud = tdp / "srv.py", tdp / "pkt.bin", tdp / "state.json", tdp / "audit.jsonl"
            srv.write_text(MOCK_MCP, encoding="utf-8"); pkt.write_bytes(b"cli mcp packet")
            cmd = [sys.executable, "cqurc.py", "examples/mcp_pipeline.cqur", "--run", str(pkt), "--mcp-cmd", f"{sys.executable} {srv}", "--state", str(st), "--audit", str(aud)]
            ok = subprocess.run(cmd, capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(ok.stdout)["mcp_calls"], 1)
            self.assertEqual(verify_audit_log(str(aud)), 2)
            va = subprocess.run([sys.executable, "cqurc.py", "--verify-audit", str(aud)], capture_output=True, text=True, check=True)
            self.assertIn("AUDIT_OK", va.stdout)
            blocked = subprocess.run(cmd, capture_output=True, text=True)
            self.assertNotEqual(blocked.returncode, 0)
            self.assertIn("REFRACTORY_RUNTIME", blocked.stderr)

if __name__ == "__main__":
    unittest.main()
