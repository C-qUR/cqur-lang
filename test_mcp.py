import importlib.util, subprocess, sys, tempfile, unittest
from pathlib import Path

MOCK_SERVER = """import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg["method"] == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": "2024-11-05"}}), flush=True)
    elif msg["method"] == "tools/call":
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {"echo": msg["params"]}}), flush=True)
"""

class TestMcpBridge(unittest.TestCase):
    def test_01_emits_and_executes_governed_mcp_jsonrpc_bridge(self):
        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            bridge_py, srv_py = tdp / "bridge.py", tdp / "mock_mcp.py"
            srv_py.write_text(MOCK_SERVER, encoding="utf-8")
            res = subprocess.run([sys.executable, "hopperc.py", "hello.hopper", "--emit-mcp", str(bridge_py)], capture_output=True, text=True, check=True)
            self.assertIn("EMITTED_MCP:", res.stdout)

            spec = importlib.util.spec_from_file_location("hopper_bridge_test", bridge_py)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)

            client = mod.GitInspectClient([sys.executable, str(srv_py)])
            reply = client.git_status()
            self.assertEqual(reply["result"]["echo"]["name"], "git_status")
            self.assertEqual(reply["result"]["echo"]["_hopper_band"], 0)
            self.assertEqual(reply["result"]["echo"]["_hopper_ir"], mod.IR_SHA256)

            for _ in range(mod.GitInspectClient.REFRACTORY_LIMIT - 1):
                client.git_status()
            with self.assertRaises(mod.HopperBridgeError):
                client.git_status()

def test_02_persistent_refractory_and_tamper_evident_audit_log(self):
        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            bridge_py, srv_py = tdp / "bridge.py", tdp / "mock_mcp.py"
            state_f, audit_f = tdp / "state.json", tdp / "audit.jsonl"
            srv_py.write_text(MOCK_SERVER, encoding="utf-8")
            subprocess.run([sys.executable, "hopperc.py", "hello.hopper", "--emit-mcp", str(bridge_py)], check=True, stdout=subprocess.DEVNULL)
            spec = importlib.util.spec_from_file_location("hopper_bridge_persist", bridge_py)
            mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

            for _ in range(mod.GitInspectClient.REFRACTORY_LIMIT):
                c = mod.GitInspectClient([sys.executable, str(srv_py)], state_path=str(state_f), audit_path=str(audit_f))
                c.git_status()

            c_next = mod.GitInspectClient([sys.executable, str(srv_py)], state_path=str(state_f), audit_path=str(audit_f))
            with self.assertRaises(mod.HopperBridgeError):
                c_next.git_status()

            self.assertEqual(mod.verify_audit_log(str(audit_f)), mod.GitInspectClient.REFRACTORY_LIMIT)
            audit_f.write_text(audit_f.read_text(encoding="utf-8").replace("git_status", "rm_rf"), encoding="utf-8")
            with self.assertRaises(mod.HopperBridgeError):
                mod.verify_audit_log(str(audit_f))

if __name__ == "__main__":
    unittest.main()
