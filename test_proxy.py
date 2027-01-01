import json, subprocess, sys, tempfile, unittest
from pathlib import Path
OUTSIDE_PATH = r'C:\Windows\System32\drivers\etc\hosts' if sys.platform == 'win32' else '/etc/passwd'
from hopper_runner import verify_audit_log

MOCK_BLENDER_SERVER = """import json, sys
for line in sys.stdin:
    if not line.strip(): continue
    m = json.loads(line)
    mid, meth = m.get("id"), m.get("method")
    if meth == "initialize":
        res = {"protocolVersion": "2024-11-05", "serverInfo": {"name": "mock-blender", "version": "1.0"}}
    elif meth == "tools/list":
        res = {"tools": [{"name": "get_scene_info"}, {"name": "search_assets"}, {"name": "execute_blender_code"}, {"name": "render_cloud"}]}
    else:
        res = {"content": [{"type": "text", "text": f"ok:{m['params']['name']}"}]}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\\n")
    sys.stdout.flush()
"""

class TestMcpProxy(unittest.TestCase):
    def test_01_live_proxy_filters_tools_blocks_escalation_and_enforces_refractory(self):
        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            srv, st, aud = tdp / "blender_srv.py", tdp / "state.json", tdp / "audit.jsonl"
            srv.write_text(MOCK_BLENDER_SERVER, encoding="utf-8")
            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "execute_blender_code", "arguments": {"code": "import os"}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_scene_info", "arguments": {"fields": "name"}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "search_assets", "arguments": {"query": "cube", "limit": 5, "path": OUTSIDE_PATH}}},
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "search_assets", "arguments": {"query": "cube", "limit": 5}}},
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "get_scene_info", "arguments": {"fields": "name"}}},
            ]
            payload = "\n".join(json.dumps(r) for r in reqs) + "\n"
            proc = subprocess.run(
                [sys.executable, "cqurc.py", "examples/blender_guard.cqur", "--guard-mcp", f"{sys.executable} {srv}", "--state", str(st), "--audit", str(aud)],
                input=payload, capture_output=True, text=True, check=True
            )
            resps = {r["id"]: r for r in (json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip())}
            self.assertEqual([t["name"] for t in resps[2]["result"]["tools"]], ["get_scene_info", "search_assets"])
            self.assertIn("DENIED", resps[3]["error"]["message"])
            self.assertEqual(resps[4]["result"]["content"][0]["text"], "ok:get_scene_info")
            self.assertIn("ROOT_ESCAPE", resps[5]["error"]["message"])
            self.assertEqual(resps[6]["result"]["content"][0]["text"], "ok:search_assets")
            self.assertIn("REFRACTORY", resps[7]["error"]["message"])
            self.assertEqual(verify_audit_log(str(aud)), 5)

if __name__ == "__main__":
    unittest.main()
