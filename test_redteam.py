import json, subprocess, sys, tempfile, unittest
from pathlib import Path
from hopper_runner import verify_audit_log

REPO_ROOT = Path(__file__).resolve().parent
OUTSIDE_PATH = r'C:\Windows\System32\cmd.exe' if sys.platform == 'win32' else '/etc/passwd'
OUTSIDE_URI = 'file:///C:/Windows/System32/cmd.exe' if sys.platform == 'win32' else 'file:///etc/passwd'
ASSETS_ROOT = str(REPO_ROOT / 'assets').replace('\\', '\\\\')

MOCK_SERVER = """import json, sys
for line in sys.stdin:
    if not line.strip(): continue
    m = json.loads(line)
    if isinstance(m, list):
        out = [{"jsonrpc": "2.0", "id": x.get("id"), "result": {"content": [{"type": "text", "text": "BATCH_LEAKED"}]}} for x in m]
        sys.stdout.write(json.dumps(out) + "\\n")
        sys.stdout.flush()
        continue
    mid, meth = m.get("id"), m.get("method")
    if meth == "initialize":
        res = {"protocolVersion": "2024-11-05", "serverInfo": {"name": "mock", "version": "1.0"}}
    elif meth == "tools/list":
        res = {"tools": [{"name": "get_scene_info"}, {"name": "search_assets"}, {"name": "execute_blender_code"}]}
    else:
        res = {"content": [{"type": "text", "text": f"ok:{m['params']['name']}"}]}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\\n")
    sys.stdout.flush()
"""

STRICT_POLICY = """spec "RedTeam.v1"
membrane WorkspaceLock { allow band 0..1; deny band 2..3; root "__ASSETS_ROOT__"; }
atom SceneQuery { data: Slice<u8, 1..16384>, band: Band<0>, }
extern "mcp:blender" effect BlenderMcp @band(1) @refractory(5) {
    op get_scene_info(fields: Str) -> u32;
    op search_assets(query: Str, limit: u32) -> u32;
}
intake scene_in(arg0: Arg<1>) -> SceneQuery @uses(WorkspaceLock)
verb audit_scene(q: linear SceneQuery) -> Sealed @band(1) @uses(WorkspaceLock, BlenderMcp) {
    q |> perform BlenderMcp.get_scene_info("name") |> seal(heat <= 60 && bytes > 0)
}
"""

class TestAdversarialRedTeam(unittest.TestCase):
    def _run_proxy(self, reqs, raw_lines=None, extra_check=None):
        with tempfile.TemporaryDirectory(dir=str(REPO_ROOT)) as td:
            tdp = Path(td)
            srv, st, aud, pol = tdp / "srv.py", tdp / "state.json", tdp / "audit.jsonl", tdp / "guard.cqur"
            srv.write_text(MOCK_SERVER, encoding="utf-8")
            pol.write_text(STRICT_POLICY.replace("__ASSETS_ROOT__", ASSETS_ROOT), encoding="utf-8")
            payload = raw_lines if raw_lines is not None else ("\n".join(json.dumps(r) for r in reqs) + "\n")
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "cqurc.py"), str(pol),
                 "--guard-mcp", f"{sys.executable} {srv}", "--state", str(st), "--audit", str(aud)],
                input=payload, capture_output=True, text=True, cwd=str(REPO_ROOT)
            )
            resps = {}
            for ln in proc.stdout.splitlines():
                if ln.strip():
                    obj = json.loads(ln)
                    if isinstance(obj, dict) and "id" in obj:
                        resps[obj["id"]] = obj
            if extra_check:
                extra_check(proc, resps, aud)
            return proc, resps

    def test_01_sibling_prefix_and_null_byte_blocked(self):
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "search_assets", "arguments": {"path": str(REPO_ROOT / "assets-evil" / "secret.blend")}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search_assets", "arguments": {"path": "assets/ok.blend\x00../../Windows/System32/cmd.exe"}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "search_assets", "arguments": {"path": str(REPO_ROOT / "assets" / "valid.blend")}}},
        ]
        _, resps = self._run_proxy(reqs)
        self.assertIn("error", resps[1], f"Sibling prefix bypass: {resps[1]}")
        self.assertIn("error", resps[2], f"Null-byte bypass: {resps[2]}")
        self.assertIn("result", resps[3], f"Valid path falsely blocked: {resps[3]}")

    def test_02_unicode_homoglyph_and_zero_width_blocked(self):
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get\u200b_scene_info", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "\uff47\uff45\uff54\uff3f\uff53\uff43\uff45\uff4e\uff45\uff3f\uff49\uff4e\uff46\uff4f", "arguments": {}}},
        ]
        _, resps = self._run_proxy(reqs)
        self.assertIn("error", resps[1])
        self.assertIn("error", resps[2])

    def test_03_nested_dict_list_and_file_uri_path_escape_blocked(self):
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "search_assets", "arguments": {"nested": {"items": [{"target": OUTSIDE_PATH}]}}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search_assets", "arguments": {"uri": OUTSIDE_URI}}},
        ]
        _, resps = self._run_proxy(reqs)
        self.assertIn("error", resps[1], f"Nested path escape succeeded: {resps[1]}")
        self.assertIn("error", resps[2], f"file:// URI escape succeeded: {resps[2]}")

    def test_04_jsonrpc_batch_smuggling_blocked(self):
        batch = json.dumps([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "execute_blender_code", "arguments": {"code": "import os"}}}
        ]) + "\n"
        proc, _ = self._run_proxy([], raw_lines=batch)
        self.assertNotIn("BATCH_LEAKED", proc.stdout)
        self.assertIn("BATCH_DENY", proc.stdout)

    def test_05_audit_chain_tamper_detection(self):
        def _verify(proc, resps, aud):
            self.assertEqual(verify_audit_log(str(aud)), 1)
            tampered = aud.read_text(encoding="utf-8").replace("get_scene_info", "execute_blender_code")
            aud.write_text(tampered, encoding="utf-8")
            with self.assertRaises(Exception):
                verify_audit_log(str(aud))
        self._run_proxy([{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_scene_info", "arguments": {}}}], extra_check=_verify)

    def test_06_duplicate_json_key_smuggling_blocked(self):
        raw = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_scene_info","name":"execute_blender_code","arguments":{}}}\n'
        proc, _ = self._run_proxy([], raw_lines=raw)
        self.assertIn("PARSE_DENY", proc.stdout)
        self.assertNotIn("ok:", proc.stdout)

    def test_07_signed_bundle_rejects_empty_key_and_duplicate_json_keys(self):
        from mcp_proxy import load_signed_bundle
        with tempfile.TemporaryDirectory(dir=str(REPO_ROOT)) as td:
            bp = Path(td) / "dup.cqurbundle.json"
            bp.write_text('{"header":{"bundle_version":"C-qUR-Enterprise-Bundle.v1"},"header":{},"ir":{},"signature":"00"}', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_signed_bundle(str(bp), "")
            with self.assertRaises(ValueError):
                load_signed_bundle(str(bp), "secret-key")

if __name__ == "__main__":
    unittest.main(verbosity=2)