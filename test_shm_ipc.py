import ctypes
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from bandpass_checker import verify_and_lower
from hopper_runner import verify_audit_log
from lexer import tokenize
from mcp_proxy import run_mcp_proxy
from parser import Parser
from shm_ipc import (
    CQUR_RING_SLOTS,
    CqurReqSlot,
    CqurRespSlot,
    CqurShmHeader,
    DECISION_ALLOW,
    DECISION_DENY_CANONICAL,
    DECISION_DENY_REFRACTORY,
    DECISION_DENY_ROOT_ESCAPE,
    DECISION_DENY_TOOL,
    SHM_REGION_SIZE,
    ShmPolicyMonitor,
    emit_c23_shm_monitor,
    find_c23_toolchain,
    run_shm_benchmark,
)

REPO_ROOT = Path(__file__).resolve().parent
OUTSIDE_PATH = r"C:\Windows\System32\drivers\etc\hosts" if sys.platform == "win32" else "/etc/passwd"
OUTSIDE_URI = "file:///C:/Windows/System32/cmd.exe" if sys.platform == "win32" else "file:///etc/passwd"

MOCK_MCP = """import json, sys
for line in sys.stdin:
    if not line.strip():
        continue
    m = json.loads(line)
    mid = m.get("id")
    meth = m.get("method")
    if meth == "tools/list":
        res = {"tools": [{"name": "get_scene_info"}, {"name": "search_assets"}, {"name": "execute_blender_code"}]}
    else:
        res = {"content": [{"type": "text", "text": f"ok:{m.get('params', {}).get('name', '')}"}]}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\\n")
    sys.stdout.flush()
"""


class TestShmIpcBridge(unittest.TestCase):
    def test_01_abi_cache_line_layout_and_emitter_ascii(self):
        self.assertEqual(ctypes.sizeof(CqurShmHeader), 384)
        self.assertEqual(ctypes.sizeof(CqurReqSlot), 384)
        self.assertEqual(ctypes.sizeof(CqurRespSlot), 128)
        self.assertEqual(SHM_REGION_SIZE, 33152)

        src = (REPO_ROOT / "examples" / "blender_guard.cqur").read_text(encoding="utf-8")
        ir = verify_and_lower(Parser(tokenize(src)).parse_program())
        c_src = emit_c23_shm_monitor(ir)
        c_src.encode("ascii")
        self.assertIn(ir["ir_sha256"], c_src)
        self.assertIn("_Static_assert(sizeof(cqur_shm_region_t) == 33152u", c_src)
        self.assertIn("get_scene_info", c_src)
        self.assertIn("search_assets", c_src)

    def test_02_cli_emit_shm_c_outputs_valid_c23(self):
        with tempfile.TemporaryDirectory(dir=str(REPO_ROOT)) as td:
            out_c = Path(td) / "monitor.c"
            r = subprocess.run(
                [sys.executable, str(REPO_ROOT / "cqurc.py"), "--preset", "blender", "--emit-shm-c", str(out_c)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("EMITTED_SHM_C23:", r.stdout)
            text = out_c.read_text(encoding="ascii")
            self.assertIn("CQUR_POLICY_TABLE", text)

    def test_03_live_c23_shm_monitor_enforces_h01_h02_h03_and_wraparound(self):
        if find_c23_toolchain() is None:
            self.skipTest("No C23 compiler available")
        with tempfile.TemporaryDirectory(dir=str(REPO_ROOT)) as td:
            tdp = Path(td)
            assets = tdp / "assets"
            assets.mkdir(parents=True, exist_ok=True)
            esc_root = str(assets).replace("\\", "\\\\")
            policy = f"""spec "TrackB.ShmPolicy.v1"
membrane Jail {{ allow band 0..1; deny band 2..3; root "{esc_root}"; }}
atom Req {{ data: Slice<u8, 1..4096>, band: Band<0>, }}
extern "mcp:blender" effect BlenderMcp @band(1) @refractory(3) {{
    op get_scene_info(fields: Str) -> u32;
    op search_assets(query: Str) -> u32;
}}
intake req_in(arg0: Arg<1>) -> Req @uses(Jail)
verb run_v(r: linear Req) -> Sealed @band(1) @uses(Jail, BlenderMcp) {{
    r |> perform BlenderMcp.get_scene_info("name") |> seal(heat <= 60 && bytes > 0)
}}
"""
            ir = verify_and_lower(Parser(tokenize(policy)).parse_program())
            with ShmPolicyMonitor(ir, work_dir=tdp) as bridge:
                self.assertEqual(bridge.header.ir_sha256.decode("ascii"), ir["ir_sha256"])

                # H-01: unauthorized tool denied
                v_unauth = bridge.submit_and_wait("execute_blender_code")
                self.assertFalse(v_unauth["allowed"])
                self.assertEqual(v_unauth["decision"], DECISION_DENY_TOOL)

                # H-01: canonical / Unicode homoglyph denied natively in C23
                v_homo = bridge.submit_and_wait("get\u200b_scene_info")
                self.assertFalse(v_homo["allowed"])
                self.assertEqual(v_homo["decision"], DECISION_DENY_CANONICAL)

                # H-02: sibling prefix, outside path, file:// URI, and null byte denied
                v_sib = bridge.submit_and_wait("search_assets", path_arg=str(tdp / "assets-evil" / "x.blend"))
                self.assertEqual(v_sib["decision"], DECISION_DENY_ROOT_ESCAPE)

                v_out = bridge.submit_and_wait("search_assets", path_arg=OUTSIDE_PATH)
                self.assertEqual(v_out["decision"], DECISION_DENY_ROOT_ESCAPE)

                v_uri = bridge.submit_and_wait("search_assets", path_arg=OUTSIDE_URI)
                self.assertEqual(v_uri["decision"], DECISION_DENY_ROOT_ESCAPE)

                v_nul = bridge.submit_and_wait("search_assets", path_arg=str(assets / "ok.blend") + "\x00../../etc/passwd")
                self.assertEqual(v_nul["decision"], DECISION_DENY_ROOT_ESCAPE)

                # Valid calls + receipt digest + H-03 refractory exhaustion (limit=3)
                v1 = bridge.submit_and_wait("get_scene_info", with_receipt=True)
                self.assertEqual(v1["decision"], DECISION_ALLOW)
                self.assertEqual(v1["remaining_refractory"], 2)
                self.assertEqual(len(v1["receipt_sha256"]), 64)

                v2 = bridge.submit_and_wait("search_assets", path_arg=str(assets / "scene.blend"))
                self.assertEqual(v2["decision"], DECISION_ALLOW)
                self.assertEqual(v2["remaining_refractory"], 1)

                v3 = bridge.submit_and_wait("get_scene_info")
                self.assertEqual(v3["decision"], DECISION_ALLOW)
                self.assertEqual(v3["remaining_refractory"], 0)

                v4 = bridge.submit_and_wait("get_scene_info")
                self.assertEqual(v4["decision"], DECISION_DENY_REFRACTORY)

            # Ring buffer wraparound across > 3x CQUR_RING_SLOTS (200 sequential calls)
            ir_wrap = json.loads(json.dumps(ir))
            ir_wrap["effects"][0]["refractory"] = 500
            with ShmPolicyMonitor(ir_wrap, work_dir=tdp) as bridge2:
                wraps = CQUR_RING_SLOTS * 3 + 17
                for idx in range(1, wraps + 1):
                    v = bridge2.submit_and_wait("get_scene_info")
                    self.assertEqual(v["decision"], DECISION_ALLOW)
                    self.assertEqual(v["seq_id"], idx)
                self.assertEqual(bridge2.header.total_requests, wraps)
                self.assertEqual(bridge2.header.total_denied, 0)

    def test_04_mcp_proxy_delegates_to_live_c23_shm_monitor(self):
        if find_c23_toolchain() is None:
            self.skipTest("No C23 compiler available")
        with tempfile.TemporaryDirectory(dir=str(REPO_ROOT)) as td:
            tdp = Path(td)
            srv = tdp / "srv.py"
            aud = tdp / "shm_audit.jsonl"
            srv.write_text(MOCK_MCP, encoding="ascii")
            src = (REPO_ROOT / "examples" / "blender_guard.cqur").read_text(encoding="utf-8")
            ir = verify_and_lower(Parser(tokenize(src)).parse_program())

            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "execute_blender_code", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_scene_info", "arguments": {"fields": "name"}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "search_assets", "arguments": {"path": OUTSIDE_PATH}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "search_assets", "arguments": {"path": "scene.blend"}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "get_scene_info", "arguments": {"fields": "name"}}},
            ]
            payload = "\n".join(json.dumps(r) for r in reqs) + "\n"
            out_buf = io.StringIO()
            with ShmPolicyMonitor(ir, work_dir=tdp) as bridge:
                run_mcp_proxy(
                    ir,
                    [sys.executable, str(srv)],
                    audit_path=str(aud),
                    in_stream=io.StringIO(payload),
                    out_stream=out_buf,
                    shm_bridge=bridge,
                )
            resps = {r["id"]: r for r in (json.loads(ln) for ln in out_buf.getvalue().splitlines() if ln.strip())}
            self.assertIn("DENIED", resps[1]["error"]["message"])
            self.assertEqual(resps[2]["result"]["content"][0]["text"], "ok:get_scene_info")
            self.assertIn("ROOT_ESCAPE", resps[3]["error"]["message"])
            self.assertEqual(resps[4]["result"]["content"][0]["text"], "ok:search_assets")
            self.assertIn("REFRACTORY", resps[5]["error"]["message"])
            self.assertEqual(verify_audit_log(str(aud)), 5)

    def test_05_shm_benchmark_runs_and_beats_stdio_baseline(self):
        if find_c23_toolchain() is None:
            self.skipTest("No C23 compiler available")
        src = (REPO_ROOT / "examples" / "blender_guard.cqur").read_text(encoding="utf-8")
        res = run_shm_benchmark(src, label="preset:blender", py_iters=2000, c23_iters=20000)
        self.assertTrue(res["c23_available"])
        self.assertEqual(res["py_to_c23_shm"]["allowed"], 2000)
        self.assertEqual(res["c23_to_c23_shm"]["allowed"], 20000)
        self.assertLess(res["py_to_c23_shm"]["us_per_op"], res["stdio_proxy"]["us_per_op"])
        self.assertLess(res["c23_to_c23_shm"]["mean_ns"], res["stdio_proxy"]["us_per_op"] * 1000.0)


if __name__ == "__main__":
    unittest.main()
