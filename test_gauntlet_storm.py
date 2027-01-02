"""Permanent CI-witnessed adversarial storm suite for C-qUR.

Runs:
1. 100-call mixed adversarial JSON-RPC storm through mcp_proxy.
2. Hostile SHM header corruption (magic 0xDEADBEEF -> exit 4, ring_fault=1).
3. 25 targeted + 25 randomized hostile SHM vectors seeded from GITHUB_RUN_ID.
4. Post-fuzz recovery check on a fresh SHM bridge instance.
"""

from __future__ import annotations

import ctypes
import io
import json
import os
import random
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
    CQUR_PATH_MAX,
    CQUR_TOOL_MAX,
    CqurReqSlot,
    CqurShmHeader,
    ShmPolicyMonitor,
    ShmIpcError,
    find_c23_toolchain,
)

MOCK_MCP_SRV = (
    "import json, sys\n"
    "for line in sys.stdin:\n"
    "    m = json.loads(line)\n"
    "    if 'id' in m:\n"
    "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'ok':True}}) + '\\n')\n"
    "        sys.stdout.flush()\n"
)


class TestGauntletStorm(unittest.TestCase):
    def test_01_100_call_mixed_adversarial_mcp_storm(self) -> None:
        src = Path("examples/blender_guard.cqur").read_text(encoding="utf-8")
        ir = verify_and_lower(Parser(tokenize(src)).parse_program())
        ir_storm = json.loads(json.dumps(ir))
        for eff in ir_storm["effects"]:
            eff["refractory"] = 1000
        allowed_tool = ir_storm["effects"][0]["ops"][0]["name"]

        lines = []
        expected_allowed = 0
        expected_errors = 0
        for i in range(100):
            kind = i % 5
            if kind == 0:
                lines.append(json.dumps({
                    "jsonrpc": "2.0", "id": i + 1, "method": "tools/call",
                    "params": {"name": allowed_tool, "arguments": {}},
                }))
                expected_allowed += 1
            elif kind == 1:
                lines.append(json.dumps({
                    "jsonrpc": "2.0", "id": i + 1, "method": "tools/call",
                    "params": {"name": "rm_rf_evil", "arguments": {}},
                }))
                expected_errors += 1
            elif kind == 2:
                # Non-canonical fullwidth 'g' homoglyph
                lines.append(json.dumps({
                    "jsonrpc": "2.0", "id": i + 1, "method": "tools/call",
                    "params": {"name": "\uff47et_scene_info", "arguments": {}},
                }))
                expected_errors += 1
            elif kind == 3:
                # Batch array forbidden
                lines.append(json.dumps([{"jsonrpc": "2.0", "id": i + 1, "method": "tools/list"}]))
                expected_errors += 1
            else:
                # Root escape / null-byte path argument
                lines.append(json.dumps({
                    "jsonrpc": "2.0", "id": i + 1, "method": "tools/call",
                    "params": {"name": allowed_tool, "arguments": {"path": "../../../etc/passwd"}},
                }))
                expected_errors += 1

        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            srv = tdp / "srv.py"
            aud = tdp / "storm_audit.jsonl"
            srv.write_text(MOCK_MCP_SRV, encoding="utf-8")
            out_buf = io.StringIO()
            run_mcp_proxy(
                ir_storm,
                [sys.executable, str(srv)],
                in_stream=io.StringIO("\n".join(lines) + "\n"),
                out_stream=out_buf,
                audit_path=str(aud),
            )
            replies = [json.loads(ln) for ln in out_buf.getvalue().splitlines() if ln.strip()]
            self.assertEqual(len(replies), 100)
            ok_cnt = sum(1 for r in replies if "result" in r)
            err_cnt = sum(1 for r in replies if "error" in r)
            self.assertEqual(ok_cnt, expected_allowed)
            self.assertEqual(err_cnt, expected_errors)
            self.assertGreater(verify_audit_log(str(aud)), 0)

    def test_02_shm_magic_corruption_and_50_hostile_vectors(self) -> None:
        if not find_c23_toolchain():
            self.skipTest("No C23 compiler available")
        src = Path("examples/blender_guard.cqur").read_text(encoding="utf-8")
        ir = verify_and_lower(Parser(tokenize(src)).parse_program())
        allowed_tool = ir["effects"][0]["ops"][0]["name"]

        # Part A: Corrupted magic header -> ring_fault=1 and exit code 4
        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            with ShmPolicyMonitor(ir, work_dir=tdp) as bridge:
                bridge.header.magic = 0xDEADBEEF
                with self.assertRaises(ShmIpcError):
                    bridge.submit_and_wait(allowed_tool, timeout_s=1.0)
                proc = getattr(bridge, "proc", None) or getattr(bridge, "_proc", None)
                self.assertEqual(bridge.header.ring_fault, 1)
                if proc is not None:
                    self.assertEqual(proc.wait(timeout=3.0), 4)

        # Part B: 25 targeted hostile vectors + 25 randomized vectors
        seed_raw = os.environ.get("GITHUB_RUN_ID", "")
        seed = int(seed_raw) if seed_raw.isdigit() else 20270101
        rng = random.Random(seed)
        targeted_tools = [
            "", "unknown_tool", "A" * 63, "rm_rf", "exec\x00evil",
            "../../etc/passwd", "get_scene_info ", " get_scene_info",
            "GET_SCENE_INFO", "sh", "bash", "cmd", "powershell",
            "curl", "wget", "python", "node", "eval", "os.system",
            "delete_all", "wipe_disk", "chmod", "chown", "sudo", "su",
        ]
        self.assertEqual(len(targeted_tools), 25)

        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            with ShmPolicyMonitor(ir, work_dir=tdp) as bridge:
                for t in targeted_tools:
                    v = bridge.submit_and_wait(t, path_arg=".", timeout_s=2.0)
                    self.assertFalse(v["allowed"], f"Targeted vector allowed: {t!r}")

                for i in range(25):
                    rlen = rng.randint(1, 32)
                    rand_tool = "".join(chr(rng.randint(33, 126)) for _ in range(rlen))
                    if rand_tool == allowed_tool:
                        rand_tool = "x_" + rand_tool
                    v = bridge.submit_and_wait(rand_tool, path_arg=f"../escape_{i}", timeout_s=2.0)
                    self.assertFalse(v["allowed"], f"Random vector allowed (seed={seed}): {rand_tool!r}")

                # Verify slot bounds remain clean and post-fuzz calls still work
                ok_after = bridge.submit_and_wait(allowed_tool, path_arg="", timeout_s=2.0)
                self.assertTrue(ok_after["allowed"])

        # Part C: Post-fuzz recovery on a brand-new SHM bridge
        with tempfile.TemporaryDirectory(dir=".") as td:
            with ShmPolicyMonitor(ir, work_dir=Path(td)) as fresh:
                verdict = fresh.submit_and_wait(allowed_tool, path_arg="", timeout_s=2.0)
                self.assertTrue(verdict["allowed"])


if __name__ == "__main__":
    unittest.main()
