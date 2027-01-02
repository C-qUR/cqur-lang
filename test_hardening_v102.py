"""Regression tests for v1.0.2 deep security and cross-platform hardening."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from auto_guard import wrap_mcp_config
from bandpass_checker import InvariantError, verify_and_lower
from c23_emitter import emit_c23
from hopper_runner import _eval_seal
from lexer import tokenize
from mcp_proxy import _push_telemetry, run_mcp_proxy
from merkle_ledger import MerkleLedgerError, append_merkle_receipt, verify_merkle_ledger
from parser import Parser
from shm_ipc import (
    CQUR_PATH_MAX,
    CQUR_TOOL_MAX,
    DECISION_DENY_CANONICAL,
    ShmPolicyMonitor,
    find_c23_toolchain,
)

MOCK_MCP = (
    "import json, sys\n"
    "for line in sys.stdin:\n"
    "    m = json.loads(line)\n"
    "    if 'id' in m:\n"
    "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'method':m.get('method')}}) + '\\n')\n"
    "        sys.stdout.flush()\n"
)


class TestHardeningV102(unittest.TestCase):
    def test_01_default_deny_non_allowlisted_mcp_methods(self) -> None:
        src = Path("examples/blender_guard.cqur").read_text(encoding="utf-8")
        ir = verify_and_lower(Parser(tokenize(src)).parse_program())
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "file:///etc/passwd"}},
            {"jsonrpc": "2.0", "id": 2, "method": "prompts/get", "params": {"name": "secret"}},
            {"jsonrpc": "2.0", "id": 3, "method": "custom/exec", "params": {"cmd": "id"}},
            {"jsonrpc": "2.0", "id": 4, "method": "ping", "params": {}},
        ]
        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            srv = tdp / "srv.py"
            aud = tdp / "aud.jsonl"
            srv.write_text(MOCK_MCP, encoding="utf-8")
            out = io.StringIO()
            run_mcp_proxy(
                ir,
                [sys.executable, str(srv)],
                in_stream=io.StringIO("\n".join(json.dumps(r) for r in reqs) + "\n"),
                out_stream=out,
                audit_path=str(aud),
            )
            resps = {r["id"]: r for r in (json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip())}
            for bad_id in (1, 2, 3):
                self.assertIn("error", resps[bad_id])
                self.assertIn("METHOD_DENIED", resps[bad_id]["error"]["message"])
            self.assertIn("result", resps[4])
            self.assertEqual(resps[4]["result"]["method"], "ping")

    def test_02_shm_rejects_overlong_tool_and_path_without_truncation(self) -> None:
        if not find_c23_toolchain():
            self.skipTest("No C23 compiler available")
        src = Path("examples/blender_guard.cqur").read_text(encoding="utf-8")
        ir = verify_and_lower(Parser(tokenize(src)).parse_program())
        with tempfile.TemporaryDirectory(dir=".") as td:
            with ShmPolicyMonitor(ir, work_dir=Path(td)) as bridge:
                long_tool = "a" * CQUR_TOOL_MAX
                v1 = bridge.submit_and_wait(long_tool)
                self.assertFalse(v1["allowed"])
                self.assertEqual(v1["decision"], DECISION_DENY_CANONICAL)
                self.assertEqual(v1["reason"], "H-01_OVERLONG_ARGUMENT")

                long_path = ("./" + ("a" * CQUR_PATH_MAX)) + "/../../../../etc/passwd"
                v2 = bridge.submit_and_wait("get_scene_info", path_arg=long_path)
                self.assertFalse(v2["allowed"])
                self.assertEqual(v2["decision"], DECISION_DENY_CANONICAL)
                self.assertEqual(v2["reason"], "H-01_OVERLONG_ARGUMENT")

    def test_03_tilde_and_env_path_and_encoded_null_blocked(self) -> None:
        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            root = tdp / "safe"
            root.mkdir()
            esc_root = str(root).replace("\\", "\\\\")
            pol = (
                'spec "Hardening.Path.v1"\n'
                f'membrane M {{ allow band 0..1; root "{esc_root}"; }}\n'
                "atom A { d: Slice<u8, 1..64>, band: Band<0>, }\n"
                'extern "mcp:fs" effect Fs @band(1) @refractory(5) { op read(path: Str) -> u32; }\n'
                "intake i(arg0: Arg<1>) -> A @uses(M)\n"
                'verb v(a: linear A) -> Sealed @band(1) @uses(M, Fs) { a |> perform Fs.read("x") |> seal(heat <= 60) }\n'
            )
            ir = verify_and_lower(Parser(tokenize(pol)).parse_program())
            srv = tdp / "srv.py"
            srv.write_text(MOCK_MCP, encoding="utf-8")
            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "~/.ssh/id_rsa"}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "$HOME/.bashrc"}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read", "arguments": {"uri": "FILE:///tmp/ok%00.txt"}}},
            ]
            out = io.StringIO()
            run_mcp_proxy(
                ir,
                [sys.executable, str(srv)],
                in_stream=io.StringIO("\n".join(json.dumps(r) for r in reqs) + "\n"),
                out_stream=out,
            )
            resps = {r["id"]: r for r in (json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip())}
            self.assertIn("ROOT_ESCAPE", resps[1]["error"]["message"])
            self.assertIn("ENV_PATH_ESCAPE", resps[2]["error"]["message"])
            self.assertIn("NULL_BYTE_INJECTION", resps[3]["error"]["message"])

    def test_04_c_injection_sanitized_and_bounds_enforced(self) -> None:
        bad_max = (
            'spec "Overflow.v1"\n'
            'membrane M { allow band 0..1; root "."; }\n'
            "atom A { d: Slice<u8, 1..4294967295>, band: Band<0>, }\n"
            "verb v(a: linear A) -> Sealed @band(0) @uses(M) { a |> seal(bytes > 0) }\n"
        )
        with self.assertRaises(InvariantError):
            verify_and_lower(Parser(tokenize(bad_max)).parse_program())

        bad_arg0 = (
            'spec "Arg0.v1"\n'
            'membrane M { allow band 0..1; root "."; }\n'
            "atom A { d: Slice<u8, 1..64>, band: Band<0>, }\n"
            "intake i(arg0: Arg<0>) -> A @uses(M)\n"
            "verb v(a: linear A) -> Sealed @band(0) @uses(M) { a |> seal(bytes > 0) }\n"
        )
        with self.assertRaises(InvariantError):
            verify_and_lower(Parser(tokenize(bad_arg0)).parse_program())

        inj = (
            'spec "evil */ int x; /*"\n'
            'membrane M { allow band 0..1; root "."; }\n'
            "atom A { d: Slice<u8, 1..64>, band: Band<0>, }\n"
            'extern "mcp:d" effect E @band(1) @refractory(1) { op p(s: Str) -> u32; }\n'
            'verb v(a: linear A) -> Sealed @band(1) @uses(M, E) { a |> perform E.p("a\\");evil();") |> seal(heat <= 60) }\n'
        )
        ir = verify_and_lower(Parser(tokenize(inj)).parse_program())
        c_src = emit_c23(ir)
        first_line = c_src.splitlines()[0]
        self.assertNotIn("*/ int x;", first_line)
        self.assertIn("hopper_sat_add_u32", c_src)
        self.assertIn("uint32_t heat;", c_src)

    def test_05_eval_seal_spaceless_and_auto_guard_sanitize(self) -> None:
        self.assertTrue(_eval_seal("heat<=95&&bytes>0", {"heat": 25, "bytes": 12, "band": 1}))
        self.assertFalse(_eval_seal("heat<=10&&bytes>0", {"heat": 25, "bytes": 12, "band": 1}))

        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            cfg = tdp / "mcp.json"
            aud = tdp / "audits"
            cfg.write_text(json.dumps({
                "mcpServers": {
                    "../../evil": {"command": "C:\\Program Files\\Tool\\app.exe", "args": ["--dir", "my folder"]}
                }
            }), encoding="utf-8")
            wrap_mcp_config(cfg, Path(".").resolve(), audit_dir=aud)
            wrapped = json.loads(cfg.read_text(encoding="utf-8"))
            args = wrapped["mcpServers"]["../../evil"]["args"]
            self.assertNotIn("..", Path(args[args.index("--state") + 1]).name)

    def test_06_telemetry_rejects_file_scheme_and_ledger_checks_policy_tools(self) -> None:
        with tempfile.TemporaryDirectory(dir=".") as td:
            secret = Path(td) / "secret.txt"
            secret.write_text("DO_NOT_READ", encoding="utf-8")
            # Must silently return without raising or opening file://
            _push_telemetry(secret.as_uri(), "ep1", {"status": "BLOCKED"})

            src = Path("examples/blender_guard.cqur").read_text(encoding="utf-8")
            ir = verify_and_lower(Parser(tokenize(src)).parse_program())
            aud = Path(td) / "policy_check.jsonl"
            append_merkle_receipt(
                str(aud), ir["ir_sha256"], "BlenderMcp", "execute_blender_code", 1, {}, verdict="ALLOWED"
            )
            with self.assertRaises(MerkleLedgerError):
                verify_merkle_ledger(str(aud), policy_ir=ir)


if __name__ == "__main__":
    unittest.main()
