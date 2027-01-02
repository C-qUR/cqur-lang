"""Tests for unified policy_core resolver and D-01..D-04 disclosures (v1.2.0)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from attenuate import _effective_tools
from auto_guard import wrap_mcp_config
from bandpass_checker import verify_and_lower
from lexer import tokenize
from mcp_proxy import _build_policy_table
from parser import Parser
from policy_core import (
    evaluate_env_disclosures,
    evaluate_policy_disclosures,
    evaluate_release_preflight,
    evaluate_runtime_disclosures,
    resolve_ir_policy,
)
from shm_ipc import _extract_ir_policy


class TestPolicyCoreV120(unittest.TestCase):
    def test_01_single_resolver_parity_across_all_backends(self) -> None:
        files = [
            "examples/blender_guard.cqur",
            "examples/fs_guard.cqur",
            "examples/git_audit.cqur",
            "examples/mcp_pipeline.cqur",
            "examples/repo_sanitize.cqur",
        ]
        for f in files:
            src = Path(f).read_text(encoding="utf-8")
            ir = verify_and_lower(Parser(tokenize(src)).parse_program())
            core_tools = set(resolve_ir_policy(ir)["tools"].keys())
            proxy_tools = set(_build_policy_table(ir).keys())
            shm_tools = {t["tool"] for t in _extract_ir_policy(ir)[0]}
            att_tools = set(_effective_tools(ir).keys())
            self.assertEqual(core_tools, proxy_tools, f"proxy mismatch on {f}")
            self.assertEqual(core_tools, shm_tools, f"shm mismatch on {f}")
            self.assertEqual(core_tools, att_tools, f"attenuate mismatch on {f}")

        nc_src = (
            'spec "NonContig.v1"\n'
            'membrane M { deny band 0..0; allow band 1..1; deny band 2..3; root "."; }\n'
            "atom A { d: Slice<u8, 1..64>, band: Band<1>, }\n"
            'extern "mcp:d" effect E @band(1) @refractory(5) { op read(x: Str) -> u32; }\n'
            'verb v(a: linear A) -> Sealed @band(1) @uses(M, E) { a |> perform E.read("x") |> seal(heat <= 60) }\n'
        )
        nc_ir = verify_and_lower(Parser(tokenize(nc_src)).parse_program())
        self.assertEqual(resolve_ir_policy(nc_ir)["allowed_bands"], [1])

    def test_02_d01_policy_disclosures_and_strict_mode(self) -> None:
        src = (
            'spec "Omit.v1"\n'
            "membrane Used { allow band 0..1; }\n"
            "membrane Dead { allow band 0..1; }\n"
            "atom A { d: Slice<u8, 1..64>, band: Band<0>, }\n"
            'extern "mcp:d" effect E @band(1) @refractory(5) { op ping(x: Str) -> u32; }\n'
            'verb v(a: linear A) -> Sealed @band(1) @uses(Used, E) { a |> perform E.ping("x") |> seal(heat <= 60) }\n'
        )
        ir = verify_and_lower(Parser(tokenize(src)).parse_program())
        codes = {d["code"] for d in evaluate_policy_disclosures(ir)}
        self.assertIn("D-01_NO_ROOT_JAIL", codes)
        self.assertIn("D-01_UNUSED_MEMBRANE", codes)

        with tempfile.TemporaryDirectory(dir=".") as td:
            p = Path(td) / "omit.cqur"
            p.write_text(src, encoding="ascii")
            r = subprocess.run([sys.executable, "cqurc.py", str(p), "--check", "--strict"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn("D-01_NO_ROOT_JAIL", r.stderr)

    def test_03_d02_runtime_disclosures_surface_omitted_audit_and_state(self) -> None:
        ir = verify_and_lower(Parser(tokenize(Path("examples/blender_guard.cqur").read_text(encoding="utf-8"))).parse_program())
        codes_none = {d["code"] for d in evaluate_runtime_disclosures(ir, None, None)}
        self.assertIn("D-02_NO_AUDIT_LEDGER", codes_none)
        self.assertIn("D-02_EPHEMERAL_STATE", codes_none)
        codes_full = {d["code"] for d in evaluate_runtime_disclosures(ir, "s.json", "a.jsonl")}
        self.assertNotIn("D-02_NO_AUDIT_LEDGER", codes_full)
        self.assertNotIn("D-02_EPHEMERAL_STATE", codes_full)

    def test_04_d03_env_disclosures_detect_unprotected_siblings(self) -> None:
        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            cfg = tdp / "mcp.json"
            aud = tdp / "aud"
            cfg.write_text(json.dumps({"mcpServers": {"demo": {"command": "python", "args": ["s.py"]}}}), encoding="utf-8")
            discs_before = evaluate_env_disclosures([cfg])
            self.assertEqual(len(discs_before), 1)
            self.assertEqual(discs_before[0]["code"], "D-03_UNPROTECTED_MCP_SERVER")
            wrap_mcp_config(cfg, Path(".").resolve(), audit_dir=aud)
            discs_after = evaluate_env_disclosures([cfg])
            self.assertEqual(len(discs_after), 0)

    def test_05_d04_preflight_passes_on_live_repo_and_cli(self) -> None:
        import cqurc
        rep = evaluate_release_preflight(Path("."), cqurc.VERSION)
        self.assertTrue(rep["sealed"], f"Preflight failed: {rep['disclosures']} / {rep['sterilize']['violations']}")
        r = subprocess.run([sys.executable, "cqurc.py", "--preflight"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PREFLIGHT_SEALED", r.stdout)


if __name__ == "__main__":
    unittest.main()
