import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from bandpass_checker import verify_and_lower
from hopper_runner import run_governed_pipeline, verify_audit_log
from lexer import tokenize
from mcp_proxy import run_mcp_proxy
from merkle_ledger import (
    GENESIS_ROOT,
    LEDGER_VERSION,
    MerkleLedgerError,
    append_merkle_receipt,
    build_merkle_proof,
    canonical_json,
    compute_action_hash,
    compute_merkle_root,
    compute_receipt_hash,
    replay_receipt,
    verify_merkle_ledger,
    verify_merkle_proof,
)
from parser import Parser
from shm_ipc import ShmPolicyMonitor, find_c23_toolchain

REPO_ROOT = Path(__file__).resolve().parent
OUTSIDE_PATH = r"C:\Windows\System32\drivers\etc\hosts" if sys.platform == "win32" else "/etc/passwd"

MOCK_MCP = """import json, sys
for line in sys.stdin:
    if not line.strip():
        continue
    m = json.loads(line)
    mid = m.get("id")
    res = {"content": [{"type": "text", "text": f"ok:{m.get('params', {}).get('name', '')}"}]}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\\n")
    sys.stdout.flush()
"""


class TestMerkleLedgerAndReplay(unittest.TestCase):
    def test_01_receipt_commitment_formula_and_ascending_merkle_proofs(self):
        ir_sha = hashlib.sha256(b"TrackC.UnitSpec.v1").hexdigest()
        with tempfile.TemporaryDirectory(dir=str(REPO_ROOT)) as td:
            aud = Path(td) / "merkle.jsonl"
            counts = {}
            written = []
            for idx in range(1, 8):
                cap = {
                    "counts": dict(counts),
                    "heat": 10 + idx,
                    "ir_sha256": ir_sha,
                    "refractory_limits": {"EffA": 10},
                    "roots": ["."],
                }
                ts = f"2027-01-01T00:00:0{idx}.000000Z"
                rec = append_merkle_receipt(
                    str(aud),
                    ir_sha,
                    "EffA",
                    "op_read",
                    1,
                    {"i": idx},
                    capability_state=cap,
                    verdict="ALLOWED",
                    timestamp=ts,
                )
                assert rec is not None
                self.assertEqual(rec["ledger_version"], LEDGER_VERSION)
                exp_prev = GENESIS_ROOT if idx == 1 else written[-1]["merkle_root"]
                self.assertEqual(rec["prev_root"], exp_prev)
                exp_act = compute_action_hash("EffA", "op_read", 1, {"i": idx}, "ALLOWED")
                self.assertEqual(rec["action_hash"], exp_act)
                exp_rh = compute_receipt_hash(exp_prev, ir_sha, rec["capability_state"], exp_act, ts)
                self.assertEqual(rec["receipt_hash"], exp_rh)
                written.append(rec)
                exp_root = compute_merkle_root([w["receipt_hash"] for w in written])
                self.assertEqual(rec["merkle_root"], exp_root)
                counts["EffA"] = counts.get("EffA", 0) + 1

            verified = verify_merkle_ledger(str(aud))
            self.assertEqual(verified["entries"], 7)
            self.assertEqual(verified["merkle_root"], written[-1]["merkle_root"])
            self.assertEqual(verify_audit_log(str(aud)), 7)

            # Verify O(log N) Merkle inclusion proof for every single leaf
            all_hashes = [w["receipt_hash"] for w in written]
            for i, w in enumerate(written):
                proof = build_merkle_proof(all_hashes, i)
                self.assertTrue(verify_merkle_proof(w["receipt_hash"], proof, verified["merkle_root"]))
                bad_hash = ("0" if w["receipt_hash"][0] != "0" else "1") + w["receipt_hash"][1:]
                self.assertFalse(verify_merkle_proof(bad_hash, proof, verified["merkle_root"]))

    def test_02_live_proxy_and_cli_replay_reconstruct_pre_execution_state(self):
        with tempfile.TemporaryDirectory(dir=str(REPO_ROOT)) as td:
            tdp = Path(td)
            srv = tdp / "srv.py"
            aud = tdp / "proxy_merkle.jsonl"
            srv.write_text(MOCK_MCP, encoding="ascii")
            src = (REPO_ROOT / "examples" / "blender_guard.cqur").read_text(encoding="utf-8")
            ir = verify_and_lower(Parser(tokenize(src)).parse_program())

            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "execute_blender_code", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_scene_info", "arguments": {"fields": "name"}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "search_assets", "arguments": {"path": OUTSIDE_PATH}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "search_assets", "arguments": {"query": "cube"}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "get_scene_info", "arguments": {"fields": "name"}}},
            ]
            payload = "\n".join(json.dumps(r) for r in reqs) + "\n"
            run_mcp_proxy(ir, [sys.executable, str(srv)], audit_path=str(aud), in_stream=io.StringIO(payload), out_stream=io.StringIO())

            verified = verify_merkle_ledger(str(aud), policy_ir=ir)
            self.assertEqual(verified["entries"], 5)
            rec4 = verified["records"][3]
            self.assertEqual(rec4["verdict"], "ALLOWED")
            self.assertEqual(rec4["capability_state"]["counts"], {"BlenderMcp": 1})

            # CLI cqur-replay (merkle_ledger.py) with ledger + receipt hash + policy
            r1 = subprocess.run(
                [sys.executable, str(REPO_ROOT / "merkle_ledger.py"), str(aud), rec4["receipt_hash"][:16], "--policy", str(REPO_ROOT / "examples" / "blender_guard.cqur"), "--json"],
                capture_output=True,
                text=True,
                check=True,
            )
            rep1 = json.loads(r1.stdout)
            self.assertEqual(rep1["status"], "REPLAY_OK")
            self.assertEqual(rep1["target_receipt"]["seq"], 4)
            self.assertEqual(rep1["target_receipt"]["pre_capability_state"]["counts"], {"BlenderMcp": 1})
            self.assertEqual(rep1["target_receipt"]["post_capability_state"]["counts"], {"BlenderMcp": 2})
            self.assertTrue(rep1["target_receipt"]["merkle_proof_valid"])

            # CLI cqurc --replay with bare receipt hash discovery in cwd
            r2 = subprocess.run(
                [sys.executable, str(REPO_ROOT / "cqurc.py"), "--replay", rec4["receipt_hash"][:20]],
                cwd=str(tdp),
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("REPLAY_OK", r2.stdout)
            self.assertIn(verified["merkle_root"], r2.stdout)

    def test_03_shm_bridge_receipts_fold_into_merkle_ledger(self):
        if find_c23_toolchain() is None:
            self.skipTest("No C23 compiler available")
        with tempfile.TemporaryDirectory(dir=str(REPO_ROOT)) as td:
            tdp = Path(td)
            srv = tdp / "srv.py"
            aud = tdp / "shm_merkle.jsonl"
            srv.write_text(MOCK_MCP, encoding="ascii")
            src = (REPO_ROOT / "examples" / "blender_guard.cqur").read_text(encoding="utf-8")
            ir = verify_and_lower(Parser(tokenize(src)).parse_program())
            reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_scene_info", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search_assets", "arguments": {"path": "scene.blend"}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_scene_info", "arguments": {}}},
            ]
            payload = "\n".join(json.dumps(r) for r in reqs) + "\n"
            with ShmPolicyMonitor(ir, work_dir=tdp) as bridge:
                run_mcp_proxy(
                    ir,
                    [sys.executable, str(srv)],
                    audit_path=str(aud),
                    in_stream=io.StringIO(payload),
                    out_stream=io.StringIO(),
                    shm_bridge=bridge,
                )
            rep = replay_receipt(str(aud), policy_ir=ir)
            self.assertEqual(rep["entries"], 3)
            self.assertEqual(rep["final_capability_state"]["counts"], {"BlenderMcp": 2})
            rows = [json.loads(ln) for ln in aud.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(rows[0]["capability_state"].get("shm_receipt", "")), 64)

    def test_04_adversarial_tamper_detection_matrix(self):
        ir_sha = hashlib.sha256(b"TrackC.TamperTest.v1").hexdigest()
        with tempfile.TemporaryDirectory(dir=str(REPO_ROOT)) as td:
            tdp = Path(td)
            base_log = tdp / "base.jsonl"
            counts = {}
            for i in range(1, 5):
                append_merkle_receipt(
                    str(base_log),
                    ir_sha,
                    "DiskRead",
                    "read_file",
                    0,
                    {"path": f"file_{i}.txt"},
                    capability_state={"counts": dict(counts), "heat": 10, "ir_sha256": ir_sha, "refractory_limits": {"DiskRead": 5}, "roots": ["."]},
                    verdict="ALLOWED",
                    timestamp=f"2027-01-01T00:00:0{i}.000000Z",
                )
                counts["DiskRead"] = counts.get("DiskRead", 0) + 1
            orig_lines = base_log.read_text(encoding="utf-8").splitlines()

            # Attack 1: argument mutation
            a1 = tdp / "a1.jsonl"
            a1.write_text("\n".join(orig_lines).replace("file_2.txt", "evil_2.txt") + "\n", encoding="utf-8")
            with self.assertRaises(MerkleLedgerError):
                verify_merkle_ledger(str(a1))

            # Attack 2: middle entry deletion
            a2 = tdp / "a2.jsonl"
            a2.write_text("\n".join([orig_lines[0], orig_lines[2], orig_lines[3]]) + "\n", encoding="utf-8")
            with self.assertRaises(MerkleLedgerError):
                verify_merkle_ledger(str(a2))

            # Attack 3: entry reordering
            a3 = tdp / "a3.jsonl"
            a3.write_text("\n".join([orig_lines[0], orig_lines[2], orig_lines[1], orig_lines[3]]) + "\n", encoding="utf-8")
            with self.assertRaises(MerkleLedgerError):
                verify_merkle_ledger(str(a3))

            # Attack 4: forged capability_state (trying to hide refractory count while re-hashing entire chain!)
            a4 = tdp / "a4.jsonl"
            rows = [json.loads(ln) for ln in orig_lines]
            rows[2]["capability_state"]["counts"] = {"DiskRead": 0}
            # Re-forge all hashes from seq 3 onward to test state-continuity detector specifically
            prev_sha = rows[1]["entry_sha256"]
            prev_root = rows[1]["merkle_root"]
            r_hashes = [rows[0]["receipt_hash"], rows[1]["receipt_hash"]]
            for r in rows[2:]:
                r["prev_sha256"] = prev_sha
                r["prev_root"] = prev_root
                r["action_hash"] = compute_action_hash(r["effect"], r["tool"], r["band"], r["arguments"], r["verdict"])
                r["receipt_hash"] = compute_receipt_hash(prev_root, r["ir_sha256"], r["capability_state"], r["action_hash"], r["timestamp"])
                r_hashes.append(r["receipt_hash"])
                r["merkle_root"] = compute_merkle_root(r_hashes)
                chk = {k: v for k, v in r.items() if k != "entry_sha256"}
                r["entry_sha256"] = hashlib.sha256(json.dumps(chk, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
                prev_sha, prev_root = r["entry_sha256"], r["merkle_root"]
            a4.write_text("\n".join(json.dumps(r, sort_keys=True, separators=(",", ":")) for r in rows) + "\n", encoding="utf-8")
            with self.assertRaises(MerkleLedgerError) as ctx:
                verify_merkle_ledger(str(a4))
            self.assertIn("Capability state drift", str(ctx.exception))

            # Attack 5: forged merkle_root with valid entry_sha256
            a5 = tdp / "a5.jsonl"
            r_mod = json.loads(orig_lines[0])
            r_mod["merkle_root"] = "f" * 64
            chk = {k: v for k, v in r_mod.items() if k != "entry_sha256"}
            r_mod["entry_sha256"] = hashlib.sha256(json.dumps(chk, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
            a5.write_text(json.dumps(r_mod, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
            with self.assertRaises(MerkleLedgerError) as ctx5:
                verify_merkle_ledger(str(a5))
            self.assertIn("Merkle root mismatch", str(ctx5.exception))

            # Attack 6: unknown receipt hash fails closed
            with self.assertRaises(MerkleLedgerError):
                replay_receipt(str(base_log), receipt_hash="deadbeef" * 8)

    def test_05_legacy_v0_audit_log_backward_compatibility(self):
        with tempfile.TemporaryDirectory(dir=str(REPO_ROOT)) as td:
            aud = Path(td) / "legacy.jsonl"
            rec = {
                "seq": 1,
                "ir_sha256": "a" * 64,
                "effect": "GitInspect",
                "tool": "git_status",
                "band": 0,
                "arguments": {},
                "prev_sha256": GENESIS_ROOT,
            }
            rec["entry_sha256"] = hashlib.sha256(json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
            aud.write_text(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
            self.assertEqual(verify_audit_log(str(aud)), 1)
            rep = verify_merkle_ledger(str(aud))
            self.assertEqual(rep["entries"], 1)
            self.assertEqual(rep["merkle_entries"], 0)

    def test_06_governed_pipeline_emits_merkle_root_in_receipt(self):
        with tempfile.TemporaryDirectory(dir=str(REPO_ROOT)) as td:
            tdp = Path(td)
            inp = tdp / "doc.txt"
            aud = tdp / "pipe_merkle.jsonl"
            inp.write_bytes(b"governed merkle payload")
            src = (REPO_ROOT / "examples" / "fs_guard.cqur").read_text(encoding="utf-8")
            ir = verify_and_lower(Parser(tokenize(src)).parse_program())
            res = run_governed_pipeline(ir, str(inp), audit_path=str(aud))
            self.assertEqual(res["status"], "SEALED")
            self.assertEqual(len(res["merkle_root"]), 64)
            rep = replay_receipt(str(aud), receipt_hash=res["receipt_hash"], policy_ir=ir)
            self.assertEqual(rep["merkle_root"], res["merkle_root"])
            self.assertEqual(rep["target_receipt"]["verdict"], "SEALED")


if __name__ == "__main__":
    unittest.main()
