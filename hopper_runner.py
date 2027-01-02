import hashlib, json, os, subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional
from merkle_ledger import MerkleLedgerError, append_merkle_receipt, verify_merkle_ledger
from policy_core import is_path_within_roots

class HopperRuntimeError(RuntimeError):
    pass

def verify_audit_log(audit_path: str) -> int:
    try:
        report = verify_merkle_ledger(audit_path)
    except MerkleLedgerError as exc:
        raise HopperRuntimeError(str(exc)) from exc
    return int(report["entries"])

import re as _re

_SEAL_CLAUSE_RE = _re.compile(r"^\s*(heat|bytes|band|\d+)\s*(<=|>=|==|!=|<|>)\s*(heat|bytes|band|\d+)\s*$")

def _eval_seal(expr: str, ctx: Dict[str, int]) -> bool:
    for or_part in expr.split("||"):
        ok = True
        for atom in or_part.split("&&"):
            m = _SEAL_CLAUSE_RE.match(atom)
            if not m:
                raise HopperRuntimeError(f"[H-04 INVALID_SEAL_PREDICATE] Malformed clause '{atom.strip()}'")
            lhs, op, rhs = m.group(1), m.group(2), m.group(3)
            lv = ctx[lhs] if lhs in ctx else int(lhs)
            rv = ctx[rhs] if rhs in ctx else int(rhs)
            cond = {"<=": lv <= rv, "<": lv < rv, ">=": lv >= rv, ">": lv > rv, "==": lv == rv, "!=": lv != rv}[op]
            if not cond:
                ok = False; break
        if ok:
            return True
    return False

def _append_audit(
    audit_path: Optional[str],
    ir_sha: str,
    effect_name: str,
    tool_name: str,
    band: int,
    arguments: Dict[str, Any],
    capability_state: Optional[Dict[str, Any]] = None,
    verdict: Optional[str] = None,
    timestamp: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    return append_merkle_receipt(
        audit_path,
        ir_sha,
        effect_name,
        tool_name,
        band,
        arguments,
        capability_state=capability_state,
        verdict=verdict,
        timestamp=timestamp,
    )

def run_governed_pipeline(ir: Dict[str, Any], input_path: str, mcp_cmd: Optional[List[str]] = None, state_path: Optional[str] = None, audit_path: Optional[str] = None) -> Dict[str, Any]:
    if not ir["verbs"]:
        raise HopperRuntimeError("No verbs declared in C-qUR-IR")
    intake_sha, byte_len = "", 0
    if ir.get("intakes"):
        inc = ir["intakes"][0]
        real_in = os.path.realpath(input_path)
        roots = [os.path.realpath(r) for r in inc.get("root_paths", [])]
        if roots and not is_path_within_roots(real_in, roots):
            raise HopperRuntimeError(f"[H-02 ROOT_ESCAPE] '{real_in}' escapes membrane roots {roots}")
        raw = Path(real_in).read_bytes()
        byte_len = len(raw)
        if not (inc["min_bytes"] <= byte_len <= inc["max_bytes"]):
            raise HopperRuntimeError(f"[H-02 INTAKE_SIZE] {byte_len} bytes outside [{inc['min_bytes']}..{inc['max_bytes']}]")
        intake_sha = hashlib.sha256(raw).hexdigest()

    verbs = {v["name"]: v for v in ir["verbs"]}
    effs = {e["name"]: e for e in ir["effects"]}
    sp = Path(state_path) if state_path else None
    counts: Dict[str, int] = json.loads(sp.read_text(encoding="utf-8")).get("counts", {}) if (sp and sp.exists() and json.loads(sp.read_text(encoding="utf-8")).get("ir_sha256") == ir["ir_sha256"]) else {}
    tool_replies: List[Dict[str, Any]] = []

    def exec_verb(v: Dict[str, Any]) -> Dict[str, Any]:
        heat, sealed = 10, False
        for st in v["stages"]:
            k = st["kind"]
            if k == "observe" and byte_len == 0:
                heat += 50
            elif k == "transform" and st["verb_name"] in verbs:
                heat += exec_verb(verbs[st["verb_name"]])["heat"]
            elif k == "perform":
                en, on = st["verb_name"].split(".", 1)
                eff = effs[en]
                pre_counts = dict(counts)
                next_count = counts.get(en, 0) + 1
                if next_count > eff["refractory"]:
                    raise HopperRuntimeError(f"[H-03 REFRACTORY_RUNTIME] {en} exceeded limit {eff['refractory']}")
                p_names = [p[0] for o in eff["ops"] if o["name"] == on for p in o["params"]]
                raw_args = [a.strip('"') if a.startswith('"') else (int(a) if a.isdigit() else a) for a in st.get("args", [])]
                arg_dict = dict(zip(p_names, raw_args))
                cap_snap = {
                    "counts": pre_counts,
                    "heat": heat,
                    "ir_sha256": ir["ir_sha256"],
                    "refractory_limits": {k: int(v["refractory"]) for k, v in effs.items()},
                    "roots": [r for inc in ir.get("intakes", []) for r in inc.get("root_paths", [])],
                }
                _append_audit(audit_path, ir["ir_sha256"], en, on, eff["band"], arg_dict, capability_state=cap_snap, verdict="ALLOWED")
                counts[en] = next_count
                if sp:
                    sp.write_text(json.dumps({"ir_sha256": ir["ir_sha256"], "counts": counts}, sort_keys=True) + "\n", encoding="utf-8")
                if mcp_cmd:
                    init_m = json.dumps({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "hopper-runner", "version": "0.4.0"}}})
                    call_m = json.dumps({"jsonrpc": "2.0", "id": counts[en], "method": "tools/call", "params": {"name": on, "arguments": arg_dict, "_hopper_band": eff["band"], "_hopper_ir": ir["ir_sha256"]}})
                    try:
                        proc = subprocess.run(mcp_cmd, input=f"{init_m}\n{call_m}\n", capture_output=True, text=True, check=True)
                        replies = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
                    except (subprocess.CalledProcessError, json.JSONDecodeError, OSError) as exc:
                        raise HopperRuntimeError(f"[H-03 MCP_TRANSPORT] Failed calling {en}.{on}: {exc}") from exc
                    tool_replies.append(replies[-1] if replies else {})
                heat += 15
            elif k == "seal":
                sealed = _eval_seal(st["arg"], {"heat": heat, "bytes": byte_len, "band": v["band"]})
        if not sealed:
            raise HopperRuntimeError(f"[H-04 SEAL_REJECTED] Verb '{v['name']}' failed runtime seal predicate (heat={heat}, bytes={byte_len})")
        return {"heat": heat, "sealed": True}

    res = exec_verb(ir["verbs"][-1])
    seal_cap = {
        "counts": dict(counts),
        "heat": res["heat"],
        "ir_sha256": ir["ir_sha256"],
        "refractory_limits": {k: int(v["refractory"]) for k, v in effs.items()},
        "roots": [r for inc in ir.get("intakes", []) for r in inc.get("root_paths", [])],
    }
    seal_rec = _append_audit(audit_path, ir["ir_sha256"], "SEAL", ir["spec_id"], 0, {"bytes": byte_len, "heat": res["heat"]}, capability_state=seal_cap, verdict="SEALED")
    out_res = {"status": "SEALED", "spec_id": ir["spec_id"], "ir_sha256": ir["ir_sha256"], "intake_sha256": intake_sha, "bytes": byte_len, "heat": res["heat"], "mcp_calls": len(tool_replies), "replies": tool_replies}
    if seal_rec:
        out_res["merkle_root"] = seal_rec["merkle_root"]
        out_res["receipt_hash"] = seal_rec["receipt_hash"]
    return out_res
