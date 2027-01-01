import hashlib, json, os, subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

class HopperRuntimeError(RuntimeError):
    pass

def verify_audit_log(audit_path: str) -> int:
    prev, count = "0" * 64, 0
    for raw in Path(audit_path).read_text(encoding="utf-8").splitlines():
        if not raw.strip(): continue
        rec = json.loads(raw)
        got = rec.pop("entry_sha256")
        if rec.get("prev_sha256") != prev:
            raise HopperRuntimeError(f"Audit chain broken at seq {rec.get('seq')}")
        calc = hashlib.sha256(json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        if calc != got:
            raise HopperRuntimeError(f"Audit hash tampered at seq {rec.get('seq')}")
        prev, count = got, count + 1
    return count

def _eval_seal(expr: str, ctx: Dict[str, int]) -> bool:
    for or_part in expr.split("||"):
        ok = True
        for atom in or_part.split("&&"):
            lhs, op, rhs = atom.strip().split()
            lv = ctx[lhs] if lhs in ctx else int(lhs)
            rv = ctx[rhs] if rhs in ctx else int(rhs)
            cond = {"<=": lv <= rv, "<": lv < rv, ">=": lv >= rv, ">": lv > rv, "==": lv == rv, "!=": lv != rv}[op]
            if not cond:
                ok = False; break
        if ok:
            return True
    return False

def _append_audit(audit_path: Optional[str], ir_sha: str, effect_name: str, tool_name: str, band: int, arguments: Dict[str, Any]) -> None:
    if not audit_path: return
    ap = Path(audit_path)
    prev, seq = "0" * 64, 1
    if ap.exists():
        existing = [ln for ln in ap.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if existing:
            last = json.loads(existing[-1])
            prev, seq = last["entry_sha256"], int(last["seq"]) + 1
    rec: Dict[str, Any] = {"seq": seq, "ir_sha256": ir_sha, "effect": effect_name, "tool": tool_name, "band": band, "arguments": arguments, "prev_sha256": prev}
    rec["entry_sha256"] = hashlib.sha256(json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    with ap.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")

def run_governed_pipeline(ir: Dict[str, Any], input_path: str, mcp_cmd: Optional[List[str]] = None, state_path: Optional[str] = None, audit_path: Optional[str] = None) -> Dict[str, Any]:
    if not ir["verbs"]:
        raise HopperRuntimeError("No verbs declared in Hopper-IR")
    intake_sha, byte_len = "", 0
    if ir.get("intakes"):
        inc = ir["intakes"][0]
        real_in = os.path.realpath(input_path)
        roots = [os.path.realpath(r) for r in inc.get("root_paths", [])]
        if roots and not any(os.path.commonpath([real_in, r]) == r for r in roots):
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
                counts[en] = counts.get(en, 0) + 1
                if counts[en] > eff["refractory"]:
                    raise HopperRuntimeError(f"[H-03 REFRACTORY_RUNTIME] {en} exceeded limit {eff['refractory']}")
                if sp:
                    sp.write_text(json.dumps({"ir_sha256": ir["ir_sha256"], "counts": counts}, sort_keys=True) + "\n", encoding="utf-8")
                p_names = [p[0] for o in eff["ops"] if o["name"] == on for p in o["params"]]
                raw_args = [a.strip('"') if a.startswith('"') else (int(a) if a.isdigit() else a) for a in st.get("args", [])]
                arg_dict = dict(zip(p_names, raw_args))
                _append_audit(audit_path, ir["ir_sha256"], en, on, eff["band"], arg_dict)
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
    _append_audit(audit_path, ir["ir_sha256"], "SEAL", ir["spec_id"], 0, {"bytes": len(raw), "heat": res["heat"]})
    return {"status": "SEALED", "spec_id": ir["spec_id"], "ir_sha256": ir["ir_sha256"], "intake_sha256": intake_sha, "bytes": byte_len, "heat": res["heat"], "mcp_calls": len(tool_replies), "replies": tool_replies}
