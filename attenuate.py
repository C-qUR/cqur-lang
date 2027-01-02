"""Monotonic E_down Capability Attenuation for C-qUR-IR.

Allows a parent agent or operator holding a compiled C-qUR-IR policy to mint
strictly narrower child capability policies for delegated sub-agents, tools,
or sessions. Any attempt to widen band ceiling, root scope, refractory cap,
or tool set fails closed with AttenuationError.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from typing import Any, Dict, List, Optional, Set, Tuple


class AttenuationError(ValueError):
    """Raised when a child policy attempts to widen parent capabilities."""

    def __init__(self, code: str, message: str):
        super().__init__(f"[{code}] {message}")
        self.code = code


def _compute_ir_sha256(ir_body: Dict[str, Any]) -> str:
    payload = {k: v for k, v in ir_body.items() if k != "ir_sha256"}
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(canon).hexdigest()


from policy_core import is_path_within_roots, membrane_band_decision, resolve_ir_policy

def _membrane_permits_band(m: Dict[str, Any], band: int) -> Tuple[bool, bool]:
    return membrane_band_decision(m, band)

def _effective_band_set(ir: Dict[str, Any]) -> Set[int]:
    return set(resolve_ir_policy(ir)["allowed_bands"])

def _effective_roots(ir: Dict[str, Any]) -> List[str]:
    return list(resolve_ir_policy(ir)["roots"])

def _effective_tools(ir: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {
        tname: {
            "effect": tinfo["effect"],
            "band": int(tinfo["band"]),
            "refractory": int(tinfo["refractory"]),
        }
        for tname, tinfo in resolve_ir_policy(ir)["tools"].items()
    }


def attenuate_ir(
    parent_ir: Dict[str, Any],
    max_band: Optional[int] = None,
    sub_roots: Optional[List[str]] = None,
    max_refractory: Optional[int] = None,
    allow_tools: Optional[List[str]] = None,
    child_spec_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Derive a strictly attenuated child C-qUR-IR from parent_ir."""
    parent_sha = str(parent_ir["ir_sha256"])
    if _compute_ir_sha256(parent_ir) != parent_sha:
        raise AttenuationError("H-05", "ATTENUATION_PARENT_HASH_TAMPERED: parent ir_sha256 mismatch")
    parent_bands = _effective_band_set(parent_ir)
    parent_max_band = max(parent_bands) if parent_bands else -1
    parent_roots = _effective_roots(parent_ir)
    parent_tools = _effective_tools(parent_ir)
    parent_max_ref = max((int(e["refractory"]) for e in parent_ir.get("effects", [])), default=0)

    child = copy.deepcopy(parent_ir)
    child.pop("ir_sha256", None)

    if child_spec_id:
        child["spec_id"] = str(child_spec_id)
    else:
        child["spec_id"] = f"{parent_ir['spec_id']}.child"

    eff_max_band = parent_max_band
    if max_band is not None:
        if max_band < 0:
            raise AttenuationError("H-01", f"ATTENUATION_INVALID_BAND: max_band must be >= 0 (got {max_band})")
        if parent_ir.get("membranes") and max_band > parent_max_band:
            raise AttenuationError(
                "H-01",
                f"ATTENUATION_BAND_WIDENING: requested max_band={max_band} exceeds parent max_band={parent_max_band}",
            )
        eff_max_band = max_band
        child_bands = sorted(b for b in parent_bands if b <= eff_max_band)
        denied_bands = sorted({0, 1, 2, 3} - set(child_bands))
        for m in child.get("membranes", []):
            new_rules = [
                {"action": "allow", "band_min": b, "band_max": b, "root_path": None, "span": {"line": 0, "col": 0}}
                for b in child_bands
            ] + [
                {"action": "deny", "band_min": b, "band_max": b, "root_path": None, "span": {"line": 0, "col": 0}}
                for b in denied_bands
            ]
            non_band_rules = [r for r in m.get("rules", []) if isinstance(r, dict) and r.get("action") == "root"]
            m["rules"] = new_rules + non_band_rules
            m["allowed_bands"] = list(child_bands)
            m["denied_bands"] = list(denied_bands)

    resolved_sub_roots: Optional[List[str]] = None
    if sub_roots is not None:
        resolved_sub_roots = []
        for sr in sub_roots:
            real_sr = os.path.realpath(sr)
            if parent_roots and not is_path_within_roots(real_sr, parent_roots):
                raise AttenuationError(
                    "H-02",
                    f"ATTENUATION_ROOT_ESCAPE: sub_root '{real_sr}' escapes parent roots {parent_roots}",
                )
            if real_sr not in resolved_sub_roots:
                resolved_sub_roots.append(real_sr)
        if not resolved_sub_roots:
            raise AttenuationError("H-02", "ATTENUATION_EMPTY_ROOTS: sub_roots cannot be empty")
        for m in child.get("membranes", []):
            kept = [r for r in m.get("rules", []) if not (isinstance(r, dict) and r.get("action") == "root")]
            for rs in resolved_sub_roots:
                kept.append({"action": "root", "band_min": 0, "band_max": 0, "root_path": rs, "span": {"line": 0, "col": 0}})
            m["rules"] = kept
            m.pop("root", None)
            m.pop("root_path", None)
            m.pop("roots", None)
            m.pop("root_paths", None)
        for inc in child.get("intakes", []):
            inc["root_paths"] = list(resolved_sub_roots)

    if max_refractory is not None:
        if max_refractory < 1:
            raise AttenuationError("H-03", f"ATTENUATION_INVALID_REFRACTORY: max_refractory must be >= 1 (got {max_refractory})")
        if parent_ir.get("effects") and max_refractory > parent_max_ref:
            raise AttenuationError(
                "H-03",
                f"ATTENUATION_REFRACTORY_WIDENING: requested max_refractory={max_refractory} exceeds parent max={parent_max_ref}",
            )

    allow_set: Optional[Set[str]] = None
    if allow_tools is not None:
        allow_set = {t.strip() for t in allow_tools if t.strip()}
        for t in sorted(allow_set):
            if t not in parent_tools:
                raise AttenuationError(
                    "H-02",
                    f"ATTENUATION_TOOL_ESCALATION: tool '{t}' is not permitted by parent policy",
                )

    new_effects: List[Dict[str, Any]] = []
    for eff in child.get("effects", []):
        if int(eff["band"]) > eff_max_band:
            continue
        if max_refractory is not None:
            eff["refractory"] = min(int(eff["refractory"]), max_refractory)
        if allow_set is not None:
            eff["ops"] = [op for op in eff.get("ops", []) if op["name"] in allow_set]
            if not eff["ops"]:
                continue
        new_effects.append(eff)
    child["effects"] = new_effects

    child["parent_ir_sha256"] = parent_sha
    child["lineage_chain"] = list(parent_ir.get("lineage_chain", [])) + [parent_sha]
    child["attenuation"] = {
        "allow_tools": sorted(allow_set) if allow_set is not None else None,
        "max_band": max_band,
        "max_refractory": max_refractory,
        "sub_roots": resolved_sub_roots,
    }
    child["ir_sha256"] = _compute_ir_sha256(child)
    return child


def verify_attenuation_lineage(parent_ir: Dict[str, Any], child_ir: Dict[str, Any]) -> bool:
    """Verify that child_ir is a valid, strictly attenuated descendant of parent_ir."""
    if child_ir.get("parent_ir_sha256") != parent_ir.get("ir_sha256"):
        raise AttenuationError("H-02", "ATTENUATION_LINEAGE_MISMATCH: parent_ir_sha256 does not match parent")
    if "lineage_chain" in child_ir and child_ir["lineage_chain"][-1:] != [parent_ir["ir_sha256"]]:
        raise AttenuationError("H-02", "ATTENUATION_LINEAGE_MISMATCH: lineage_chain tail does not match parent")
    calc_sha = _compute_ir_sha256(child_ir)
    if child_ir.get("ir_sha256") != calc_sha:
        raise AttenuationError("H-05", "ATTENUATION_HASH_TAMPERED: child ir_sha256 mismatch")

    p_bands = _effective_band_set(parent_ir)
    c_bands = _effective_band_set(child_ir)
    if not c_bands.issubset(p_bands):
        raise AttenuationError("H-01", f"ATTENUATION_BAND_WIDENING: child bands {sorted(c_bands)} not subset of {sorted(p_bands)}")

    p_roots = _effective_roots(parent_ir)
    c_roots = _effective_roots(child_ir)
    if p_roots:
        if not c_roots:
            raise AttenuationError("H-02", "ATTENUATION_ROOT_ESCAPE: child policy dropped parent root containment")
        for cr in c_roots:
            if not is_path_within_roots(cr, p_roots):
                raise AttenuationError("H-02", f"ATTENUATION_ROOT_ESCAPE: child root '{cr}' escapes parent roots")

    p_tools = _effective_tools(parent_ir)
    c_tools = _effective_tools(child_ir)
    for tname, tinfo in c_tools.items():
        if tname not in p_tools:
            raise AttenuationError("H-02", f"ATTENUATION_TOOL_ESCALATION: child tool '{tname}' missing in parent")
        if int(tinfo["band"]) > int(p_tools[tname]["band"]):
            raise AttenuationError("H-01", f"ATTENUATION_BAND_WIDENING: child tool '{tname}' band exceeds parent")
        if int(tinfo["refractory"]) > int(p_tools[tname]["refractory"]):
            raise AttenuationError("H-03", f"ATTENUATION_REFRACTORY_WIDENING: child tool '{tname}' refractory exceeds parent")
    return True
