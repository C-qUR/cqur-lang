import hashlib
import json
from dataclasses import asdict
from typing import Any, Dict, List
from ast_nodes import EffectDecl, HopperProgram, MembraneDecl, Span

class InvariantError(Exception):
    def __init__(self, code: str, name: str, span: Span, msg: str, hint: str):
        super().__init__(f"[{code} {name}] line {span.line}:{span.col}: {msg} | Hint: {hint}")
        self.code = code
        self.span = span

def _membrane_permits(mem: MembraneDecl, band: int) -> bool:
    allowed = False
    for r in mem.rules:
        if r.action == "deny" and r.band_min <= band <= r.band_max:
            return False
        if r.action == "allow" and r.band_min <= band <= r.band_max:
            allowed = True
    return allowed

def verify_and_lower(prog: HopperProgram) -> Dict[str, Any]:
    membranes: Dict[str, MembraneDecl] = {m.name: m for m in prog.membranes}
    effects: Dict[str, EffectDecl] = {e.name: e for e in prog.effects}
    atoms: Dict[str, Any] = {a.name: a for a in prog.atoms}

    ir_verbs: List[Dict[str, Any]] = []
    for v in prog.verbs:
        declared_mems = [membranes[u] for u in v.uses if u in membranes]
        declared_effs = {u for u in v.uses if u in effects}
        for u in v.uses:
            if u not in membranes and u not in effects:
                raise InvariantError(
                    "H-02", "UNDECLARED_CAPABILITY", v.span,
                    f"Verb '{v.name}' references unknown capability '{u}' in @uses(...)",
                    f"Declare membrane or effect '{u}' before '{v.name}'."
                )

        linear_params = [p[0] for p in v.params if p[2]]
        has_seal = any(s.kind == "seal" for s in v.stages)
        has_perform = any(s.kind == "perform" for s in v.stages)
        eff_counts: Dict[str, int] = {}

        # H-04: External effects or linear atoms require seal boundary crossing
        if (linear_params or has_perform) and not has_seal:
            raise InvariantError(
                "H-04", "UNSEALED_BOUNDARY", v.span,
                f"Verb '{v.name}' crosses an effect or linear boundary without seal(...)",
                "Add '|> seal(heat <= 95)' before returning from the pipeline."
            )

        # H-05: Linear parameter must enter pipeline as source and reach a consuming stage
        if linear_params:
            if len(linear_params) > 1:
                raise InvariantError(
                    "H-05", "LINEAR_MULTI_PARAM", v.span,
                    f"Verb '{v.name}' declares multiple linear params ({linear_params})",
                    "Combine linear inputs into a single composite atom."
                )
            req_param = linear_params[0]
            if not v.stages or v.stages[0].kind != "source" or v.stages[0].verb_name != req_param:
                raise InvariantError(
                    "H-05", "LINEAR_UNCONSUMED", v.span,
                    f"Linear parameter '{req_param}' in '{v.name}' is never consumed by pipeline",
                    f"Start pipeline with '{req_param} |> ...'."
                )
            if v.stages[-1].kind not in ("seal", "transform"):
                raise InvariantError(
                    "H-05", "LINEAR_DANGLING_BORROW", v.stages[-1].span,
                    f"Linear parameter '{req_param}' ends on '{v.stages[-1].kind}' instead of a consuming stage",
                    "Terminate pipeline with '|> seal(...)' or a consuming transform verb."
                )

        for st in v.stages:
            if st.kind == "perform":
                eff_name = st.verb_name.split(".", 1)[0]
                if eff_name not in effects:
                    raise InvariantError(
                        "H-02", "UNKNOWN_EFFECT", st.span,
                        f"Effect '{eff_name}' is not declared",
                        f"Define 'effect {eff_name} @band(...) {{ ... }}'."
                    )
                if eff_name not in declared_effs:
                    raise InvariantError(
                        "H-02", "MISSING_USES_EFFECT", st.span,
                        f"Verb '{v.name}' performs '{eff_name}' without declaring @uses({eff_name})",
                        f"Add '{eff_name}' to @uses(...) on '{v.name}'."
                    )
                eff = effects[eff_name]
                # H-01: Band monotonicity
                if eff.band > v.band:
                    raise InvariantError(
                        "H-01", "BAND_ESCALATION", st.span,
                        f"Effect '{eff.name}' (@band({eff.band})) exceeds verb '{v.name}' (@band({v.band}))",
                        f"Raise '{v.name}' to @band({eff.band}) or use a lower-band effect."
                    )
                # H-02: Membrane allowlist
                if not any(_membrane_permits(m, eff.band) for m in declared_mems):
                    raise InvariantError(
                        "H-02", "MEMBRANE_DENIED", st.span,
                        f"No attached membrane in '{v.name}' permits band {eff.band} for '{eff.name}'",
                        f"Attach a membrane with 'allow band {eff.band};' to @uses(...)."
                    )
                # H-03: Refractory loop bound
                eff_counts[eff.name] = eff_counts.get(eff.name, 0) + 1
                if eff_counts[eff.name] > eff.refractory:
                    raise InvariantError(
                        "H-03", "REFRACTORY_EXCEEDED", st.span,
                        f"Effect '{eff.name}' invoked {eff_counts[eff.name]} times (max @refractory({eff.refractory}))",
                        f"Reduce calls to '{eff.name}' or raise @refractory({eff_counts[eff.name]})."
                    )

        ir_verbs.append({
            "name": v.name,
            "band": v.band,
            "uses": v.uses,
            "params": [{"name": p[0], "type": p[1], "linear": p[2]} for p in v.params],
            "ret_type": v.ret_type,
            "stages": [asdict(s) for s in v.stages],
        })

    ir_body = {
        "ir_version": "Hopper-IR.v0.1",
        "spec_id": prog.spec_id,
        "membranes": [asdict(m) for m in prog.membranes],
        "atoms": [asdict(a) for a in prog.atoms],
        "effects": [asdict(e) for e in prog.effects],
        "verbs": ir_verbs,
    }
    canonical = json.dumps(ir_body, sort_keys=True, separators=(",", ":")).encode("ascii")
    ir_body["ir_sha256"] = hashlib.sha256(canonical).hexdigest()
    return ir_body
