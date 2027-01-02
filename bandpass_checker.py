import hashlib
import json
from dataclasses import asdict
from typing import Any, Dict, List
from ast_nodes import EffectDecl, HopperProgram, MembraneDecl, Span
from seal_compiler import compile_seal_predicate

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
    membranes: Dict[str, MembraneDecl] = {}
    for m in prog.membranes:
        if m.name in membranes:
            raise InvariantError("H-02", "DUPLICATE_DECL", m.span, f"Duplicate membrane '{m.name}'", "Give each membrane a unique name.")
        membranes[m.name] = m
    effects: Dict[str, EffectDecl] = {}
    for e in prog.effects:
        if e.name in effects:
            raise InvariantError("H-02", "DUPLICATE_DECL", e.span, f"Duplicate effect '{e.name}'", "Give each effect a unique name.")
        effects[e.name] = e
    atoms: Dict[str, Any] = {}
    for a in prog.atoms:
        if a.name in atoms:
            raise InvariantError("H-02", "DUPLICATE_DECL", a.span, f"Duplicate atom '{a.name}'", "Give each atom a unique name.")
        atoms[a.name] = a
    for a in prog.atoms:
        for f in a.fields:
            if f.type_expr.startswith("Slice<") and ".." in f.type_expr:
                try:
                    rng = f.type_expr.split(",", 1)[1].rstrip(">")
                    lo, hi = rng.split("..", 1)
                    min_b, max_b = int(lo), int(hi)
                except ValueError:
                    raise InvariantError("H-02", "INVALID_TYPE_BOUNDS", f.span, f"Malformed numeric type bounds in '{f.type_expr}'", "Use integer bounds like Slice<u8, 1..4096> and Band<0>.")
                if not (1 <= min_b <= max_b <= 16777216):
                    raise InvariantError("H-02", "INVALID_TYPE_BOUNDS", f.span, f"Slice bounds {min_b}..{max_b} outside safe range [1..16777216]", "Use integer bounds with 1 <= min <= max <= 16777216.")
    seen_intakes = set()
    for inc in prog.intakes:
        if inc.name in seen_intakes:
            raise InvariantError("H-02", "DUPLICATE_DECL", inc.span, f"Duplicate intake '{inc.name}'", "Give each intake a unique name.")
        seen_intakes.add(inc.name)

    ir_intakes: List[Dict[str, Any]] = []
    for inc in prog.intakes:
        if inc.arg_index < 1:
            raise InvariantError("H-02", "INVALID_ARG_INDEX", inc.span, f"Intake '{inc.name}' arg_index must be >= 1 (got {inc.arg_index})", "Use Arg<1> or higher so argv[0] is never read as intake payload.")
        if inc.target_atom not in atoms:
            raise InvariantError("H-02", "UNKNOWN_ATOM", inc.span, f"Intake '{inc.name}' targets unknown atom '{inc.target_atom}'", "Declare the target atom before intake.")
        atom_obj = atoms[inc.target_atom]
        min_b, max_b, atom_band = 1, 65536, 0
        for f in atom_obj.fields:
            try:
                if f.type_expr.startswith("Slice<") and ".." in f.type_expr:
                    rng = f.type_expr.split(",", 1)[1].rstrip(">")
                    lo, hi = rng.split("..", 1)
                    min_b, max_b = int(lo), int(hi)
                    if not (1 <= min_b <= max_b <= 16777216):
                        raise InvariantError("H-02", "INVALID_TYPE_BOUNDS", f.span, f"Slice bounds {min_b}..{max_b} outside safe range [1..16777216]", "Use integer bounds with 1 <= min <= max <= 16777216.")
                elif f.type_expr.startswith("Band<"):
                    atom_band = int(f.type_expr.split("<", 1)[1].rstrip(">"))
            except ValueError:
                raise InvariantError("H-02", "INVALID_TYPE_BOUNDS", f.span, f"Malformed numeric type bounds in '{f.type_expr}'", "Use integer bounds like Slice<u8, 1..4096> and Band<0>.")
        inc_mems = [membranes[u] for u in inc.uses if u in membranes]
        if not any(_membrane_permits(m, atom_band) for m in inc_mems):
            raise InvariantError("H-02", "INTAKE_MEMBRANE_DENIED", inc.span, f"No membrane in intake '{inc.name}' allows band {atom_band}", "Attach a membrane with 'allow band 0..1;' to @uses(...).")
        roots = [r.root_path for m in inc_mems for r in m.rules if r.action == "root" and r.root_path]; ir_intakes.append({"name": inc.name, "arg_index": inc.arg_index, "target_atom": inc.target_atom, "min_bytes": min_b, "max_bytes": max_b, "band": atom_band, "uses": inc.uses, "root_paths": roots})
    verbs_map: Dict[str, Any] = {}
    for vb in prog.verbs:
        if vb.name in verbs_map:
            raise InvariantError("H-02", "DUPLICATE_DECL", vb.span, f"Duplicate verb '{vb.name}'", "Give each verb a unique name.")
        verbs_map[vb.name] = vb

    # H-03: Reject direct or mutual verb transform recursion via DFS
    visiting: set[str] = set()
    visited: set[str] = set()
    def _check_cycle(vname: str) -> None:
        if vname in visiting:
            raise InvariantError("H-03", "RECURSIVE_VERB", verbs_map[vname].span, f"Recursive transform cycle involving verb '{vname}'", "Remove direct or mutual recursion from verb pipelines.")
        if vname in visited or vname not in verbs_map:
            return
        visiting.add(vname)
        for st in verbs_map[vname].stages:
            if st.kind == "transform" and st.verb_name in verbs_map:
                _check_cycle(st.verb_name)
        visiting.remove(vname)
        visited.add(vname)
    for vname in verbs_map:
        _check_cycle(vname)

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

        for st in v.stages:
            if st.kind == "transform" and st.verb_name in verbs_map:
                callee = verbs_map[st.verb_name]
                if callee.band > v.band:
                    raise InvariantError("H-01", "VERB_BAND_ESCALATION", st.span, f"Verb '{v.name}' (@band({v.band})) cannot invoke higher-band verb '{callee.name}' (@band({callee.band}))", f"Raise '{v.name}' to @band({callee.band}) or lower '{callee.name}'.")
            if st.kind == "seal":
                try:
                    st_c = compile_seal_predicate(st.arg, st.span)
                except ValueError as ve:
                    raise InvariantError("H-04", "INVALID_SEAL_PREDICATE", st.span, str(ve), "Use 'heat <= 95' or 'bytes > 0 && heat <= 80'.")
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
                op_name = st.verb_name.split(".", 1)[1]
                op_map = {o.name: o for o in eff.ops}
                if op_name not in op_map:
                    raise InvariantError("H-02", "UNKNOWN_EFFECT_OP", st.span, f"Effect '{eff.name}' has no operation '{op_name}'", f"Declare 'op {op_name}(...)' inside '{eff.name}'.")
                op_decl = op_map[op_name]
                if len(st.args) != len(op_decl.params):
                    raise InvariantError("H-02", "EFFECT_ARITY_MISMATCH", st.span, f"'{st.verb_name}' expects {len(op_decl.params)} args, got {len(st.args)}", f"Pass {len(op_decl.params)} argument(s) to '{st.verb_name}'.")
                param_names = {p[0] for p in v.params}
                for a in st.args:
                    if not (a.startswith('"') or a.isdigit()) and a not in param_names:
                        raise InvariantError("H-02", "UNBOUND_EFFECT_ARG", st.span, f"Unbound argument '{a}' in '{st.verb_name}'", f"Pass an in-scope parameter from {sorted(param_names)} or a literal.")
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
        "ir_version": "C-qUR-IR.v0.1",
        "spec_id": prog.spec_id,
        "membranes": [asdict(m) for m in prog.membranes],
        "atoms": [asdict(a) for a in prog.atoms],
        "effects": [asdict(e) for e in prog.effects],
        "intakes": ir_intakes,
        "verbs": ir_verbs,
    }
    canonical = json.dumps(ir_body, sort_keys=True, separators=(",", ":")).encode("ascii")
    ir_body["ir_sha256"] = hashlib.sha256(canonical).hexdigest()
    return ir_body
