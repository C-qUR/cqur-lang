from typing import Any, Dict, List
from c23_runtime import C23_PRELUDE
from seal_compiler import compile_seal_predicate

def _c_type(t: str) -> str:
    b = t.split("<", 1)[0]
    return {"u8": "uint8_t", "u32": "uint32_t", "u64": "uint64_t", "Str": "const char*", "Path": "const char*", "Sealed": "hopper_sealed_t", "Result": "hopper_sealed_t"}.get(b, f"hopper_{b}_t")

def _c_escape(s: str) -> str:
    return (
        s.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )

def _c_comment_safe(s: str) -> str:
    return s.replace("*/", "* /").replace("\n", " ").replace("\r", " ")

def emit_c23(ir: Dict[str, Any]) -> str:
    lines: List[str] = [f"/* cqurc v1.0.3 | Spec: {_c_comment_safe(ir['spec_id'])} | IR-SHA256: {ir['ir_sha256']} */", C23_PRELUDE]
    for atom in ir["atoms"]:
        cn = f"hopper_{atom['name']}_t"
        lines.append("typedef struct {")
        for f in atom["fields"]:
            ft = f["type_expr"]
            if ft.startswith("Slice<"): lines.extend(["    const uint8_t* ptr;", "    uint32_t len;"])
            elif ft.startswith("Band<"): lines.append("    uint8_t band;")
            else: lines.append(f"    {_c_type(ft)} {f['name']};")
        lines.extend(["    char sha256[65];", f"}} {cn};", f"_Static_assert(sizeof({cn}) > 0, \"non-empty\");", ""])
    for inc in ir.get("intakes", []):
        cn = f"hopper_{inc['target_atom']}_t"
        roots = inc.get("root_paths", [])
        if roots:
            rlist = ", ".join(f'"{_c_escape(r)}"' for r in roots)
            open_stmt = f"    static const char* const roots[] = {{ {rlist} }}; FILE* fp = hopper_open_confined(path, roots, {len(roots)}u);"
        else:
            open_stmt = "    FILE* fp = hopper_open_confined(path, NULL, 0u);"
        lines.extend([
            f"static bool hopper_intake_{inc['name']}(const char* path, uint8_t* arena, {cn}* out) {{",
            "    if (!path || !out) return false;",
            open_stmt,
            "    if (!fp) return false;",
            f"    size_t n = fread(arena, 1, {inc['max_bytes']}u + 1u, fp); fclose(fp);",
            f"    if (n < {inc['min_bytes']}u || n > {inc['max_bytes']}u) return false;",
            f"    out->ptr = arena; out->len = (uint32_t)n; out->band = {inc['band']}u;",
            "    hopper_sha256_hex(arena, n, out->sha256); return true;",
            "}", ""])
    for eff in ir["effects"]:
        for op in eff["ops"]:
            op_params = ", ".join(f"{_c_type(pt)} {pn}" for pn, pt in op["params"]) or "void"
            lines.append(f"static inline uint32_t hopper_eff_{eff['name']}_{op['name']}({op_params}) {{ return 1u; }}")
        lines.append("")
    known_verbs = {vb["name"]: vb for vb in ir["verbs"]}
    for v in ir["verbs"]:
        rc = _c_type(v["ret_type"])
        pc = ", ".join(f"{_c_type(p['type'])} {p['name']}" for p in v["params"]) or "void"
        src_var = v["params"][0]["name"] if v["params"] else ""
        lines.extend([f"{rc} hopper_verb_{v['name']}({pc}) {{", f"    hopper_sealed_t state = {{ 0u, {v['band']}u, 10u, false, \"\", \"{ir['ir_sha256']}\" }};"])
        for st in v["stages"]:
            k = st["kind"]
            if k == "source":
                lines.extend([f"    state.value = (uint32_t){st['verb_name']}.len;", f"    memcpy(state.intake_sha256, {st['verb_name']}.sha256, 65u);"])
            elif k == "transform" and st["verb_name"] in known_verbs and src_var:
                lines.append(f"    {{ hopper_sealed_t sub = hopper_verb_{st['verb_name']}({src_var}); state.heat = hopper_sat_add_u32(state.heat, sub.heat); }}")
            elif k == "observe":
                lines.append("    if (state.value == 0u) { state.heat = hopper_sat_add_u32(state.heat, 50u); }")
            elif k == "perform":
                en, on = st["verb_name"].split(".", 1)
                safe_args = []
                for a in st.get("args", []):
                    if a.startswith('"') and a.endswith('"') and len(a) >= 2:
                        safe_args.append(f'"{_c_escape(a[1:-1])}"')
                    else:
                        safe_args.append(a)
                c_args = ", ".join(safe_args)
                lines.extend([f"    state.value += hopper_eff_{en}_{on}({c_args});", "    state.heat = hopper_sat_add_u32(state.heat, 15u);"])
            elif k == "seal":
                lines.append(f"    if ({compile_seal_predicate(st['arg'])}) {{ state.sealed = true; }}")
        lines.extend(["    return state;", "}", ""])
    if ir["verbs"] and ir["atoms"]:
        v0, a0, intakes = ir["verbs"][-1], ir["atoms"][0]["name"], ir.get("intakes", [])
        if intakes:
            inc0 = intakes[0]
            lines.extend([
                "int main(int argc, char** argv) {",
                f"    static uint8_t arena[{inc0['max_bytes']}u + 2u]; hopper_{a0}_t atom0;",
                f"    const char* target = (argc > {inc0['arg_index']}) ? argv[{inc0['arg_index']}] : NULL;",
                f"    if (!hopper_intake_{inc0['name']}(target, arena, &atom0)) {{ fprintf(stderr, \"INTAKE_DENIED\\n\"); return 2; }}",
                f"    hopper_sealed_t out = hopper_verb_{v0['name']}(atom0);",
                "    printf(\"SEALED=%d BAND=%u HEAT=%u BYTES=%u FILE_SHA256=%.16s IR_SHA256=%.12s\\n\", out.sealed, out.band, out.heat, out.value, out.intake_sha256, out.ir_sha256);",
                "    return out.sealed ? 0 : 1;",
                "}",
            ])
    return "\n".join(lines) + "\n"
