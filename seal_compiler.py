import re
from ast_nodes import Span

_FIELD_MAP = {"heat": "state.heat", "bytes": "state.value", "band": "state.band"}
_CLAUSE_RE = re.compile(r"^\s*(heat|bytes|band)\s*(<=|>=|==|!=|<|>)\s*(\d+)\s*$")

def compile_seal_predicate(expr: str, span=None) -> str:
    parts = re.split(r"\s*(&&|\|\|)\s*", expr.strip())
    if not parts or len(parts) % 2 == 0:
        raise ValueError(f"Malformed seal predicate '{expr}' ")
    c_tokens = []
    for idx, tok in enumerate(parts):
        if idx % 2 == 1:
            c_tokens.append(tok)
        else:
            m = _CLAUSE_RE.match(tok)
            if not m:
                raise ValueError(f"Invalid seal clause '{tok}' ")
            lhs, op, rhs = m.group(1), m.group(2), int(m.group(3))
            c_tokens.append(f"({_FIELD_MAP[lhs]} {op} {rhs}u)")
    return " ".join(c_tokens)
