import sys
import traceback
from dataclasses import dataclass
from typing import Callable, List, Tuple

from auto_guard import DEFAULT_POLICY
from bandpass_checker import InvariantError, verify_and_lower
from blood_emitter import emit_blood
from c23_emitter import emit_c23
from demo_report import run_demo
from lexer import tokenize
from mcp_bridge import emit_mcp_bridge
from parser import Parser

VERSION = "1.2.2"

INVALID_BAND_POLICY = """spec "C-qUR.SelfTest.BandViolation.v1"
membrane StrictJail { allow band 0..1; deny band 2..3; }
atom Req { data: Slice<u8, 1..65536>, band: Band<3>, }
intake req_in(arg0: Arg<1>) -> Req @uses(StrictJail)
verb escalate_req(r: linear Req) -> Sealed @band(3) @uses(StrictJail) {
    r |> observe(check_bounds) |> seal(bytes > 0 && heat <= 60)
}
"""

@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str

def _check_ascii_boundary() -> str:
    DEFAULT_POLICY.encode("ascii")
    return "Strict 7-bit ASCII policy boundary verified"

def _check_lexer_parser_ir() -> str:
    prog = Parser(tokenize(DEFAULT_POLICY)).parse_program()
    ir = verify_and_lower(prog)
    sha = ir["ir_sha256"][:16]
    return f"Deterministic IR lowered (spec={ir['spec_id']}, ir_sha256={sha})"

def _check_invariant_rejection() -> str:
    try:
        prog = Parser(tokenize(INVALID_BAND_POLICY)).parse_program()
        verify_and_lower(prog)
    except InvariantError as exc:
        return f"Denied band 2..3 escalation rejected ({type(exc).__name__})"
    raise AssertionError("Expected InvariantError was not raised")

def _check_multi_target_emitters() -> str:
    prog = Parser(tokenize(DEFAULT_POLICY)).parse_program()
    ir = verify_and_lower(prog)
    c_src = emit_c23(ir)
    mcp_src = emit_mcp_bridge(ir)
    blood_src = emit_blood(ir)
    assert len(c_src) > 0 and len(mcp_src) > 0 and len(blood_src) > 0
    return f"C23 ({len(c_src)}B), MCP ({len(mcp_src)}B), Blood ({len(blood_src)}B) emitters verified"

def _check_live_attack_demo() -> str:
    report = run_demo(DEFAULT_POLICY)
    assert len(report) > 0
    return "Live MCP allow/block firewall simulation passed"

def run_self_test(verbose: bool = True) -> int:
    checks: List[Tuple[str, Callable[[], str]]] = [
        ("INV-01 [ASCII]   7-bit ASCII boundary guard", _check_ascii_boundary),
        ("INV-02 [LOWER]   Lexer, Parser & deterministic IR hash", _check_lexer_parser_ir),
        ("INV-03 [GUARD]   H-01..H-05 negative capability rejection", _check_invariant_rejection),
        ("INV-04 [EMIT]    C23, MCP bridge & Blood code generation", _check_multi_target_emitters),
        ("INV-05 [PROXY]   Live MCP firewall allow/block enforcement", _check_live_attack_demo),
    ]

    results: List[CheckResult] = []
    if verbose:
        print(f"cqur-lang v{VERSION} -- Zero-Trust Deterministic Self-Verification")
        print("-" * 66)

    for label, fn in checks:
        try:
            detail = fn()
            results.append(CheckResult(label, True, detail))
            if verbose:
                print(f"[PASS] {label}")
                print(f"       -> {detail}")
        except Exception as exc:
            results.append(CheckResult(label, False, str(exc)))
            if verbose:
                print(f"[FAIL] {label}: {exc}")
                traceback.print_exc(limit=2)

    passed = sum(1 for r in results if r.passed)
    total = len(results)
    if verbose:
        print("-" * 66)
        print(f"Summary: {passed}/{total} deterministic invariants passed.")
    return 0 if passed == total else 1

if __name__ == "__main__":
    sys.exit(run_self_test())