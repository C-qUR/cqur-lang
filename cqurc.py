import argparse, json, shlex, sys
from pathlib import Path
from bandpass_checker import InvariantError, verify_and_lower
from blood_emitter import emit_blood
from c23_emitter import emit_c23
from hopper_runner import HopperRuntimeError, run_governed_pipeline, verify_audit_log
from lexer import LexerError, tokenize
from mcp_bridge import emit_mcp_bridge
from mcp_proxy import run_mcp_proxy
from parser import ParseError, Parser

VERSION = "0.6.0"

def explain_ir(ir: dict) -> str:
    out = [f"Spec:      {ir['spec_id']}", f"IR-SHA256: {ir['ir_sha256']}", f"Membranes: {len(ir['membranes'])}"]
    for v in ir["verbs"]:
        stages = " |> ".join(f"{s['kind']}:{s['verb_name']}" for s in v["stages"])
        out.append(f"Verb {v['name']} [@band({v['band']})] uses={v['uses']} :: {stages}")
    return "\n".join(out)

def main() -> int:
    ap = argparse.ArgumentParser(prog="cqurc", description=f"C-qUR Language Compiler v{VERSION}")
    ap.add_argument("source", nargs="?", help="Path to .cqur source file")
    ap.add_argument("--version", action="version", version=f"cqurc {VERSION}")
    ap.add_argument("--verify-audit", metavar="AUDIT_JSONL", help="Verify hash-chained JSONL audit log integrity")
    ap.add_argument("--check", action="store_true", help="Verify H-01..H-05 invariants only")
    ap.add_argument("--ir", action="store_true", help="Emit canonical Hopper-IR JSON")
    ap.add_argument("--explain", action="store_true", help="Print capability & provenance lineage")
    ap.add_argument("--emit-c", metavar="OUT_C", help="Write generated C23 source file")
    ap.add_argument("--emit-mcp", metavar="OUT_PY", help="Write governed MCP JSON-RPC 2.0 bridge")
    ap.add_argument("--emit-blood", metavar="OUT_BLOOD", help="Write Blood algebraic-effect source file")
    ap.add_argument("--run", metavar="INPUT_FILE", help="Execute governed pipeline on INPUT_FILE")
    ap.add_argument("--guard-mcp", metavar="MCP_CMD", help="Run live stdio JSON-RPC 2.0 proxy firewall over MCP_CMD")
    ap.add_argument("--mcp-cmd", metavar="CMD", help="Stdio MCP server command for perform stages")
    ap.add_argument("--state", metavar="STATE_JSON", help="Persistent cross-process refractory state JSON")
    ap.add_argument("--audit", metavar="AUDIT_JSONL", help="Append hash-chained JSONL audit entries")
    args = ap.parse_args()

    if args.verify_audit:
        try:
            n = verify_audit_log(args.verify_audit)
            print(f"AUDIT_OK: {args.verify_audit} (entries={n})")
            return 0
        except HopperRuntimeError as exc:
            print(str(exc), file=sys.stderr); return 2

    if not args.source:
        ap.error("the following arguments are required: source")

    src_text = Path(args.source).read_text(encoding="utf-8")
    try:
        prog = Parser(tokenize(src_text)).parse_program()
        ir = verify_and_lower(prog)
    except (LexerError, ParseError, InvariantError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if args.explain:
        print(explain_ir(ir))
    elif args.ir:
        print(json.dumps(ir, indent=2))
    elif args.guard_mcp:
        try:
            gcmd = shlex.split(args.guard_mcp, posix=False)
            return run_mcp_proxy(ir, gcmd, state_path=args.state, audit_path=args.audit)
        except HopperRuntimeError as exc:
            print(str(exc), file=sys.stderr); return 2
    elif args.run:
        try:
            mcmd = shlex.split(args.mcp_cmd, posix=False) if args.mcp_cmd else None
            print(json.dumps(run_governed_pipeline(ir, args.run, mcp_cmd=mcmd, state_path=args.state, audit_path=args.audit), indent=2))
        except HopperRuntimeError as exc:
            print(str(exc), file=sys.stderr); return 2
    elif args.emit_blood:
        Path(args.emit_blood).write_text(emit_blood(ir), encoding="utf-8")
        print(f"EMITTED_BLOOD: {args.emit_blood} (IR-SHA256={ir['ir_sha256'][:12]})")
    elif args.emit_mcp:
        Path(args.emit_mcp).write_text(emit_mcp_bridge(ir), encoding="utf-8")
        print(f"EMITTED_MCP: {args.emit_mcp} (IR-SHA256={ir['ir_sha256'][:12]})")
    elif args.emit_c:
        Path(args.emit_c).write_text(emit_c23(ir), encoding="utf-8")
        print(f"EMITTED_C23: {args.emit_c} (IR-SHA256={ir['ir_sha256'][:12]})")
    else:
        print(f"CHECK_OK: {args.source} (IR-SHA256={ir['ir_sha256'][:12]})")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
