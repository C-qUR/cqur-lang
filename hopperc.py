import shlex
import argparse
import json
import sys
from pathlib import Path
from bandpass_checker import InvariantError, verify_and_lower
from c23_emitter import emit_c23
from blood_emitter import emit_blood
from hopper_runner import HopperRuntimeError, run_governed_pipeline
from mcp_bridge import emit_mcp_bridge
from lexer import LexerError, tokenize
from parser import ParseError, Parser

def explain_ir(ir: dict) -> str:
    out = [
        f"Spec:      {ir['spec_id']}",
        f"IR-SHA256: {ir['ir_sha256']}",
        f"Membranes: {len(ir['membranes'])}",
    ]
    for v in ir["verbs"]:
        stages = " |> ".join(f"{s['kind']}:{s['verb_name']}" for s in v["stages"])
        out.append(f"Verb {v['name']} [@band({v['band']})] uses={v['uses']} :: {stages}")
    return "\n".join(out)

def main() -> int:
    ap = argparse.ArgumentParser(prog="hopperc", description="Hopper Language Compiler v0.1")
    ap.add_argument("source", help="Path to .hopper source file")
    ap.add_argument("--check", action="store_true", help="Verify H-01..H-05 invariants only")
    ap.add_argument("--ir", action="store_true", help="Emit canonical Hopper-IR JSON")
    ap.add_argument("--explain", action="store_true", help="Print capability & provenance lineage")
    ap.add_argument("--emit-c", metavar="OUT_C", help="Write generated C23 source file")
    ap.add_argument("--emit-mcp", metavar="OUT_PY", help="Write governed MCP JSON-RPC 2.0 bridge")
    ap.add_argument("--emit-blood", metavar="OUT_BLOOD", help="Write Blood algebraic-effect source file")
    ap.add_argument("--run", metavar="INPUT_FILE", help="Execute governed pipeline on INPUT_FILE")
    ap.add_argument("--mcp-cmd", metavar="CMD", help="Stdio MCP server command for perform stages")
    ap.add_argument("--state", metavar="STATE_JSON", help="Persistent cross-process refractory state JSON")
    ap.add_argument("--audit", metavar="AUDIT_JSONL", help="Append hash-chained JSONL audit entries")
    args = ap.parse_args()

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
