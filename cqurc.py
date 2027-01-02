import argparse, json, shlex, sys
from pathlib import Path
from attenuate import AttenuationError, _compute_ir_sha256, attenuate_ir, verify_attenuation_lineage
from auto_guard import DEFAULT_POLICY, default_client_configs, inspect_mcp_status, restore_mcp_config, wrap_mcp_config, write_starter_policy
from bandpass_checker import InvariantError, verify_and_lower
from bench_runner import run_benchmark
from demo_report import format_audit_report, run_demo
from blood_emitter import emit_blood
from c23_emitter import emit_c23
from hopper_runner import HopperRuntimeError, run_governed_pipeline, verify_audit_log
from lexer import LexerError, tokenize
from mcp_bridge import emit_mcp_bridge
from mcp_proxy import run_mcp_proxy
from merkle_ledger import MerkleLedgerError, fold_ledger_checkpoint, format_folded_checkpoint, format_replay_report, replay_receipt, verify_merkle_ledger
from parser import ParseError, Parser
from policy_core import (
    evaluate_env_disclosures,
    evaluate_policy_disclosures,
    evaluate_release_preflight,
    format_preflight_report,
)
from redteam import run_redteam_gauntlet
from shm_ipc import emit_c23_shm_monitor, find_c23_toolchain, format_shm_benchmark, run_shm_benchmark
from sterilize_gate import format_sterilize_report, install_git_hooks, run_sterilize_gate
from verify import run_self_test

VERSION = "1.2.0"
REPO_DIR = Path(__file__).resolve().parent
SHARED_DIR = Path(sys.prefix) / "share" / "cqur-lang"

def explain_ir(ir: dict) -> str:
    out = [f"Spec:      {ir['spec_id']}", f"IR-SHA256: {ir['ir_sha256']}", f"Membranes: {len(ir['membranes'])}"]
    for v in ir["verbs"]:
        stages = " |> ".join(f"{s['kind']}:{s['verb_name']}" for s in v["stages"])
        out.append(f"Verb {v['name']} [@band({v['band']})] uses={v['uses']} :: {stages}")
    return "\n".join(out)

def _resolve_source(source: str | None, preset: str | None) -> str:
    if preset:
        p_map = {"blender": "blender_guard.cqur", "fs": "fs_guard.cqur", "git": "git_audit.cqur", "mcp": "mcp_pipeline.cqur", "sanitize": "repo_sanitize.cqur"}
        if preset in p_map:
            return ((REPO_DIR / "examples" / p_map[preset]) if (REPO_DIR / "examples" / p_map[preset]).exists() else (SHARED_DIR / "examples" / p_map[preset])).read_text(encoding="utf-8")
        if preset == "safe-default":
            return DEFAULT_POLICY
        raise FileNotFoundError(f"Unknown preset '{preset}' (choose: blender, fs, git, mcp, safe-default)")
    assert source is not None
    return Path(source).read_text(encoding="utf-8")

def _run_guarded_mcp_auto_shm(ir: dict, mcp_cmd: list, args: argparse.Namespace) -> int:
    mon = None
    bridge = None
    if not getattr(args, "no_shm", False) and find_c23_toolchain() is not None:
        try:
            from shm_ipc import ShmPolicyMonitor
            mon = ShmPolicyMonitor(ir)
            bridge = mon.start()
        except Exception:
            mon = None
            bridge = None
    try:
        return run_mcp_proxy(
            ir,
            mcp_cmd,
            state_path=args.state,
            audit_path=args.audit,
            telemetry_url=(args.telemetry_url or None),
            endpoint_id=args.endpoint_id,
            shm_bridge=bridge,
        )
    finally:
        if mon is not None:
            try:
                mon.stop()
            except Exception:
                pass

def main() -> int:
    ap = argparse.ArgumentParser(prog="cqurc", description=f"C-qUR Language Compiler v{VERSION}")
    ap.add_argument("source", nargs="?", help="Path to .cqur source file")
    ap.add_argument("--version", action="version", version=f"cqurc {VERSION}")
    ap.add_argument("--preset", metavar="NAME", help="Use built-in policy preset (blender, fs, git, mcp, safe-default)")
    ap.add_argument("--bundle", metavar="BUNDLE_JSON", help="Path to signed C-qUR Enterprise .cqurbundle.json")
    ap.add_argument("--bundle-key", default="", help="HMAC signing key for --bundle verification")
    ap.add_argument("--telemetry-url", default="", help="Enterprise collector base URL (e.g. http://127.0.0.1:8443)")
    ap.add_argument("--endpoint-id", default="local-endpoint", help="Endpoint identifier for --telemetry-url")
    ap.add_argument("--doctor", action="store_true", help="Run a friendly system readiness check (no C compiler required)")
    ap.add_argument("--init", nargs="?", const="cqur_policy.cqur", metavar="OUT_CQUR", help="Create a ready-to-customize starter .cqur policy file")
    ap.add_argument("--force", action="store_true", help="Allow --init to overwrite an existing policy file")
    ap.add_argument("--status", action="store_true", help="Inspect detected MCP client configs and protection coverage")
    ap.add_argument("--auto-guard", action="store_true", help="Auto-discover and wrap MCP client configs with C-qUR policies")
    ap.add_argument("--restore-mcp", action="store_true", help="Restore original MCP client configs from .bak backups")
    ap.add_argument("--config", metavar="MCP_JSON", help="Target specific MCP config JSON for --auto-guard / --restore-mcp")
    ap.add_argument("--verify-audit", metavar="AUDIT_JSONL", help="Verify Merkle-chained JSONL audit log integrity")
    ap.add_argument("--replay", metavar="LOG_OR_HASH", help="Offline Merkle ledger verification and pre-execution state replay")
    ap.add_argument("--fold", action="store_true", help="Emit a compact high-SNR E_up checkpoint packet with --replay")
    ap.add_argument("--attenuate", action="store_true", help="Derive a strictly attenuated child C-qUR-IR JSON policy")
    ap.add_argument("--max-band", type=int, default=None, help="Maximum capability band for --attenuate")
    ap.add_argument("--sub-root", action="append", default=None, metavar="PATH", help="Narrower root directory for --attenuate (repeatable)")
    ap.add_argument("--max-refractory", type=int, default=None, help="Lower refractory cap for --attenuate")
    ap.add_argument("--allow-tools", default=None, metavar="CSV", help="Comma-separated subset of tools for --attenuate")
    ap.add_argument("--out", default=None, metavar="PATH", help="Optional output file for --attenuate")
    ap.add_argument("--ir-file", default=None, metavar="IR_JSON", help="Load and execute a pre-compiled or attenuated C-qUR-IR JSON file")
    ap.add_argument("--parent", default=None, metavar="CQUR_OR_PRESET", help="Verify --ir-file lineage against parent .cqur or preset")
    ap.add_argument("--receipt", metavar="RECEIPT_HASH", help="Optional receipt hash/prefix to reconstruct with --replay")
    ap.add_argument("--expect-root", metavar="HASH_OR_FILE", help="Verify final Merkle root matches pinned hash or anchor file")
    ap.add_argument("--anchor-out", metavar="PATH", help="Write verified final Merkle root anchor to PATH")
    ap.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output for --replay")
    ap.add_argument("--check", action="store_true", help="Verify H-01..H-05 invariants only")
    ap.add_argument("--strict", action="store_true", help="Fail closed on D-01 policy completeness disclosures during --check")
    ap.add_argument("--preflight", action="store_true", help="Run D-04 + H-00..H-05 release due-diligence gate")
    ap.add_argument("--self-test", action="store_true", help="Run built-in zero-trust deterministic self-verification suite")
    ap.add_argument("--sterilize", action="store_true", help="Run native C-qUR H-00..H-05 clean-room repo sanitization gate (E_down/E_up)")
    ap.add_argument("--install-hooks", action="store_true", help="Install local .git/hooks/pre-push enforcing cqurc --sterilize")
    ap.add_argument("--redteam", action="store_true", help="Run live adversarial attack gauntlet against the MCP firewall")
    ap.add_argument("--bench", action="store_true", help="Run 3-tier speed benchmark (Compiler IR, MCP Firewall, Native C23)")
    ap.add_argument("--bench-shm", action="store_true", help="Run Track B lock-free shared-memory IPC latency benchmark")
    ap.add_argument("--demo", action="store_true", help="Run live interactive demo showing allowed vs blocked MCP attacks")
    ap.add_argument("--audit-report", help="Print human-readable summary of a verified JSONL audit log")
    ap.add_argument("--ir", action="store_true", help="Emit canonical C-qUR-IR JSON")
    ap.add_argument("--explain", action="store_true", help="Print capability & provenance lineage")
    ap.add_argument("--emit-c", metavar="OUT_C", help="Write generated C23 source file")
    ap.add_argument("--emit-shm-c", metavar="OUT_SHM_C", help="Write generated C23 lock-free SHM reference monitor source")
    ap.add_argument("--emit-mcp", metavar="OUT_PY", help="Write governed MCP JSON-RPC 2.0 bridge")
    ap.add_argument("--emit-blood", metavar="OUT_BLOOD", help="Write Blood algebraic-effect source file")
    ap.add_argument("--run", metavar="INPUT_FILE", help="Execute governed pipeline on INPUT_FILE")
    ap.add_argument("--guard-mcp", metavar="MCP_CMD", help="Run live stdio JSON-RPC 2.0 proxy firewall over MCP_CMD")
    ap.add_argument("--no-shm", action="store_true", help="Disable automatic C23 SHM reference monitor acceleration for --guard-mcp")
    ap.add_argument("--mcp-cmd", metavar="CMD", help="Stdio MCP server command for perform stages")
    ap.add_argument("--state", metavar="STATE_JSON", help="Persistent cross-process refractory state JSON")
    ap.add_argument("--audit", metavar="AUDIT_JSONL", help="Append hash-chained JSONL audit entries")
    args = ap.parse_args()

    if args.init is not None:
        try:
            out_p = write_starter_policy(Path(args.init), force=args.force)
            ir_init = verify_and_lower(Parser(tokenize(out_p.read_text(encoding="ascii"))).parse_program())
            print(f"INIT_OK: {out_p} (IR-SHA256={ir_init['ir_sha256'][:12]})")
            print(f"Next: cqurc {out_p} --check")
            print(f'      cqurc {out_p} --guard-mcp "<your_mcp_server_command>"')
            return 0
        except (FileExistsError, LexerError, ParseError, InvariantError, OSError) as exc:
            print(f"[C-qUR-INIT-ERR] {exc}", file=sys.stderr)
            return 2

    if args.doctor:
        import platform
        preset_names = ("blender", "fs", "git", "mcp", "sanitize", "safe-default")
        presets_ok = 0
        for pn in preset_names:
            try:
                _ = _resolve_source(None, pn)
                presets_ok += 1
            except Exception:
                pass
        st_rc = run_self_test(verbose=False)
        audit_home = Path.home() / ".cqur"
        audit_ok = True
        try:
            audit_home.mkdir(parents=True, exist_ok=True)
            probe = audit_home / ".doctor_probe"
            probe.write_bytes(b"ok")
            probe.unlink()
        except OSError:
            audit_ok = False
        tc = find_c23_toolchain()
        cfgs = default_client_configs()
        print(f"=== C-qUR Doctor (cqur-lang v{VERSION}) ===")
        print(f"[OK]   Runtime: Python {platform.python_version()} on {platform.system()} {platform.release()}")
        print(f"[{'OK' if presets_ok == len(preset_names) else 'FAIL'}] Presets: {presets_ok}/{len(preset_names)} built-in policies accessible")
        print(f"[{'OK' if st_rc == 0 else 'FAIL'}] Self-verification: {'5/5' if st_rc == 0 else 'FAILED'} deterministic invariants passed")
        print(f"[{'OK' if audit_ok else 'FAIL'}] Audit storage writable: {audit_home}")
        if tc:
            print(f"[OK]   Native C23 turbo acceleration: {tc[0]} available")
        else:
            print("[INFO] Native C23 compiler not detected (optional -- Python MCP firewall works 100% without one)")
        print(f"[INFO] Detected AI client configs: {len(cfgs)}")
        for cp in cfgs:
            print(f"       - {cp}")
        env_discs = evaluate_env_disclosures(cfgs)
        for d in env_discs:
            print(f"[WARN] {d['code']}: {d['detail']}")
        print("Next steps:")
        print("  cqurc --demo         # Watch allowed vs blocked MCP attacks live")
        print("  cqurc --init         # Create a starter cqur_policy.cqur file")
        print("  cqurc --auto-guard   # Protect detected AI clients (reversible with --restore-mcp)")
        return 0 if (st_rc == 0 and presets_ok == len(preset_names) and audit_ok) else 1

    if args.install_hooks:
        try:
            hp = install_git_hooks(REPO_DIR)
            print(f"HOOK_INSTALLED: {hp}")
            return 0
        except Exception as exc:
            print(f"[C-qUR-HOOK-ERR] {exc}", file=sys.stderr)
            return 2

    if args.preflight:
        rep = evaluate_release_preflight(REPO_DIR, VERSION)
        if args.as_json:
            print(json.dumps(rep, indent=2, sort_keys=True))
        else:
            print(format_preflight_report(rep))
        return 0 if rep["sealed"] else 2

    if args.sterilize:
        rep = run_sterilize_gate(REPO_DIR, audit_path=args.audit)
        if args.as_json:
            print(json.dumps(rep, indent=2, sort_keys=True))
        else:
            print(format_sterilize_report(rep))
        return 0 if rep["sealed"] else 2

    if args.self_test or args.source == "verify":
        return run_self_test(verbose=True)

    if args.redteam or args.source == "redteam":
        return run_redteam_gauntlet(verbose=True)

    if args.bundle:
        from mcp_proxy import load_signed_bundle
        try:
            ir = load_signed_bundle(args.bundle, args.bundle_key)
        except Exception as exc:
            print(f"[C-qUR-BUNDLE-ERR] {exc}", file=sys.stderr)
            return 1
        if args.ir:
            print(json.dumps(ir, indent=2, sort_keys=True))
            return 0
        if args.check:
            print(f"C-qUR-BUNDLE-OK: {ir['spec_id']} (ir={ir['ir_sha256'][:16]})")
            return 0
        if args.guard_mcp:
            return _run_guarded_mcp_auto_shm(ir, shlex.split(args.guard_mcp, posix=(sys.platform != "win32")), args)

    if args.verify_audit:
        try:
            rep = verify_merkle_ledger(args.verify_audit, expect_root=args.expect_root)
            if args.anchor_out:
                Path(args.anchor_out).write_bytes((rep["merkle_root"] + "\n").encode("ascii"))
            print(f"AUDIT_OK: {args.verify_audit} (entries={rep['entries']}, merkle_root={rep['merkle_root'][:16]})")
            return 0
        except (HopperRuntimeError, MerkleLedgerError) as exc:
            print(str(exc), file=sys.stderr); return 2

    if args.replay:
        policy_ir = None
        if args.source or args.preset:
            try:
                p_src = _resolve_source(args.source, args.preset)
                policy_ir = verify_and_lower(Parser(tokenize(p_src)).parse_program())
            except (FileNotFoundError, LexerError, ParseError, InvariantError) as exc:
                print(str(exc), file=sys.stderr); return 1
        try:
            if args.fold:
                cp = fold_ledger_checkpoint(args.replay, policy_ir=policy_ir, expect_root=args.expect_root)
                if args.anchor_out:
                    Path(args.anchor_out).write_bytes((cp["merkle_root"] + "\n").encode("ascii"))
                if args.as_json:
                    print(json.dumps(cp, indent=2, sort_keys=True))
                else:
                    print(format_folded_checkpoint(cp))
                return 0
            rep = replay_receipt(args.replay, receipt_hash=args.receipt, policy_ir=policy_ir, expect_root=args.expect_root)
            if args.anchor_out:
                Path(args.anchor_out).write_bytes((rep["merkle_root"] + "\n").encode("ascii"))
        except MerkleLedgerError as exc:
            print(f"[C-qUR-REPLAY-ERR] {exc}", file=sys.stderr); return 2
        if args.as_json:
            print(json.dumps(rep, indent=2, sort_keys=True))
        else:
            print(format_replay_report(rep))
        return 0

    if args.status:
        cfgs = [Path(args.config)] if args.config else None
        print(json.dumps(inspect_mcp_status(cfgs), indent=2))
        return 0

    if args.auto_guard or args.restore_mcp:
        targets = [Path(args.config)] if args.config else default_client_configs()
        if not targets:
            print("NO_MCP_CONFIGS_FOUND: pass --config <path/to/mcp.json> to target a specific config")
            return 0
        for cfg_path in targets:
            if args.restore_mcp:
                ok = restore_mcp_config(cfg_path)
                print(f"{'RESTORED' if ok else 'NO_BACKUP'}: {cfg_path}")
            else:
                res = wrap_mcp_config(cfg_path, REPO_DIR)
                print(json.dumps(res, indent=2))
        return 0

    if args.demo:
        d_src = _resolve_source(args.source, args.preset or "blender")
        print(run_demo(d_src))
        return 0

    if args.audit_report:
        print(format_audit_report(args.audit_report))
        return 0

    if args.bench:
        b_preset = args.preset if (args.preset or args.source) else "blender"
        b_src = _resolve_source(args.source, b_preset)
        b_lbl = f"preset:{b_preset}" if not args.source else str(args.source)
        print(run_benchmark(b_src, b_lbl))
        return 0

    if args.bench_shm:
        b_preset = args.preset if (args.preset or args.source) else "blender"
        b_src = _resolve_source(args.source, b_preset)
        b_lbl = f"preset:{b_preset}" if not args.source else str(args.source)
        print(format_shm_benchmark(run_shm_benchmark(b_src, b_lbl)))
        return 0

    if args.ir_file:
        from mcp_proxy import _strict_json_loads
        try:
            ir = _strict_json_loads(Path(args.ir_file).read_text(encoding="utf-8"))
            if not isinstance(ir, dict) or _compute_ir_sha256(ir) != ir.get("ir_sha256"):
                print("[C-qUR-IR-ERR] IR integrity check failed (ir_sha256 mismatch)", file=sys.stderr)
                return 2
            if args.parent:
                presets = {"blender", "fs", "git", "mcp", "sanitize", "safe-default"}
                p_src = _resolve_source(None, args.parent) if args.parent in presets else _resolve_source(args.parent, None)
                parent_ir = verify_and_lower(Parser(tokenize(p_src)).parse_program())
                verify_attenuation_lineage(parent_ir, ir)
            label = str(args.ir_file)
        except (AttenuationError, LexerError, ParseError, InvariantError, ValueError, OSError) as exc:
            print(f"[C-qUR-IR-ERR] {exc}", file=sys.stderr)
            return 2
    else:
        if not args.source and not args.preset:
            print(f"cqur-lang v{VERSION} -- Deterministic MCP Proxy Firewall & Governance Compiler")
            print("Works out of the box on Windows, macOS, and Linux (zero runtime dependencies).")
            print("")
            print("Quickstart:")
            print("  cqurc --doctor       Check your system & detect AI clients")
            print("  cqurc --demo         Live allowed vs blocked attack demo")
            print("  cqurc --redteam      Run 6 adversarial firewall attacks")
            print("  cqurc --init         Create a starter cqur_policy.cqur file")
            print("  cqurc --status       Inspect detected MCP client configs")
            print("  cqurc --auto-guard   Protect Claude Desktop, Cursor, VS Code, AnythingLLM")
            print("  cqurc --restore-mcp  Undo --auto-guard from .bak backups")
            print("  cqurc --help         Show all commands and options")
            return 0

        src_text = _resolve_source(args.source, args.preset)
        label = f"preset:{args.preset}" if args.preset else str(args.source)
        try:
            prog = Parser(tokenize(src_text)).parse_program()
            ir = verify_and_lower(prog)
        except (LexerError, ParseError, InvariantError) as exc:
            print(str(exc), file=sys.stderr)
            return 1

    if args.attenuate:
        try:
            tools_list = [t.strip() for t in args.allow_tools.split(",") if t.strip()] if args.allow_tools else None
            child_ir = attenuate_ir(
                ir,
                max_band=args.max_band,
                sub_roots=args.sub_root,
                max_refractory=args.max_refractory,
                allow_tools=tools_list,
            )
            verify_attenuation_lineage(ir, child_ir)
            rendered = json.dumps(child_ir, indent=2, sort_keys=True) + "\n"
            if args.out:
                Path(args.out).write_bytes(rendered.encode("ascii"))
                print(f"ATTENUATED_IR: {args.out} (IR-SHA256={child_ir['ir_sha256'][:12]}, parent={ir['ir_sha256'][:12]})")
            else:
                print(rendered, end="")
            return 0
        except AttenuationError as exc:
            print(f"[C-qUR-ATTENUATE-ERR] {exc}", file=sys.stderr)
            return 2

    if args.explain:
        print(explain_ir(ir))
    elif args.ir:
        print(json.dumps(ir, indent=2))
    elif args.guard_mcp:
        try:
            gcmd = shlex.split(args.guard_mcp, posix=(sys.platform != "win32"))
            return _run_guarded_mcp_auto_shm(ir, gcmd, args)
        except HopperRuntimeError as exc:
            print(str(exc), file=sys.stderr); return 2
    elif args.run:
        try:
            mcmd = shlex.split(args.mcp_cmd, posix=(sys.platform != "win32")) if args.mcp_cmd else None
            print(json.dumps(run_governed_pipeline(ir, args.run, mcp_cmd=mcmd, state_path=args.state, audit_path=args.audit), indent=2))
        except HopperRuntimeError as exc:
            print(str(exc), file=sys.stderr); return 2
    elif args.emit_blood:
        Path(args.emit_blood).write_text(emit_blood(ir), encoding="utf-8")
        print(f"EMITTED_BLOOD: {args.emit_blood} (IR-SHA256={ir['ir_sha256'][:12]})")
    elif args.emit_mcp:
        Path(args.emit_mcp).write_text(emit_mcp_bridge(ir), encoding="utf-8")
        print(f"EMITTED_MCP: {args.emit_mcp} (IR-SHA256={ir['ir_sha256'][:12]})")
    elif args.emit_shm_c:
        Path(args.emit_shm_c).write_text(emit_c23_shm_monitor(ir), encoding="ascii")
        print(f"EMITTED_SHM_C23: {args.emit_shm_c} (IR-SHA256={ir['ir_sha256'][:12]})")
    elif args.emit_c:
        Path(args.emit_c).write_text(emit_c23(ir), encoding="utf-8")
        print(f"EMITTED_C23: {args.emit_c} (IR-SHA256={ir['ir_sha256'][:12]})")
    else:
        discs = evaluate_policy_disclosures(ir)
        if args.strict and discs:
            print(f"CHECK_FAIL (strict): {label} ({len(discs)} D-01 disclosure(s))", file=sys.stderr)
            for d in discs:
                print(f"  [{d['severity']}] {d['code']}: {d['detail']}", file=sys.stderr)
            return 2
        print(f"CHECK_OK: {label} (IR-SHA256={ir['ir_sha256'][:12]})")
        for d in discs:
            print(f"  [{d['severity']}] {d['code']}: {d['detail']}", file=sys.stderr)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
