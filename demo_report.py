import io, json, sys, tempfile
from pathlib import Path
from bandpass_checker import verify_and_lower
from hopper_runner import verify_audit_log
from lexer import tokenize
from mcp_proxy import run_mcp_proxy
from merkle_ledger import verify_merkle_ledger
from parser import Parser

def run_demo(src_text: str) -> str:
    ir = verify_and_lower(Parser(tokenize(src_text)).parse_program())
    allowed_tool = ir["effects"][0]["ops"][0]["name"] if ir["effects"] and ir["effects"][0].get("ops") else "inspect_scene"
    lines = [
        "=== C-qUR LIVE FIREWALL DEMO ===",
        f"Policy IR-SHA256: {ir['ir_sha256'][:16]} | Invariants: H-01..H-05 PASSED",
    ]
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        srv = td_path / "demo_mcp.py"
        aud = td_path / "demo_audit.jsonl"
        srv.write_text(
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    m = json.loads(line)\n"
            "    if 'id' in m:\n"
            "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'status':'executed'}}) + '\\n')\n"
            "        sys.stdout.flush()\n",
            encoding="utf-8",
        )
        calls = [
            (f"1. Safe query ({allowed_tool})", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": allowed_tool, "arguments": {"path": "scene.blend"}}}),
            ("2. Path escape attack (../../secret.key)", {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": allowed_tool, "arguments": {"path": "../../secret.key"}}}),
            ("3. Unauthorized tool (delete_all)", {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "delete_all", "arguments": {}}}),
        ]
        payload = "\n".join(json.dumps(c[1]) for c in calls) + "\n"
        out_buf = io.StringIO()
        run_mcp_proxy(ir, [sys.executable, str(srv)], in_stream=io.StringIO(payload), out_stream=out_buf, audit_path=aud)
        resps = [json.loads(r) for r in out_buf.getvalue().strip().splitlines() if r.strip()]
        for (label, _), resp in zip(calls, resps):
            if "result" in resp:
                lines.append(f"  [ALLOWED] {label} -> forwarded to MCP server")
            else:
                lines.append(f"  [BLOCKED] {label} -> {resp.get('error', {}).get('message', 'DENIED')}")
        res = verify_audit_log(str(aud))
        entries = res[0] if isinstance(res, tuple) else int(res)
        lines.append(f"Audit Chain: AUDIT_OK ({entries} SHA-256 hash-chained receipts verified)")
    return "\n".join(lines)

def format_audit_report(audit_path: str) -> str:
    p = Path(audit_path)
    if not p.exists():
        raise FileNotFoundError(f"Audit log not found: {audit_path}")
    verified = verify_merkle_ledger(str(p))
    count = int(verified["entries"])
    records = verified["records"]
    allowed = sum(1 for r in records if r.get("verdict", r.get("status")) in ("ALLOWED", "SEALED"))
    blocked = count - allowed
    lines = [
        f"=== C-qUR AUDIT REPORT ({p.name}) ===",
        f"Chain Integrity: AUDIT_OK ({count} entries verified)",
        f"Merkle Root:     {verified['merkle_root']}",
        f"Summary:         {allowed} allowed/sealed | {blocked} blocked",
    ]
    for idx, r in enumerate(records, 1):
        v = r.get("verdict", r.get("status", "UNKNOWN"))
        h = str(r.get("receipt_hash", r.get("entry_sha256", "")))[:12]
        lines.append(f"  #{idx} [{v}] tool={r.get('tool', r.get('op', 'pipeline'))} receipt={h}")
    return "\n".join(lines)
