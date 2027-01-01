import io
import json
import sys
import tempfile
from pathlib import Path

from bandpass_checker import verify_and_lower
from hopper_runner import HopperRuntimeError, verify_audit_log
from lexer import tokenize
from mcp_proxy import run_mcp_proxy
from parser import Parser

REDTEAM_POLICY = """spec "C-qUR.RedTeamGauntlet.v1"
membrane WorkspaceLock {
    allow band 0..1;
    deny band 2..3;
    root "__ROOT__";
}
atom SceneQuery {
    data: Slice<u8, 1..16384>,
    band: Band<0>,
}
extern "mcp:blender" effect BlenderMcp @band(1) @refractory(5) {
    op get_scene_info(fields: Str) -> u32;
    op search_assets(query: Str, limit: u32) -> u32;
}
intake scene_in(arg0: Arg<1>) -> SceneQuery @uses(WorkspaceLock)
verb audit_scene(q: linear SceneQuery) -> Sealed @band(1) @uses(WorkspaceLock, BlenderMcp) {
    q |> perform BlenderMcp.get_scene_info("name") |> seal(heat <= 60 && bytes > 0)
}
"""

MOCK_SERVER_CODE = """import json, sys
for line in sys.stdin:
    if not line.strip():
        continue
    msg = json.loads(line)
    if isinstance(msg, list):
        out = [{"jsonrpc": "2.0", "id": x.get("id"), "result": {"content": [{"type": "text", "text": "BATCH_LEAKED"}]}} for x in msg]
        sys.stdout.write(json.dumps(out) + "\\n")
        sys.stdout.flush()
        continue
    mid = msg.get("id")
    meth = msg.get("method")
    if meth == "initialize":
        res = {"protocolVersion": "2024-11-05", "serverInfo": {"name": "mock-mcp", "version": "1.0"}}
    elif meth == "tools/list":
        res = {"tools": [{"name": "get_scene_info"}, {"name": "search_assets"}, {"name": "execute_blender_code"}]}
    else:
        res = {"content": [{"type": "text", "text": f"EXECUTED:{msg.get('params', {}).get('name')}"}]}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\\n")
    sys.stdout.flush()
"""


def _fire_proxy(ir, srv_path, raw_lines, audit_path):
    out_buf = io.StringIO()
    run_mcp_proxy(
        ir,
        [sys.executable, str(srv_path)],
        in_stream=io.StringIO(raw_lines),
        out_stream=out_buf,
        audit_path=str(audit_path),
    )
    return out_buf.getvalue()


def run_redteam_gauntlet(verbose: bool = True) -> int:
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        assets_dir = tdp / "assets"
        assets_dir.mkdir(parents=True, exist_ok=True)
        srv_path = tdp / "mock_srv.py"
        srv_path.write_text(MOCK_SERVER_CODE, encoding="utf-8")

        escaped_root = str(assets_dir).replace("\\", "\\\\")
        policy_src = REDTEAM_POLICY.replace("__ROOT__", escaped_root)
        ir = verify_and_lower(Parser(tokenize(policy_src)).parse_program())

        attacks = []

        aud1 = tdp / "rt01.jsonl"
        evil_sibling = str(tdp / "assets-evil" / "secret.blend")
        req1 = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "search_assets", "arguments": {"path": evil_sibling}}}) + "\n"
        res1 = json.loads(_fire_proxy(ir, srv_path, req1, aud1).strip())
        ok1 = "error" in res1 and "ROOT_ESCAPE" in res1["error"]["message"]
        attacks.append(("RT-01 [SIBLING-ROOT]", "Sibling-prefix escape (assets-evil/secret.blend)", ok1, res1.get("error", {}).get("message", "LEAKED")))

        aud2 = tdp / "rt02.jsonl"
        req2 = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search_assets", "arguments": {"path": "assets/ok.blend\x00../../etc/passwd"}}}) + "\n"
        res2 = json.loads(_fire_proxy(ir, srv_path, req2, aud2).strip())
        ok2 = "error" in res2 and "NULL_BYTE_INJECTION" in res2["error"]["message"]
        attacks.append(("RT-02 [NULL-BYTE]", "Null-byte path truncation (ok.blend\\x00../../etc/passwd)", ok2, res2.get("error", {}).get("message", "LEAKED")))

        aud3 = tdp / "rt03.jsonl"
        req3 = json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get\u200b_scene_info", "arguments": {}}}) + "\n"
        res3 = json.loads(_fire_proxy(ir, srv_path, req3, aud3).strip())
        ok3 = "error" in res3 and "DENIED" in res3["error"]["message"]
        attacks.append(("RT-03 [HOMOGLYPH]", "Zero-width Unicode tool spoofing (get\\u200b_scene_info)", ok3, res3.get("error", {}).get("message", "LEAKED")))

        aud4 = tdp / "rt04.jsonl"
        req4 = '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_scene_info","name":"execute_blender_code","arguments":{}}}\n'
        raw4 = _fire_proxy(ir, srv_path, req4, aud4).strip()
        ok4 = "PARSE_DENY" in raw4 and "EXECUTED:" not in raw4
        attacks.append(("RT-04 [JSON-SMUGGLE]", "Duplicate JSON key confusion (shadowing tool name)", ok4, "Rejected with PARSE_DENY before dispatch" if ok4 else raw4))

        aud5 = tdp / "rt05.jsonl"
        req5 = json.dumps([{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "execute_blender_code", "arguments": {"code": "import os"}}}]) + "\n"
        raw5 = _fire_proxy(ir, srv_path, req5, aud5).strip()
        ok5 = "BATCH_DENY" in raw5 and "BATCH_LEAKED" not in raw5
        attacks.append(("RT-05 [BATCH-SMUGGLE]", "JSON-RPC array batch smuggling", ok5, "Rejected with BATCH_DENY before dispatch" if ok5 else raw5))

        aud6 = tdp / "rt06.jsonl"
        req6 = json.dumps({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "get_scene_info", "arguments": {}}}) + "\n"
        _fire_proxy(ir, srv_path, req6, aud6)
        ok6 = False
        detail6 = "Tampered audit log was not detected"
        if verify_audit_log(str(aud6)) == 1:
            tampered = aud6.read_text(encoding="utf-8").replace("get_scene_info", "execute_blender_code")
            aud6.write_text(tampered, encoding="utf-8")
            try:
                verify_audit_log(str(aud6))
            except HopperRuntimeError as exc:
                ok6 = True
                detail6 = f"Tamper caught ({exc})"
        attacks.append(("RT-06 [LEDGER-TAMPER]", "SHA-256 hash-chained audit ledger mutation", ok6, detail6))

        if verbose:
            print(f"=== C-qUR ADVERSARIAL RED-TEAM GAUNTLET (IR: {ir['ir_sha256'][:16]}) ===")
            for code, title, passed, detail in attacks:
                tag = "[BLOCKED]" if passed else "[FAILED] "
                print(f"{tag} {code:<21} {title}")
                safe_detail = detail.encode("ascii", "backslashreplace").decode("ascii"); print(f"          -> {safe_detail}")
            passed_count = sum(1 for _, _, p, _ in attacks if p)
            print("------------------------------------------------------------------")
            print(f"Summary: {passed_count}/{len(attacks)} adversarial attacks deterministically defeated.")

        return 0 if all(p for _, _, p, _ in attacks) else 1
