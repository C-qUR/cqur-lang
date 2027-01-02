import shutil, subprocess, sys, tempfile, unittest
from pathlib import Path

class TestGovernanceExamples(unittest.TestCase):
    def test_01_all_examples_compile_across_c23_mcp_and_blood(self):
        examples = sorted(Path("examples").glob("*.cqur"))
        self.assertEqual(len(examples), 5)
        cc = shutil.which("cl") or shutil.which("clang") or shutil.which("gcc")
        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            good_in = tdp / "valid_input.txt"
            good_in.write_bytes(b"verified hopper intake payload")
            for ex in examples:
                c_out = tdp / f"{ex.stem}.c"
                subprocess.run([sys.executable, "cqurc.py", str(ex), "--emit-c", str(c_out)], check=True, stdout=subprocess.DEVNULL)
                subprocess.run([sys.executable, "cqurc.py", str(ex), "--emit-mcp", str(tdp / f"{ex.stem}.py")], check=True, stdout=subprocess.DEVNULL)
                subprocess.run([sys.executable, "cqurc.py", str(ex), "--emit-blood", str(tdp / f"{ex.stem}.blood")], check=True, stdout=subprocess.DEVNULL)
                if cc and sys.platform == "win32":
                    exe = tdp / f"{ex.stem}.exe"
                    if cc.lower().endswith("cl.exe"):
                        subprocess.run([cc, "/nologo", "/std:c11", f"/Fo:{tdp}\\{ex.stem}.obj", f"/Fe:{exe}", str(c_out), "bcrypt.lib"], check=True, stdout=subprocess.DEVNULL)
                    else:
                        subprocess.run([cc, "-std=c2x", "-O2", str(c_out), "-lbcrypt", "-o", str(exe)], check=True)
                    ok_run = subprocess.run([str(exe), str(good_in)], capture_output=True, text=True, check=True)
                    self.assertIn("SEALED", ok_run.stdout)
                    bad_run = subprocess.run([str(exe), r"C:\Windows\System32\drivers\etc\hosts"], capture_output=True, text=True)
                    self.assertNotEqual(bad_run.returncode, 0)


    def test_demo_and_audit_report(self):
        import io, json, subprocess, sys, tempfile
        from pathlib import Path
        from bandpass_checker import verify_and_lower
        from demo_report import format_audit_report
        from lexer import tokenize
        from mcp_proxy import run_mcp_proxy
        from parser import Parser

        out = subprocess.run([sys.executable, "cqurc.py", "--demo"], capture_output=True, text=True, check=True).stdout
        self.assertIn("[ALLOWED]", out)
        self.assertIn("[BLOCKED]", out)
        self.assertIn("AUDIT_OK", out)

        with tempfile.TemporaryDirectory(dir=".") as td:
            aud = Path(td) / "rep.jsonl"
            srv = Path(td) / "srv.py"
            srv.write_text("import json, sys\nfor l in sys.stdin:\n m=json.loads(l)\n if 'id' in m: print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'ok':True}}), flush=True)\n", encoding="utf-8")
            ir = verify_and_lower(Parser(tokenize(Path("examples/blender_guard.cqur").read_text(encoding="utf-8"))).parse_program())
            req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_scene_info", "arguments": {}}}) + "\n"
            run_mcp_proxy(ir, [sys.executable, str(srv)], in_stream=io.StringIO(req), out_stream=io.StringIO(), audit_path=aud)
            rep = format_audit_report(str(aud))
            self.assertIn("AUDIT_OK", rep)

    def test_ir_json_output(self):
        import json, subprocess, sys
        out = subprocess.run([sys.executable, "cqurc.py", "--preset", "blender", "--ir"], capture_output=True, text=True, check=True).stdout
        ir = json.loads(out)
        self.assertIn("ir_sha256", ir)
        self.assertEqual(ir["spec_id"], "Examples.BlenderGuard.v1")

    def test_bundle_and_telemetry_flags(self):
        import hashlib, hmac, json, subprocess, sys, tempfile, threading, time
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from pathlib import Path
        ir = json.loads(subprocess.run([sys.executable, "cqurc.py", "--preset", "blender", "--ir"], capture_output=True, text=True, check=True).stdout)
        hdr = {"bundle_version": "C-qUR-Enterprise-Bundle.v1", "org_id": "test-org", "issued_at": int(time.time()), "expires_at": int(time.time()) + 600, "spec_id": ir["spec_id"], "ir_sha256": ir["ir_sha256"]}
        payload = {"header": hdr, "ir": ir}
        canon = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(b"k123", canon, hashlib.sha256).hexdigest()
        received = []
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                received.append(json.loads(self.rfile.read(n).decode("utf-8")))
                self.send_response(200); self.end_headers(); self.wfile.write(b'{"ok":true}')
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as td:
                bp = Path(td) / "pol.cqurbundle.json"
                bp.write_text(json.dumps({**payload, "signature": sig}), encoding="utf-8")
                chk = subprocess.run([sys.executable, "cqurc.py", "--bundle", str(bp), "--bundle-key", "k123", "--check"], capture_output=True, text=True, check=True).stdout
                self.assertIn("C-qUR-BUNDLE-OK", chk)
                bad = subprocess.run([sys.executable, "cqurc.py", "--bundle", str(bp), "--bundle-key", "wrong", "--check"], capture_output=True, text=True)
                self.assertNotEqual(bad.returncode, 0)
        finally:
            srv.shutdown()
            srv.server_close()

if __name__ == "__main__":
    unittest.main()
