import hashlib, random, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path
from bandpass_checker import InvariantError, verify_and_lower
from blood_emitter import emit_blood
from c23_emitter import emit_c23
from lexer import LexerError, tokenize
from mcp_bridge import emit_mcp_bridge
from parser import ParseError, Parser

class TestSterilizationAudit(unittest.TestCase):
    def test_01_manifest_hashes_and_strict_ascii_lf(self):
        lines = [ln.strip() for ln in Path("SHA256SUMS.txt").read_text(encoding="utf-8").splitlines() if ln.strip()]
        for ln in lines:
            expected, fname = ln.split("  ", 1)
            raw = Path(fname).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), expected, f"Hash mismatch: {fname}")
            self.assertFalse(any(b > 127 for b in raw), f"Non-ASCII in {fname}")
            self.assertNotIn(b"\r\n", raw, f"CRLF drift in {fname}")

    def test_02_fuzz_200_mutations_never_crash_compiler(self):
        base = Path("hello.cqur").read_text(encoding="utf-8")
        rng = random.Random(20270101)
        frags = ["&&", "||", "999999", "@band(9)", "seal(x == 1)", "perform Foo.bar(1)", "linear", "..", "->", "|>", "{", "}", "()", '"str"']
        for _ in range(200):
            pos = rng.randint(0, len(base))
            mut = base[:pos] + rng.choice(frags) + base[pos + rng.randint(0, min(12, len(base) - pos)):]
            try:
                ir = verify_and_lower(Parser(tokenize(mut)).parse_program())
                emit_c23(ir); emit_mcp_bridge(ir); emit_blood(ir)
            except (LexerError, ParseError, InvariantError):
                pass

    def test_03_tri_backend_ir_provenance_lock(self):
        src = 'spec "Tri.v1"\nmembrane M { allow band 0..1; root "."; }\natom A { d: Slice<u8,1..64>, band: Band<0>, }\nextern "mcp:demo" effect E @band(1) @refractory(1) { op ping(tag: Str) -> u32; }\nverb step(a: linear A) -> Sealed @band(0) @uses(M) { a |> seal(bytes > 0) }\nverb main_v(a: linear A) -> Sealed @band(1) @uses(M, E) { a |> step |> perform E.ping("ok") |> seal(heat <= 95 && bytes > 0) }\n'
        ir = verify_and_lower(Parser(tokenize(src)).parse_program())
        h = ir["ir_sha256"]
        self.assertIn(h, emit_c23(ir))
        self.assertIn(h, emit_mcp_bridge(ir))
        self.assertIn(h, emit_blood(ir))

    def test_04_native_cqur_sterilize_gate_and_adversarial_rejection(self):
        from sterilize_gate import run_sterilize_gate

        live = run_sterilize_gate(Path("."))
        self.assertTrue(live["sealed"], f"Live sterilize gate failed: {live['violations']}")
        self.assertEqual(live["files_scanned"], live["files_consumed"])
        self.assertEqual(len(live["merkle_root"]), 64)
        self.assertEqual(live["max_heat"], 10)

        cli = subprocess.run([sys.executable, "cqurc.py", "--sterilize"], capture_output=True, text=True, check=True)
        self.assertIn("STERILIZE_SEALED", cli.stdout)

        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            cases = [
                ("bad_ascii.txt", b"ok\xc3\xa9\n", "H-00_NON_ASCII"),
                ("bad_crlf.txt", b"line1\r\nline2\n", "H-00_CRLF_DRIFT"),
                ("bad_ent.txt", ("import " + "break_" + "glass.py\n").encode("ascii"), "H-01_COMMERCIAL_LEAK"),
                ("bad_path.txt", ("C:\\" + "Users\\alice\\secret.txt\n").encode("ascii"), "H-02_LOCAL_PATH_LEAK"),
                ("bad_secret.txt", ("tok=" + "gh" + "p_1234567890abcdef\n").encode("ascii"), "H-03_SECRET_LEAK"),
            ]
            for fname, content, exp_code in cases:
                (tdp / fname).write_bytes(content)
                rep = run_sterilize_gate(tdp, files=[fname], check_manifest=False)
                self.assertFalse(rep["sealed"], f"Expected rejection for {fname}")
                self.assertGreater(rep["max_heat"], 10)
                self.assertIn(exp_code, [v["code"] for v in rep["violations"]])

    def test_05_blocks_duplicates_recursion_and_enforces_runtime_seal(self):
        dup = 'spec "D"\nmembrane M { allow band 0..1; }\nmembrane M { allow band 0..1; }\natom A { b: Slice<u8,1..8>, band: Band<0>, }\nverb v(a: linear A) -> Sealed @band(0) @uses(M) { a |> seal(bytes > 0) }'
        with self.assertRaises(InvariantError) as c1:
            verify_and_lower(Parser(tokenize(dup)).parse_program())
        self.assertEqual(c1.exception.code, "H-02")

        rec = 'spec "R"\nmembrane M { allow band 0..1; }\natom A { b: Slice<u8,1..8>, band: Band<0>, }\nverb v(a: linear A) -> Sealed @band(0) @uses(M) { a |> v |> seal(bytes > 0) }'
        with self.assertRaises(InvariantError) as c2:
            verify_and_lower(Parser(tokenize(rec)).parse_program())
        self.assertEqual(c2.exception.code, "H-03")

        from shm_ipc import find_c23_toolchain
        tc = find_c23_toolchain()
        if tc:
            kind, cc = tc
            with tempfile.TemporaryDirectory(dir=".") as td:
                tdp = Path(td)
                src = Path("hello.cqur").read_text(encoding="utf-8").replace("seal(heat <= 95)", "seal(heat <= 5)")
                ir = verify_and_lower(Parser(tokenize(src)).parse_program())
                exe_name = "s.exe" if sys.platform == "win32" else "s"
                cf, ef, inf = tdp / "s.c", tdp / exe_name, tdp / "ok.txt"
                cf.write_text(emit_c23(ir), encoding="utf-8"); inf.write_bytes(b"OK")
                if kind == "msvc_vcvars":
                    cmd = f'"{cc}" >nul && cl /nologo /std:c11 /Fo:"{tdp}\\s.obj" /Fe:"{ef}" "{cf}" bcrypt.lib'
                    subprocess.run(cmd, shell=True, check=True, stdout=subprocess.DEVNULL)
                elif kind == "msvc_direct":
                    subprocess.run([cc, "/nologo", "/std:c11", f"/Fo:{tdp}\\s.obj", f"/Fe:{ef}", str(cf), "bcrypt.lib"], check=True, stdout=subprocess.DEVNULL)
                else:
                    subprocess.run([cc, "-std=c2x", "-O2", str(cf)] + (["-lbcrypt"] if sys.platform == "win32" else []) + ["-o", str(ef)], check=True)
                self.assertNotEqual(subprocess.run([str(ef), str(inf)], capture_output=True).returncode, 0)

if __name__ == "__main__":
    unittest.main()
