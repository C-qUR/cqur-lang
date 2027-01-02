import subprocess, sys, tempfile, unittest
from pathlib import Path
from bandpass_checker import InvariantError, verify_and_lower
from c23_emitter import emit_c23
from lexer import LexerError, tokenize
from parser import ParseError, Parser

class TestHopperStress(unittest.TestCase):
    def test_01_contextual_keywords_as_atom_fields(self):
        src = """
        spec "Stress.Keywords.v1"
        membrane M { allow band 0..3; root "."; }
        atom Meta { root: Str, seal: u32, allow: u32, deny: u32, observe: u32, band: Band<1>, }
        effect Log @band(1) @refractory(2) { op write(msg: Str) -> u32; }
        verb run(m: linear Meta) -> Sealed @band(1) @uses(M, Log) {
            m |> observe(check) |> perform Log.write("audit_ok") |> perform Log.write("audit_ok") |> seal(heat <= 95)
        }
        """
        ir = verify_and_lower(Parser(tokenize(src)).parse_program())
        self.assertEqual(len(ir["atoms"][0]["fields"]), 6)

    def test_02_multi_effect_independent_refractory_and_transform(self):
        src = """
        spec "Stress.Multi.v1"
        membrane M { allow band 0..2; }
        atom Buf { data: Slice<u8, 1..128>, band: Band<0>, }
        effect E1 @band(1) @refractory(1) { op a() -> u32; }
        effect E2 @band(2) @refractory(1) { op b() -> u32; }
        verb step1(b: linear Buf) -> Sealed @band(2) @uses(M, E1, E2) {
            b |> normalize |> perform E1.a() |> perform E2.b() |> seal(heat <= 95)
        }
        """
        ir = verify_and_lower(Parser(tokenize(src)).parse_program())
        self.assertEqual([s["kind"] for s in ir["verbs"][0]["stages"]], ["source", "transform", "perform", "perform", "seal"])

    def test_03_lexer_rejects_unterminated_string_and_non_ascii(self):
        with self.assertRaises(LexerError):
            tokenize('spec "unterminated')
        with self.assertRaises(LexerError):
            tokenize('spec "bad_\u00e9"')

    def test_04_c23_runtime_boundary_matrix(self):
        from shm_ipc import find_c23_toolchain
        tc = find_c23_toolchain()
        if not tc:
            self.skipTest("No C compiler available")
        kind, cc = tc
        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            c_file, exe_file = tdp / "gate.c", tdp / ("gate.exe" if sys.platform == "win32" else "gate")
            ir = verify_and_lower(Parser(tokenize(Path("hello.cqur").read_text(encoding="utf-8"))).parse_program())
            c_file.write_text(emit_c23(ir), encoding="utf-8")
            if kind == "msvc_vcvars":
                cmd = f'"{cc}" >nul && cl /nologo /std:c11 /Fo:"{tdp}\\g.obj" /Fe:"{exe_file}" "{c_file}" bcrypt.lib'
                subprocess.run(cmd, shell=True, check=True, stdout=subprocess.DEVNULL)
            elif kind == "msvc_direct":
                subprocess.run([cc, "/nologo", "/std:c11", f"/Fo:{tdp}\\g.obj", f"/Fe:{exe_file}", str(c_file), "bcrypt.lib"], check=True, stdout=subprocess.DEVNULL)
            else:
                subprocess.run([cc, "-std=c2x", "-O2", str(c_file)] + (["-lbcrypt"] if sys.platform == "win32" else []) + ["-o", str(exe_file)], check=True)
            empty_f, over_f, ok_f = tdp / "empty.bin", tdp / "over.bin", tdp / "ok.bin"
            empty_f.write_bytes(b"")
            over_f.write_bytes(b"A" * 4097)
            ok_f.write_bytes(b"CQUR_OK")
            self.assertEqual(subprocess.run([str(exe_file)], capture_output=True).returncode, 2)
            self.assertEqual(subprocess.run([str(exe_file), str(empty_f)], capture_output=True).returncode, 2)
            self.assertEqual(subprocess.run([str(exe_file), str(over_f)], capture_output=True).returncode, 2)
            import os
            self.assertEqual(subprocess.run([str(exe_file), os.path.join("..", "hopper-lang-evil", "x.txt")], capture_output=True).returncode, 2)
            ok_res = subprocess.run([str(exe_file), str(ok_f)], capture_output=True, text=True)
            self.assertEqual(ok_res.returncode, 0)
            self.assertIn("SEALED=1", ok_res.stdout)

if __name__ == "__main__":
    unittest.main()
