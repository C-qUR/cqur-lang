import subprocess, unittest
from pathlib import Path
from bandpass_checker import InvariantError, verify_and_lower
from c23_emitter import emit_c23
from lexer import tokenize
from parser import Parser

class TestHopperEndToEnd(unittest.TestCase):
    def test_01_emits_c23_with_sha256_and_root_check(self):
        ir = verify_and_lower(Parser(tokenize(Path("hello.hopper").read_text(encoding="utf-8"))).parse_program())
        c = emit_c23(ir)
        self.assertIn("hopper_sha256_hex", c)
        self.assertIn("hopper_within_root", c)

    def test_02_cli_explain(self):
        r = subprocess.run(["python", "hopperc.py", "hello.hopper", "--explain"], capture_output=True, text=True, check=True)
        self.assertIn("Spec:      C-qUR.Hopper.Hello.v2", r.stdout)

    def test_03_rejects_intake_denied_band(self):
        bad = 'spec "Bad"\nmembrane M { allow band 2..3; deny band 0..1; }\natom A { b: Slice<u8,1..64>, band: Band<0>, }\nintake I(p: Arg<1>) -> A @uses(M)'
        with self.assertRaises(InvariantError) as ctx:
            verify_and_lower(Parser(tokenize(bad)).parse_program())
        self.assertEqual(ctx.exception.code, "H-02")

if __name__ == "__main__":
    unittest.main()
