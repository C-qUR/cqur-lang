import subprocess
import unittest
from pathlib import Path
from bandpass_checker import InvariantError, verify_and_lower
from c23_emitter import emit_c23
from lexer import tokenize
from parser import Parser

class TestHopperEndToEnd(unittest.TestCase):
    def test_01_emits_valid_c23_with_intake_gate(self):
        src = Path("hello.hopper").read_text(encoding="utf-8")
        ir = verify_and_lower(Parser(tokenize(src)).parse_program())
        c_code = emit_c23(ir)
        self.assertIn("hopper_intake_FileIntake", c_code)
        self.assertIn("hopper_fnv1a64", c_code)
        self.assertIn(ir["ir_sha256"], c_code)

    def test_02_cli_check_and_explain(self):
        res = subprocess.run(["python", "hopperc.py", "hello.hopper", "--explain"], capture_output=True, text=True, check=True)
        self.assertIn("Spec:      C-qUR.Hopper.Hello.v2", res.stdout)
        self.assertIn("Verb inspect [@band(1)]", res.stdout)

    def test_03_rejects_intake_with_denied_membrane_band(self):
        bad = """
        spec "BadIntake"
        membrane HighOnly { allow band 2..3; deny band 0..1; }
        atom Chunk { bytes: Slice<u8, 1..64>, band: Band<0>, }
        intake BadIn(p: Arg<1>) -> Chunk @uses(HighOnly)
        """
        with self.assertRaises(InvariantError) as ctx:
            verify_and_lower(Parser(tokenize(bad)).parse_program())
        self.assertEqual(ctx.exception.code, "H-02")

if __name__ == "__main__":
    unittest.main()
