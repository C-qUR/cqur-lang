import subprocess
import tempfile
import unittest
from pathlib import Path
from bandpass_checker import verify_and_lower
from c23_emitter import emit_c23
from lexer import tokenize
from parser import Parser

class TestHopperEndToEnd(unittest.TestCase):
    def test_01_emits_valid_c23_from_hello_hopper(self):
        src = Path("hello.hopper").read_text(encoding="utf-8")
        ir = verify_and_lower(Parser(tokenize(src)).parse_program())
        c_code = emit_c23(ir)
        self.assertIn("_Static_assert(sizeof(hopper_SourceChunk_t) > 0", c_code)
        self.assertIn("hopper_verb_inspect", c_code)
        self.assertIn(ir["ir_sha256"], c_code)

    def test_02_cli_check_and_explain(self):
        res = subprocess.run(["python", "hopperc.py", "hello.hopper", "--explain"], capture_output=True, text=True, check=True)
        self.assertIn("Spec:      C-qUR.Hopper.Hello.v1", res.stdout)
        self.assertIn("Verb inspect [@band(1)]", res.stdout)

if __name__ == "__main__":
    unittest.main()
