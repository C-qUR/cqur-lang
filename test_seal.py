import subprocess, tempfile, unittest
from pathlib import Path
from bandpass_checker import InvariantError, verify_and_lower
from c23_emitter import emit_c23
from lexer import tokenize
from parser import Parser

class TestSealCompiler(unittest.TestCase):
    def test_01_rejects_invalid_seal_predicate_at_compile_time(self):
        bad = 'spec "S"\nmembrane M { allow band 0..1; }\natom A { b: Slice<u8,1..8>, band: Band<0>, }\nverb v(a: linear A) -> Sealed @band(1) @uses(M) { a |> seal(unknown_var <= 5) }'
        with self.assertRaises(InvariantError) as ctx:
            verify_and_lower(Parser(tokenize(bad)).parse_program())
        self.assertEqual(ctx.exception.code, "H-04")

    def test_02_lowers_compound_predicate_to_c23(self):
        src = 'spec "S"\nmembrane M { allow band 0..1; }\natom A { b: Slice<u8,1..8>, band: Band<0>, }\nverb v(a: linear A) -> Sealed @band(1) @uses(M) { a |> seal(heat <= 20 && bytes > 0) }'
        c_out = emit_c23(verify_and_lower(Parser(tokenize(src)).parse_program()))
        self.assertIn("if ((state.heat <= 20u) && (state.value > 0u)) { state.sealed = true; }", c_out)

if __name__ == "__main__":
    unittest.main()
