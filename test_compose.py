import unittest
from bandpass_checker import InvariantError, verify_and_lower
from c23_emitter import emit_c23
from lexer import tokenize
from parser import Parser

class TestVerbComposition(unittest.TestCase):
    def test_01_blocks_cross_verb_band_escalation(self):
        bad = """
        spec "Escalation"
        membrane M { allow band 0..2; }
        atom A { b: Slice<u8,1..16>, band: Band<0>, }
        verb high(a: linear A) -> Sealed @band(2) @uses(M) { a |> seal(bytes > 0) }
        verb low(a: linear A) -> Sealed @band(1) @uses(M) { a |> high |> seal(bytes > 0) }
        """
        with self.assertRaises(InvariantError) as ctx:
            verify_and_lower(Parser(tokenize(bad)).parse_program())
        self.assertEqual(ctx.exception.code, "H-01")

    def test_02_emits_real_c23_subverb_call(self):
        ok = """
        spec "Compose"
        membrane M { allow band 0..1; }
        atom A { b: Slice<u8,1..16>, band: Band<0>, }
        verb norm(a: linear A) -> Sealed @band(0) @uses(M) { a |> seal(bytes > 0) }
        verb run(a: linear A) -> Sealed @band(1) @uses(M) { a |> norm |> seal(heat <= 95) }
        """
        c_out = emit_c23(verify_and_lower(Parser(tokenize(ok)).parse_program()))
        self.assertIn("hopper_sealed_t sub = hopper_verb_norm(a); state.heat = hopper_sat_add_u32(state.heat, sub.heat);", c_out)

if __name__ == "__main__":
    unittest.main()
