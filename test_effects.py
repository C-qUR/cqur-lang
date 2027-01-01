import unittest
from bandpass_checker import InvariantError, verify_and_lower
from c23_emitter import emit_c23
from lexer import tokenize
from parser import Parser

class TestEffectArguments(unittest.TestCase):
    def test_01_rejects_arity_mismatch_and_unbound_arg(self):
        base = 'spec "E"\nmembrane M { allow band 0..1; }\natom A { b: Slice<u8,1..8>, band: Band<0>, }\neffect Audit @band(1) @refractory(1) { op record(tag: Str, code: u32) -> u32; }\n'
        bad_arity = base + 'verb v(a: linear A) -> Sealed @band(1) @uses(M, Audit) { a |> perform Audit.record("only_one") |> seal(bytes > 0) }'
        with self.assertRaises(InvariantError) as c1:
            verify_and_lower(Parser(tokenize(bad_arity)).parse_program())
        self.assertEqual(c1.exception.code, "H-02")

        bad_arg = base + 'verb v(a: linear A) -> Sealed @band(1) @uses(M, Audit) { a |> perform Audit.record(missing_var, 7) |> seal(bytes > 0) }'
        with self.assertRaises(InvariantError) as c2:
            verify_and_lower(Parser(tokenize(bad_arg)).parse_program())
        self.assertEqual(c2.exception.code, "H-02")

    def test_02_emits_typed_c23_effect_signature_and_call(self):
        ok = 'spec "E"\nmembrane M { allow band 0..1; }\natom A { b: Slice<u8,1..8>, band: Band<0>, }\neffect Audit @band(1) @refractory(1) { op record(tag: Str, code: u32) -> u32; }\nverb v(a: linear A) -> Sealed @band(1) @uses(M, Audit) { a |> perform Audit.record("boot", 42) |> seal(bytes > 0) }'
        c_out = emit_c23(verify_and_lower(Parser(tokenize(ok)).parse_program()))
        self.assertIn("hopper_eff_Audit_record(const char* tag, uint32_t code)", c_out)
        self.assertIn('hopper_eff_Audit_record("boot", 42)', c_out)

if __name__ == "__main__":
    unittest.main()
