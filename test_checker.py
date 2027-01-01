import unittest
from bandpass_checker import InvariantError, verify_and_lower
from lexer import tokenize
from parser import Parser

BASE_HEADER = """
spec "C-qUR.Hopper.Core.v1"

membrane SafeRead {
    allow band 0..1;
    deny band 2..3;
}

atom Chunk {
    bytes: Slice<u8, 1..4096>,
    band: Band<0>,
}

effect DiskRead @band(0) @refractory(1) {
    op read() -> Str;
}

effect NetWrite @band(3) @refractory(1) {
    op post() -> Ack;
}
"""

def compile_src(body: str):
    return verify_and_lower(Parser(tokenize(BASE_HEADER + body)).parse_program())

class TestHopperInvariants(unittest.TestCase):
    def test_01_valid_program_lowers_to_deterministic_ir(self):
        ir1 = compile_src("""
        verb audit(c: linear Chunk) -> Sealed @band(1) @uses(SafeRead, DiskRead) {
            c |> observe(check_len) |> perform DiskRead.read() |> seal(heat <= 95)
        }
        """)
        ir2 = compile_src("""
        verb audit(c: linear Chunk) -> Sealed @band(1) @uses(SafeRead, DiskRead) {
            c |> observe(check_len) |> perform DiskRead.read() |> seal(heat <= 95)
        }
        """)
        self.assertEqual(ir1["ir_sha256"], ir2["ir_sha256"])
        self.assertEqual(len(ir1["ir_sha256"]), 64)

    def test_02_H01_blocks_band_escalation(self):
        with self.assertRaises(InvariantError) as ctx:
            compile_src("""
            verb bad(c: linear Chunk) -> Sealed @band(1) @uses(SafeRead, NetWrite) {
                c |> perform NetWrite.post() |> seal(heat <= 95)
            }
            """)
        self.assertEqual(ctx.exception.code, "H-01")

    def test_03_H02_blocks_membrane_denied_band(self):
        with self.assertRaises(InvariantError) as ctx:
            compile_src("""
            verb bad(c: linear Chunk) -> Sealed @band(3) @uses(SafeRead, NetWrite) {
                c |> perform NetWrite.post() |> seal(heat <= 95)
            }
            """)
        self.assertEqual(ctx.exception.code, "H-02")

    def test_04_H03_blocks_refractory_overflow(self):
        with self.assertRaises(InvariantError) as ctx:
            compile_src("""
            verb bad(c: linear Chunk) -> Sealed @band(1) @uses(SafeRead, DiskRead) {
                c |> perform DiskRead.read() |> perform DiskRead.read() |> seal(heat <= 95)
            }
            """)
        self.assertEqual(ctx.exception.code, "H-03")

    def test_05_H04_blocks_unsealed_boundary(self):
        with self.assertRaises(InvariantError) as ctx:
            compile_src("""
            verb bad(c: linear Chunk) -> Raw @band(1) @uses(SafeRead, DiskRead) {
                c |> perform DiskRead.read()
            }
            """)
        self.assertEqual(ctx.exception.code, "H-04")

    def test_06_H05_blocks_unconsumed_linear_atom(self):
        with self.assertRaises(InvariantError) as ctx:
            compile_src("""
            verb bad(c: linear Chunk) -> Sealed @band(1) @uses(SafeRead, DiskRead) {
                other |> perform DiskRead.read() |> seal(heat <= 95)
            }
            """)
        self.assertEqual(ctx.exception.code, "H-05")

if __name__ == "__main__":
    unittest.main()
