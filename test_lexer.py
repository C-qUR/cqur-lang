import unittest
from lexer import LexerError, tokenize

SAMPLE = """
spec "C-qUR.Hopper.Core.v1"

membrane FileAudit {
    allow band 0..1;
    deny band 2..3;
}

atom SourceChunk {
    bytes: Slice<u8, 1..4096>,
    band: Band<0>,
}

effect FileRead @band(0) @refractory(3) {
    op read_text(path: Path) -> Result<Str, BoundaryErr>;
}

verb inspect(chunk: linear SourceChunk) -> Sealed<u32> @band(1) @uses(FileAudit, FileRead) {
    chunk |> observe(check_bounds) |> seal(heat <= 95)
}
"""

class TestHopperLexer(unittest.TestCase):
    def test_01_tokenizes_all_core_primitives(self):
        toks = tokenize(SAMPLE)
        kws = [t.value for t in toks if t.kind == "KW"]
        for expected in ("spec", "membrane", "atom", "effect", "verb", "linear", "observe", "seal"):
            self.assertIn(expected, kws)
        pipes = [t for t in toks if t.kind == "PIPE"]
        self.assertEqual(len(pipes), 2)
        self.assertEqual(toks[-1].kind, "EOF")

    def test_02_rejects_unterminated_string_with_span(self):
        with self.assertRaises(LexerError) as ctx:
            tokenize('spec "unterminated\n')
        self.assertIn("line 1:6", str(ctx.exception))

if __name__ == "__main__":
    unittest.main()
