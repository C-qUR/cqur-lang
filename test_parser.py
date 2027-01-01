import unittest
from lexer import tokenize
from parser import ParseError, Parser

PROGRAM = """
spec "C-qUR.Hopper.Core.v1"

membrane FileAudit {
    allow band 0..1;
    deny band 2..3;
    root "C:\\Users\\cqhor\\blood-project";
}

atom SourceChunk {
    bytes: Slice<u8, 1..4096>,
    band: Band<0>,
}

extern "mcp:git-hopper" effect GitInspect @band(0) @refractory(3) {
    op git_status(repo: Path) -> Result<Str, BoundaryErr>;
}

verb inspect(chunk: linear SourceChunk) -> Sealed<u32> @band(1) @uses(FileAudit, GitInspect) {
    chunk |> observe(check_bounds) |> perform GitInspect.git_status() |> seal(heat <= 95)
}
"""

class TestHopperParser(unittest.TestCase):
    def test_01_parses_full_hopper_ast(self):
        prog = Parser(tokenize(PROGRAM)).parse_program()
        self.assertEqual(prog.spec_id, "C-qUR.Hopper.Core.v1")
        self.assertEqual(len(prog.membranes), 1)
        self.assertEqual(prog.membranes[0].rules[0].band_max, 1)
        self.assertEqual(prog.atoms[0].fields[0].type_expr, "Slice<u8,1..4096>")
        self.assertEqual(prog.effects[0].extern_target, "mcp:git-hopper")
        self.assertEqual(prog.effects[0].refractory, 3)
        v = prog.verbs[0]
        self.assertEqual(v.params[0], ("chunk", "SourceChunk", True))
        self.assertEqual([s.kind for s in v.stages], ["source", "observe", "perform", "seal"])

    def test_02_missing_spec_header_emits_structured_diagnostic(self):
        with self.assertRaises(ParseError) as ctx:
            Parser(tokenize("atom Bad { x: u32 }")).parse_program()
        self.assertIn("[H-00 PARSE_ERROR]", str(ctx.exception))
        self.assertIn("Hint:", str(ctx.exception))

if __name__ == "__main__":
    unittest.main()
