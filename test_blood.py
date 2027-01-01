import subprocess, sys, tempfile, unittest
from pathlib import Path

class TestBloodEmitter(unittest.TestCase):
    def test_01_emits_blood_linear_structs_and_effect_rows(self):
        with tempfile.TemporaryDirectory(dir=".") as td:
            out_b = Path(td) / "hello.blood"
            res = subprocess.run([sys.executable, "hopperc.py", "hello.hopper", "--emit-blood", str(out_b)], capture_output=True, text=True, check=True)
            self.assertIn("EMITTED_BLOOD:", res.stdout)
            text = out_b.read_text(encoding="utf-8")
            self.assertIn("linear struct SourceChunk {", text)
            self.assertIn('extern "mcp:git-hopper" effect GitInspect', text)
            self.assertIn("/ {GitInspect}", text)
            self.assertIn("perform GitInspect.git_status();", text)
            self.assertIn("assert(", text)

if __name__ == "__main__":
    unittest.main()
