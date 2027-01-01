import subprocess, sys, tempfile, unittest
from pathlib import Path

class TestGovernanceExamples(unittest.TestCase):
    def test_01_all_examples_compile_across_c23_mcp_and_blood(self):
        examples = sorted(Path("examples").glob("*.hopper"))
        self.assertEqual(len(examples), 3)
        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            for ex in examples:
                subprocess.run([sys.executable, "hopperc.py", str(ex), "--emit-c", str(tdp / f"{ex.stem}.c")], check=True, stdout=subprocess.DEVNULL)
                subprocess.run([sys.executable, "hopperc.py", str(ex), "--emit-mcp", str(tdp / f"{ex.stem}.py")], check=True, stdout=subprocess.DEVNULL)
                subprocess.run([sys.executable, "hopperc.py", str(ex), "--emit-blood", str(tdp / f"{ex.stem}.blood")], check=True, stdout=subprocess.DEVNULL)

if __name__ == "__main__":
    unittest.main()
