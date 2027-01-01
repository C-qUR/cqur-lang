import shutil, subprocess, sys, tempfile, unittest
from pathlib import Path

class TestGovernanceExamples(unittest.TestCase):
    def test_01_all_examples_compile_across_c23_mcp_and_blood(self):
        examples = sorted(Path("examples").glob("*.hopper"))
        self.assertEqual(len(examples), 3)
        cc = shutil.which("cl") or shutil.which("clang") or shutil.which("gcc")
        with tempfile.TemporaryDirectory(dir=".") as td:
            tdp = Path(td)
            good_in = tdp / "valid_input.txt"
            good_in.write_bytes(b"verified hopper intake payload")
            for ex in examples:
                c_out = tdp / f"{ex.stem}.c"
                subprocess.run([sys.executable, "hopperc.py", str(ex), "--emit-c", str(c_out)], check=True, stdout=subprocess.DEVNULL)
                subprocess.run([sys.executable, "hopperc.py", str(ex), "--emit-mcp", str(tdp / f"{ex.stem}.py")], check=True, stdout=subprocess.DEVNULL)
                subprocess.run([sys.executable, "hopperc.py", str(ex), "--emit-blood", str(tdp / f"{ex.stem}.blood")], check=True, stdout=subprocess.DEVNULL)
                if cc:
                    exe = tdp / f"{ex.stem}.exe"
                    if cc.lower().endswith("cl.exe"):
                        subprocess.run([cc, "/nologo", "/std:c11", f"/Fo:{tdp}\\{ex.stem}.obj", f"/Fe:{exe}", str(c_out), "bcrypt.lib"], check=True, stdout=subprocess.DEVNULL)
                    else:
                        subprocess.run([cc, "-std=c2x", "-O2", str(c_out), "-lbcrypt", "-o", str(exe)], check=True)
                    ok_run = subprocess.run([str(exe), str(good_in)], capture_output=True, text=True, check=True)
                    self.assertIn("SEALED", ok_run.stdout)
                    bad_run = subprocess.run([str(exe), r"C:\Windows\System32\drivers\etc\hosts"], capture_output=True, text=True)
                    self.assertNotEqual(bad_run.returncode, 0)

if __name__ == "__main__":
    unittest.main()
