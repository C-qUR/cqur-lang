import subprocess
import sys
import unittest
from verify import run_self_test

class TestSelfVerify(unittest.TestCase):
    def test_run_self_test_passes(self):
        rc = run_self_test(verbose=False)
        self.assertEqual(rc, 0)

    def test_cli_self_test_flag(self):
        proc = subprocess.run(
            [sys.executable, "cqurc.py", "--self-test"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("5/5 deterministic invariants passed", proc.stdout)

    def test_cli_verify_keyword(self):
        proc = subprocess.run(
            [sys.executable, "cqurc.py", "verify"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("5/5 deterministic invariants passed", proc.stdout)

if __name__ == "__main__":
    unittest.main()