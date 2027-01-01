import subprocess
import sys
import unittest


class TestRedTeamCli(unittest.TestCase):
    def test_redteam_flag_and_subcommand(self):
        for arg in ("--redteam", "redteam"):
            proc = subprocess.run(
                [sys.executable, "cqurc.py", arg],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("6/6 adversarial attacks deterministically defeated.", proc.stdout)


if __name__ == "__main__":
    unittest.main()
