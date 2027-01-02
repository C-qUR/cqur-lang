# C-qUR Workspace Agent Rules

These rules are always active for this repository.

## Evidence-First
- Never speculate before reading exact `FAIL:` tracebacks, source lines, or command outputs.
- Verify every claim against actual file contents and test output before editing or reporting.

## Token-Saver
- Keep responses concise and under 200 words unless the user explicitly asks for a detailed report.
- Never dump full files when a targeted diff or summary suffices.

## Repo Invariants
- Maintain strict 7-bit ASCII (`<= 0x7F`) across all `.py`, `.cqur`, `.md`, and `SHA256SUMS.txt` files.
- Maintain strict LF (`\n`) line endings in tracked files and `SHA256SUMS.txt`.
- Use lowercase `dict` and `list` type annotations in `cqurc.py`.
- Single canonical test command:
  `python -W error::ResourceWarning -m unittest discover -s . -p "test_*.py"`
- Keep `SHA256SUMS.txt` synchronized with every file in `git ls-files` (excluding `SHA256SUMS.txt` itself).
