---
trigger: always_on
description: Evidence-first workflow, token-saving output limits, and C-qUR repository invariants.
---

# C-qUR Token-Saver & Evidence-First Rules

1. **Evidence-First**: Never speculate before reading exact tracebacks or line numbers.
2. **Token-Saver**: Keep responses under 200 words; never dump full files when a targeted diff or summary suffices.
3. **Repo Invariants**:
   - Strict 7-bit ASCII (`<= 0x7F`) across `.py`, `.cqur`, `.md`, and `SHA256SUMS.txt`.
   - Strict LF (`\n`) line endings in `SHA256SUMS.txt` and tracked files.
   - Lowercase `dict` / `list` annotations in `cqurc.py`.
   - Single canonical test command: `python -W error::ResourceWarning -m unittest discover -s . -p "test_*.py"`.
