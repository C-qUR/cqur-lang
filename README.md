# hopper-lang (v0.3)

A capability-banded, linear-pipeline systems programming language and deterministic compiler (`hopperc`) enforcing Hopper Bandpass invariants (`H-01` through `H-05`), `Membrane` root path containment, and native `SHA-256` `intake` boundary gates.

## Core Language Primitives
- `spec`: Root specification anchor (`Hop 0`).
- `membrane`: Declarative capability allow/deny rules across `band 0..3` and canonical `root` path boundaries.
- `atom`: Self-describing data unit bundling memory `Slice` bounds, `Band<0..3>`, and `SHA-256` provenance.
- `intake`: Boundary constructor ingesting CLI/file inputs within `Membrane` `root` and `Slice` bounds.
- `effect` / `extern`: Typed capability interfaces with compile-time `@band(N)` and `@refractory(N)` bounds.
- `verb`: Linear single-ownership execution pipeline (`|>`) supporting `observe(...)` borrows and `seal(...)` boundary validation.

## Quickstart
```powershell
python -m unittest discover -p test_*.py
python hopperc.py hello.hopper --explain
python hopperc.py hello.hopper --emit-c hello.c
```
