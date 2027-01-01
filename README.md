# hopper-lang (v0.1)

A capability-banded, linear-pipeline systems programming language and deterministic compiler (`hopperc`) designed around Hopper Bandpass invariants (`H-01` through `H-05`) and canonical `Hopper-IR` lowering.

## Core Language Primitives
- `spec`: Root specification anchor (`Hop 0`).
- `membrane`: Declarative capability allow/deny rules across `band 0..3` and root path boundaries.
- `atom`: Self-describing data unit bundling memory `Slice` bounds, `Band<0..3>`, and provenance.
- `effect` / `extern`: Typed capability interfaces with compile-time `@band(N)` and `@refractory(N)` bounds.
- `verb`: Linear single-ownership execution pipeline (`|>`) supporting non-consuming `observe(...)` borrows and `seal(...)` boundary validation.

## Compile-Time Invariants (`H-01..H-05`)
- `H-01` **Band Monotonicity**: Effects invoked inside a `@band(k)` verb must satisfy `effect.band <= k`.
- `H-02` **Membrane Allowlist**: Effects must be declared in `@uses(...)` and permitted by an attached `membrane`.
- `H-03` **Refractory Loop Bound**: Effect invocations per execution path cannot exceed `@refractory(N)`.
- `H-04` **Seal Boundary Crossing**: Linear atoms and external effects must pass through `seal(...)` before returning.
- `H-05` **Linear Consumption Discipline**: Linear parameters must enter the pipeline and terminate at a consuming stage.

## Quickstart
```powershell
python -m unittest discover -p test_*.py
python hopperc.py hello.hopper --explain
python hopperc.py hello.hopper --emit-c hello.c
```
