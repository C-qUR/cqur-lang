# Hopper Language (`hopperc` v0.4)

Hopper (`.hopper`) is a capability-bounded, linear-ownership governance language and multi-target compiler that compiles declarative agent pipelines into:

1. **Native C23 (`--emit-c`)** with `_Static_assert` structural invariants, `_fullpath` `Membrane` `root` containment, and hardware `BCrypt` `SHA-256` `intake` boundary gates.
2. **Governed MCP JSON-RPC 2.0 Bridges (`--emit-mcp`)** with runtime `@band` metadata, `IR-SHA256` provenance stamps, and `@refractory` call-budget enforcement.
3. **Blood Algebraic-Effect Modules (`--emit-blood`)** with `linear struct` atoms, typed effect rows (`/ {Effect}`), `perform` operations, and `assert(...)` seal boundaries.

## Quickstart

```powershell
python hopperc.py hello.hopper --check
python hopperc.py hello.hopper --explain
python hopperc.py hello.hopper --ir
python hopperc.py hello.hopper --emit-c out.c
python hopperc.py hello.hopper --emit-mcp bridge.py
python hopperc.py hello.hopper --emit-blood out.blood
python -m unittest discover -p "test_*.py"
```

## Static Governance Invariants (`H-01` .. `H-05`)

- **`H-01` Bandpass Monotonicity:** Verbs at `@band(N)` cannot invoke higher-band effects or sub-verbs (`callee.band <= caller.band`).
- **`H-02` Membrane & Capability Containment:** Every `effect`, `verb`, and `intake` must declare `@uses(...)` matching an explicit `Membrane` (`allow band`, `deny band`, `root "..."`), unique top-level symbol names, valid numeric type bounds, and exact `effect` operation arity and argument scope.
- **`H-03` Refractory & Loop Bounds:** External effect invocations cannot exceed `@refractory(N)` per pipeline, and recursive verb cycles are forbidden at compile time.
- **`H-04` Boundary Sealing:** Pipelines consuming `linear` atoms or performing external effects must terminate with `seal(predicate)` compiled into native boolean guards (`heat`, `bytes`, `band` with `<=`, `<`, `>=`, `>`, `==`, `!=`, `&&`, `||`).
- **`H-05` Linear Single-Ownership:** Every `linear` parameter must enter as the pipeline source and reach a consuming `seal(...)` or `transform` stage without dangling borrows.

## Repository Hygiene & Verification

All tracked files are strictly 7-bit ASCII (`<= 0x7F`), normalized to Unix `LF` (`\n`), and cryptographically pinned in `SHA256SUMS.txt` (verified automatically by `test_sterilize.py` and `.github/workflows/verify.yml`).
