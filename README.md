# Hopper Language (`hopperc` v0.4.0)

Hopper (`.hopper`) is a capability-bounded, linear-ownership governance language, multi-target compiler, and runtime runner that compiles declarative agent pipelines into:

1. **Native C23 (`--emit-c`)** with `_Static_assert` structural invariants, `_fullpath` `Membrane` `root` containment, and hardware `BCrypt` `SHA-256` `intake` boundary gates.
2. **Governed MCP JSON-RPC 2.0 Bridges (`--emit-mcp`)** with runtime `@band` metadata, `IR-SHA256` provenance stamps, cross-process `@refractory` ceilings, and hash-chained JSONL audit logs.
3. **Blood Algebraic-Effect Modules (`--emit-blood`)** with `linear struct` atoms, typed effect rows (`/ {Effect}`), `perform` operations, and `assert(...)` seal boundaries.
4. **Direct Governed Execution (`--run` + `--audit`)** enforcing `Membrane` `root` containment, `SHA-256` intake verification, compound `seal(...)` evaluation, and tamper-evident JSONL receipts.

## Quickstart

```powershell
python hopperc.py hello.hopper --check
python hopperc.py hello.hopper --explain
python hopperc.py hello.hopper --ir
python hopperc.py hello.hopper --emit-c out.c
python hopperc.py hello.hopper --emit-mcp bridge.py
python hopperc.py hello.hopper --emit-blood out.blood
python hopperc.py examples/fs_guard.hopper --run hello.hopper --audit audit.jsonl
python -m unittest discover -p "test_*.py"
```

## Standard Governance Pack (`examples/`)

- `examples/fs_guard.hopper`: Band-0 sandboxed file reader enforcing `root` containment and `seal(bytes > 0 && heat <= 60)`.
- `examples/git_audit.hopper`: Refractory-bounded (`@refractory(2)`) MCP git inspection pipeline.
- `examples/mcp_pipeline.hopper`: Multi-verb composed pipeline combining Band-0 normalization with Band-1 MCP indexing.
- `examples/blender_guard.hopper`: Band-0/1 Blender MCP governance blocking Band-2/3 code execution and cloud billing.

## Static Governance Invariants (`H-01` .. `H-05`)

- **`H-01` Bandpass Monotonicity:** Verbs at `@band(N)` cannot invoke higher-band effects or sub-verbs (`callee.band <= caller.band`).
- **`H-02` Membrane & Capability Containment:** Every `effect`, `verb`, and `intake` must declare `@uses(...)` matching an explicit `Membrane` (`allow band`, `deny band`, `root "..."`), unique top-level symbol names, valid numeric type bounds, and exact `effect` operation arity and argument scope.
- **`H-03` Refractory & Loop Bounds:** External effect invocations cannot exceed `@refractory(N)` per pipeline, and recursive verb cycles are forbidden at compile time.
- **`H-04` Boundary Sealing:** Pipelines consuming `linear` atoms or performing external effects must terminate with `seal(predicate)` compiled into native boolean guards (`heat`, `bytes`, `band` with `<=`, `<`, `>=`, `>`, `==`, `!=`, `&&`, `||`).
- **`H-05` Linear Single-Ownership:** Every `linear` parameter must enter as the pipeline source and reach a consuming `seal(...)` or `transform` stage without dangling borrows.

## Repository Hygiene & Verification

All 32 tracked files are strictly 7-bit ASCII (`<= 0x7F`), normalized to Unix `LF` (`\n`), and cryptographically pinned in `SHA256SUMS.txt` (verified automatically by `test_sterilize.py` and `.github/workflows/verify.yml`).
