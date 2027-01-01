# C-qUR Language (`cqurc` v0.6.0)

C-qUR (`.cqur`) is a capability-bounded, linear-ownership governance language, multi-target compiler, and live MCP proxy firewall created by C-qUR (inspired by Grace Hopper's compiler-first philosophy). It compiles declarative AI and MCP agent policies into:

1. **Live MCP Proxy Firewall (`--guard-mcp`)**: Sits directly between AI clients and stdio MCP servers, filtering `tools/list`, blocking unauthorized tools and `Membrane` path escapes, enforcing `@refractory(N)` ceilings, and writing hash-chained JSONL audit logs.
2. **Native C23 (`--emit-c`)**: Standalone C23 with `_Static_assert`, `_fullpath` membrane root containment, and hardware `BCrypt` `SHA-256` intake verification.
3. **Governed MCP JSON-RPC 2.0 Bridges (`--emit-mcp`)**: Cross-process refractory-enforced MCP clients with hash-chained JSONL audit logs.
4. **Blood Algebraic-Effect Modules (`--emit-blood`)**: Linear structs, typed effect rows, and compile-time `assert(...)` seal boundaries.
5. **Direct CLI Governance Runner (`--run`)**: Executes `.cqur` specs directly on files and live MCP servers (`--mcp-cmd`, `--state`, `--audit`, `--verify-audit`).

## Quickstart

```bash
cqurc hello.cqur --check
cqurc hello.cqur --explain
cqurc hello.cqur --emit-c out.c
cqurc hello.cqur --emit-mcp bridge.py
cqurc hello.cqur --emit-blood out.blood
cqurc examples/blender_guard.cqur --guard-mcp "python blender_mcp.py" --state state.json --audit audit.jsonl
cqurc examples/fs_guard.cqur --run hello.cqur --audit audit.jsonl
cqurc --verify-audit audit.jsonl
```

*(Note: `hopperc` and `hopperc.py` remain available as backwards-compatible CLI shims.)*

## Examples (`examples/`)

- `examples/fs_guard.cqur`: Band-0 sandboxed file reader enforcing `root` containment and `seal(bytes > 0 && heat <= 60)`.
- `examples/git_audit.cqur`: Refractory-bounded (`@refractory(2)`) MCP git inspection pipeline.
- `examples/mcp_pipeline.cqur`: Multi-verb composed pipeline combining Band-0 normalization with Band-1 MCP indexing.
- `examples/blender_guard.cqur`: Band-0/1 Blender MCP governance blocking Band-2/3 code execution and cloud billing.
