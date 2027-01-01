# C-qUR Language (`cqurc` v0.7.0)

C-qUR (`.cqur`) is a plug-and-play AI & MCP security governance compiler and live proxy firewall created by C-qUR (inspired by Grace Hopper's compiler-first philosophy).

## Plug-and-Play Quickstart (Zero `.cqur` Scripting Required)

```bash
# 1. Install globally (or add repo folder to PATH)
pip install -e .

# 2. One-command auto-wrap for Claude Desktop, Cursor, or VS Code MCP configs
cqurc --auto-guard

# 3. Run a built-in preset directly over any stdio MCP server
cqurc --preset blender --guard-mcp "python blender_mcp.py" --audit audit.jsonl

# 4. Verify tamper-evident SHA-256 audit logs or restore original MCP configs anytime
cqurc --verify-audit audit.jsonl
cqurc --restore-mcp
```

## Custom Policy Compiler & Multi-Target Backends

```bash
cqurc hello.cqur --check
cqurc hello.cqur --explain
cqurc hello.cqur --emit-c out.c
cqurc hello.cqur --emit-mcp bridge.py
cqurc hello.cqur --emit-blood out.blood
cqurc examples/fs_guard.cqur --run hello.cqur --audit audit.jsonl
```

*(Note: `hopperc` and `hopperc.py` remain available as backwards-compatible CLI shims.)*
