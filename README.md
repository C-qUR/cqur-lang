[![PyPI](https://shields.io)](https://pypi.org) [![Verify](https://github.com)](https://github.com)

# C-qUR Language (`cqur-lang` v0.9.3)

**Deterministic, capability-bounded governance compiler and sub-50-microsecond MCP proxy firewall for AI agents.**

`cqurc` compiles declarative `.cqur` security policies into a verified intermediate representation (`C-qUR-IR`), enforcing static safety invariants (`H-01`-`H-05`) before an AI agent ever sees or invokes a tool--and logs tamper-evident `SHA-256` cryptographic receipts for every decision.

---

## 30-Second Quickstart

Install the standalone wheel or source distribution:

```bash
pip install cqur-lang
```

Inspect and protect your local AI clients (`AnythingLLM`, `Claude Desktop`, `Cursor`, `VS Code`) in one command:

```bash
cqurc --redteam   # Launch 6 live adversarial attacks against the firewall
cqurc --demo          # Live 3-second attack-block & audit simulation
cqurc --status        # Inspect detected MCP configs and protection coverage
cqurc --auto-guard    # Back up configs (.bak) and wrap MCP servers with C-qUR policies
cqurc --restore-mcp   # Instant one-command rollback to original configs
```

---

## Verified 3-Tier Performance (`AMD Ryzen 7 9850X3D`)

Run `cqurc --bench` on any machine to reproduce all three execution tiers:

| Tier | Workload | Latency | Throughput |
| :--- | :--- | :--- | :--- |
| **1. Policy Compiler & Verifier** | Full `.cqur` lex, parse, & `H-01`-`H-05` lowering | **265.39 us** / compile | **3,768 compiles/sec** |
| **2. Live MCP Proxy Firewall** | Live JSON-RPC `tools/call` interception (`--guard-mcp`) | **47.15 us** / call | **21,210 calls/sec** |
| **3. Native C23 Binary (`/O2`)** | Compiled C23 filesystem membrane check (`--emit-c`) | **232.58 ns** / op | **4,300,000 ops/sec** |

---

## How It Works

1. **Static Invariant Enforcement (`H-01`-`H-05`):**
   * **`H-01` Bandpass Monotonicity:** Prevents privilege escalation across capability bands (`0..3`).
   * **`H-02` Membrane Containment:** Restricts filesystem and asset paths strictly within declared root jails (`SceneReadJail`, `AssetQueryJail`, `DefaultJail`).
   * **`H-03` Refractory Rate Ceilings:** Enforces hard per-session call caps (`@refractory(N)`) against runaway agent loops.
   * **`H-04` Linear Consumption Seals:** Guarantees single-use packet consumption (`Seal`) with zero double-spend or replay.
   * **`H-05` Deterministic IR Hashing:** Binds every compiled policy to a canonical `IR-SHA256` fingerprint.
2. **Multi-Target Backends:**
   * `--guard-mcp "<cmd>"`: Live stdio JSON-RPC 2.0 firewall that hides unauthorized tools from `tools/list` and blocks out-of-policy `tools/call` requests.
   * `--emit-c <out.c>`: Zero-allocation native C23 code generator.
   * `--emit-mcp <out.py>`: Standalone Python MCP bridge generator.
   * `--emit-blood <out.blood>`: Algebraic effect handler emitter.
3. **Tamper-Evident Audit Chain:**
   * `--audit <log.jsonl>` & `--verify-audit <log.jsonl>`: Hash-chained `SHA-256` execution receipts (`SEALED`, `DENIED`, `ROOT_ESCAPE`, `REFRACTORY`).

---

## Built-In Zero-File Presets

* `cqurc --preset blender --check` (`examples/blender_guard.cqur`)
* `cqurc --preset fs --check` (`examples/fs_guard.cqur`)
* `cqurc --preset git --check` (`examples/git_audit.cqur`)
* `cqurc --preset mcp --check` (`examples/mcp_pipeline.cqur`)
* `cqurc --preset safe-default --check`

---

## Formal Specification

See [SPEC.md](SPEC.md) for the formal EBNF grammar, H-01--H-05 invariant axioms, and SHA-256 receipt chain formula (cqurc --preset blender --ir).

## License

MIT License -- Copyright (c) 2027 C-qUR.

## C-qUR Enterprise (Commercial Control Plane)

`cqur-lang` is free and open-source for single-node developer and local AI governance. For organizations deploying C-qUR across engineering fleets and regulated environments, **C-qUR Enterprise** provides a commercial centralized control plane:

- **Signed Fleet Policy Bundles (`--bundle` / `--bundle-key`):** Distribute `HMAC-SHA256` signed, TTL-bounded policy bundles (`C-qUR-Enterprise-Bundle.v1`) so endpoints cannot tamper with or downgrade local guardrails.
- **Time-Bounded Break-Glass Elevation:** Issue ticket-attributed, expiring emergency capability tokens (`INC-*`) without disabling baseline invariants.
- **Central Fleet Compliance Console (`--telemetry-url` / `--endpoint-id`):** Aggregate real-time `ALLOWED` and `BLOCKED` cryptographic receipts into a persistent SQLite console with instant search, verdict filtering, and one-click CSV reports for SOC 2 / ISO / HIPAA audits.

**Commercial Licensing & Enterprise Evaluation:** Contact **caleb@cqur.io** (or open a GitHub Discussion / Issue) to request an enterprise evaluation license.


