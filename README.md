[![PyPI](https://img.shields.io/pypi/v/cqur-lang)](https://pypi.org/project/cqur-lang/) [![Verify](https://github.com/C-qUR/cqur-lang/actions/workflows/verify.yml/badge.svg)](https://github.com/C-qUR/cqur-lang/actions/workflows/verify.yml)

# C-qUR Language (`cqur-lang` v1.2.1)

**Compiled declarative policy DSL (`C-qUR-IR.v0.1` lineage) and deterministic user-space (Ring 3) stdio/SHM MCP reference monitor for AI agents.**

`cqurc` compiles declarative `.cqur` security policies into a verified intermediate representation (`C-qUR-IR.v0.1`), enforcing static safety invariants (`H-01`-`H-05`) via object-capability membranes and linear types before an AI agent invokes a tool--and logs tamper-evident `SHA-256` cryptographic receipts for every decision.

> **Scope & Ring 3 Mediation Notice (`v1.2.1`):** `cqur-lang` is a **policy DSL and deterministic Ring 3 stdio/SHM reference monitor**, not a general-purpose programming language, OS kernel module, or neural alignment model. Non-bypassability holds only when the AI host routes tool invocations exclusively through `cqurc --guard-mcp`. Child MCP processes remain bound to OS Job Objects / process groups but run with ambient user privileges unless externally sandboxed.

---

## 30-Second Quickstart

Install the standalone wheel or source distribution:

```bash
pip install cqur-lang
```

Zero runtime dependencies. Works on Windows, macOS, and Linux -- **no C compiler required** (a C23 compiler is only used for optional sub-microsecond native/SHM acceleration).

Check your system and protect local AI clients (`AnythingLLM`, `Claude Desktop`, `Cursor`, `VS Code`) in one minute:

```bash
cqurc --doctor        # 2-second system check & AI client detection
cqurc --demo          # Live attack-block & Merkle audit demo
cqurc --redteam       # Launch 6 live adversarial attacks against the firewall
cqurc --init          # Create a customizable starter cqur_policy.cqur
cqurc --status        # Inspect detected MCP configs and protection coverage
cqurc --auto-guard    # Back up configs (.bak) and wrap MCP servers with C-qUR policies
cqurc --restore-mcp   # Instant one-command rollback to original configs
```

---

## Verified Performance (`v1.2.1` | `AMD Ryzen 7 9850X3D`, Windows 11, MSVC `/std:clatest /O2`)

Run `python cqurc.py --bench`, `python cqurc.py --preset blender --bench-shm`, or `python cqurc.py --preset mcp --bench-shm` on any Windows 11 workstation (e.g., `AMD Ryzen 7 5800X` / `9850X3D`) to reproduce these tiers (full multi-preset `p50`/`p95`/`p99` tables in [BENCHMARKS.md](BENCHMARKS.md)):

| Tier | Workload | Latency | Throughput |
| :--- | :--- | :--- | :--- |
| **1. Policy Compiler & Verifier** | Full `.cqur` lex, parse, & `H-01`-`H-05` lowering | **254.24 us** / compile | **3,933 compiles/sec** |
| **2. Live MCP Proxy Firewall** | Live JSON-RPC `tools/call` interception (`--guard-mcp`) | **60.45 - 64.60 us** / call (ref: `47.15 us`) | **15,480 - 16,541 calls/sec** |
| **3. Python <-> C23 SHM IPC** | Lock-free 33,152B ring buffer (`--bench-shm`, cap + ref) | **740.7 - 963.7 ns** / op (`p99: 800 - 1,600 ns`) | **1.04M - 1.35M ops/sec** |
| **4. C23 <-> C23 SHM IPC** | Cross-process lock-free ring (`--bench-shm`, cap + ref) | **141.83 - 155.54 ns** mean (`p99: 200 ns`) | **6.43M - 7.05M ops/sec** |
| **5. Native C23 In-Process Floor** | Compiled C23 filesystem membrane check (`--emit-c`) | **225.26 ns** / op (ref: `232.58 ns`) | **4,400,000 ops/sec** |
| **6. Offline Merkle Replay (`E_up`)** | Full chain + state replay + `O(log N)` proof (`cqur-replay`) | **27.38 us** / receipt (`N=1,000`) | **36,523 receipts/sec** |

> **Security-vs-Latency Note:** Pure SHM policy verdicts stay sub-microsecond (`141.83 - 155.54 ns` C23<->C23, `740.7 - 963.7 ns` Python<->C23). Real OS-kernel symlink/junction path resolution (`GetFinalPathNameByHandleA` on Windows NTFS / `open(O_NOFOLLOW)` + `realpath` on POSIX) adds OS handle overhead (`33.35 - 35.31 us` SHM+Path, `~55 - 59 us` standalone `cqur_open_confined`) to eliminate symlink escapes and TOCTOU races.

---

## How It Works

1. **Static Invariant Enforcement (`H-01`-`H-05`):**
   * **`H-01` Bandpass Monotonicity:** Prevents privilege escalation across capability bands (`0..3`).
   * **`H-02` Membrane Containment:** Restricts filesystem and asset paths strictly within declared root jails (`SceneReadJail`, `AssetQueryJail`, `DefaultJail`).
   * **`H-03` Refractory Rate Ceilings:** Enforces hard per-session call caps (`@refractory(N)`) against runaway agent loops.
   * **`H-04` Seal Boundary Crossing:** Any verb holding a `linear` parameter or executing `perform` must cross `seal(...)` with statically validated predicates over `{heat, bytes, band}`.
   * **`H-05` Linear Resource Consumption:** At most one `linear` parameter per verb, entering as pipeline source and terminating on a consuming `seal` or `transform` stage.
2. **Multi-Target Backends:**
   * `--guard-mcp "<cmd>"`: Live stdio JSON-RPC 2.0 firewall that hides unauthorized tools from `tools/list` and blocks out-of-policy `tools/call` requests.
   * `--emit-c <out.c>`: Zero-allocation native C23 code generator.
   * `--emit-shm-c <out.c>` & `--bench-shm`: Lock-free 33,152-byte SPSC shared-memory C23 reference monitor (Win32 CNG + POSIX pure-C23 FIPS 180-4 SHA-256).
   * `--emit-mcp <out.py>`: Standalone Python MCP bridge generator.
   * `--emit-blood <out.blood>`: Algebraic effect handler emitter.
3. **Ascending Merkle-Chained Audit Ledger & Offline Replay (`C-qUR-Merkle.v1`):**
   * `--audit <log.jsonl>` & `--verify-audit <log.jsonl>`: `E_up` Merkle-chained `SHA-256` execution receipts (`ALLOWED`, `SEALED`, `DENIED`, `ROOT_ESCAPE`, `REFRACTORY`) capturing pre-execution capability state.
   * `cqur-replay <log-or-hash>` / `cqurc --replay <log-or-hash>`: Offline deterministic replay verifier with `O(log N)` Merkle inclusion proofs, external root anchoring (`--anchor-out` / `--expect-root`), and compact `E_up` context-packet folding (`--fold`).
   * **v1.2.1 Highlights:**
     * **K=4 Non-Bleeding Multi-Lane SHM Matrix (`multilane_shm.py`, `cqur_multilane_shm.h`):** 4 disjoint SPSC lanes (`Explore`, `Verify`, `Compact`, `Actuate`) mediated by `CqurGateFulcrum` with forward-only DAG enforcement, H-05 linear double-spend prevention, and sibling taint isolation.
     * **Concurrent-Safe Atomic State Persistence (`mcp_proxy.py`):** Per-canonical-path locking, unique `<pid>.<tid>.<seq>` temp files, jittered `os.replace` retry on Windows `PermissionError`, and fail-closed lock timeout (0 errors across 8-thread / 200-write race stress).
     * **Verification Coverage:** `113/113` unit tests (`-W error::ResourceWarning`), `81/81` files `PREFLIGHT_SEALED`, and `9/9` adversarial stress gauntlets.
   * **v1.1.0 Model Upgrades (Safe & Capable for Everyone):**
     * **Monotonic `E_down` Attenuation (`--attenuate`):** Mint strictly narrower child agent policies (`--max-band`, `--sub-root`, `--max-refractory`, `--allow-tools`); any widening attempt fails closed.
     * **Automatic Taint-Triggered Band Latch:** Reading untrusted tool output containing prompt-injection signatures automatically latches the session to read-only band `0` until a human reviews.
     * **Structured Capability Witnesses:** Every firewall denial includes `error.data.cqur_witness` with exact `allowed_tools`, `allowed_roots`, `remaining_refractory`, and a plain-English recovery `hint` so smaller local models and humans recover immediately.
     * **Zero-Omission Disclosures (`--strict`, `--preflight`):** Unified `policy_core.py` resolves every backend identically and surfaces `D-01..D-04` omissions (missing root jail, unused guards, omitted `--audit`/`--state`, unprotected sibling MCP apps, version/manifest drift).

---

## Built-In Zero-File Presets

* `cqurc --preset blender --check` (`examples/blender_guard.cqur`)
* `cqurc --preset fs --check` (`examples/fs_guard.cqur`)
* `cqurc --preset git --check` (`examples/git_audit.cqur`)
* `cqurc --preset mcp --check` (`examples/mcp_pipeline.cqur`)
* `cqurc --preset safe-default --check`

---

## Documentation, Whitepaper & Formal Specification

* [WHITEPAPER.md](WHITEPAPER.md) -- **Bounded Latent Autonomy** (Whitepaper v1.2, architecture, SHM ABI, Merkle ledger, empirical `p99` tables, security boundaries, worked trace).
* [SPEC.md](SPEC.md) -- Formal EBNF grammar, `H-00`..`H-05` invariant axioms, `C-qUR-IR.v0.1` schema, SHM binary ABI, and `C-qUR-Merkle.v1` ledger spec.
* [BENCHMARKS.md](BENCHMARKS.md) -- Multi-preset `p50`/`p95`/`p99` benchmarks, hostile SHM fuzzing matrix, and self-hosted closed-loop velocity scorecard.
* [CITATION.cff](CITATION.cff) -- Academic/technical citation metadata (`cqur-lang` v1.2.1).
* Native self-hosting clean-room gate: `cqurc --sterilize` and `cqurc --install-hooks` (`examples/repo_sanitize.cqur`).

## License

MIT License -- Copyright (c) 2027 C-qUR.

## C-qUR Enterprise (Commercial Control Plane)

`cqur-lang` is free and open-source for single-node developer and local AI governance. For organizations deploying C-qUR across engineering fleets and regulated environments, **C-qUR Enterprise** provides a commercial centralized control plane:

- **Signed Fleet Policy Bundles (`--bundle` / `--bundle-key`):** Distribute `HMAC-SHA256` signed, TTL-bounded policy bundles (`C-qUR-Enterprise-Bundle.v1`) so endpoints cannot tamper with or downgrade local guardrails.
- **Time-Bounded Break-Glass Elevation:** Issue ticket-attributed, expiring emergency capability tokens (`INC-*`) without disabling baseline invariants.
- **Central Fleet Compliance Console (`--telemetry-url` / `--endpoint-id`):** Aggregate real-time `ALLOWED` and `BLOCKED` cryptographic receipts into a persistent SQLite console with instant search, verdict filtering, and one-click CSV reports for SOC 2 / ISO / HIPAA audits.

**Commercial Licensing & Enterprise Evaluation:** Open a GitHub Discussion or Issue at https://github.com/C-qUR/cqur-lang/issues to request an enterprise evaluation license.


