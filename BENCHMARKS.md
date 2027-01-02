# C-qUR (`cqur-lang`) Verified Benchmarks & Track A/B/C Checkpoints

> **v1.2.1 Live Checkpoint (`a5f1640`):** `cqurc --preset blender --bench-shm` measured `64.60 us` stdio baseline (`15,480 ops/sec`), **`740.7 ns`** Py<->C23 SHM IPC (`p99=800 ns`, `1.35M ops/sec`, `87.2x`), **`141.83 ns`** C23<->C23 SHM IPC (`p99=200 ns`, `7.05M ops/sec`, `455.5x`), and **`35.31 us` / `33.35 us`** SHM+NTFS Path (`1.8x - 1.9x`). Verified with `113/113` unit tests (`-W error::ResourceWarning`), `81/81` `PREFLIGHT_SEALED`, and `9/9` adversarial stress gauntlets.

All measurements below were captured at commit lineage through `02715b3` on `AMD Ryzen 7 9850X3D` (8C/16T), Windows 11 (`10.0.26300`), Python `3.12.10`, MSVC `19.44.35230` (`/std:clatest /O2`). They are reproducible locally on any Windows 11 workstation (such as `AMD Ryzen 7 5800X` or `9850X3D`) via `python cqurc.py --bench`, `python cqurc.py --preset blender --bench-shm`, `python cqurc.py --preset mcp --bench-shm`, and `merkle_ledger.benchmark_merkle_ledger()`. Strict 7-bit ASCII, zero hardcoded user paths.

---

## 1. Baseline 3-Tier Performance (`cqurc --bench`, `preset:blender`)

| Tier | Workload | Measured Latency | Throughput |
| :--- | :--- | :--- | :--- |
| **1. Compiler & Static Verifier** | 1,000 full `.cqur` lex, parse, & `H-01`..`H-05` lowering | **254.24 us** / compile | **3,933 compiles/sec** |
| **2. Live MCP Stdio Proxy** | 1,000 JSON-RPC `tools/call` calls (`--guard-mcp`) | **62.35 - 66.56 us** / call (ref baseline: `47.15 us`) | **15,024 - 16,038 calls/sec** |
| **3. Native C23 Binary (`/O2`)** | 1,000,000 lexical checks (v1.0.0 floor) / 10,000 kernel-resolved checks (v1.0.3 NTFS) | **225.26 ns** (lexical) / **~55 us** (NTFS handle) | **4.4M ops/s** (lexical) |

> **v1.0.2/v1.0.3 Security-vs-Latency Note:** Pure SHM policy mediation stays sub-microsecond (`143 - 156 ns` C23<->C23, `865 - 964 ns` Python<->C23). Standalone C23 file intake (`cqur_open_confined`) and `cqur_within_root` now invoke real OS kernel symlink/junction resolution (`GetFinalPathNameByHandleA` on Windows NTFS / `open(O_NOFOLLOW)` + `realpath` on POSIX), which intentionally trades lexical speed (`225 ns`) for kernel-verified confinement (`~55 us` on NTFS) and TOCTOU elimination.

---

## 2. Track A: Verified Static Invariants (`H-00`..`H-05`, In-Repo Ground Truth)

Extracted directly from `lexer.py`, `parser.py`, `bandpass_checker.py`, `seal_compiler.py`, `cqur_runner.py`, and `mcp_proxy.py` (Track A SMT/proof artifacts maintained separately on disk by operator):

- **`H-00` Lexical & Syntactic Boundary (`lexer.py`, `parser.py`):** Strict 7-bit ASCII (`ord(ch) <= 127`); mandatory root `spec "..."` header; deterministic LL(1) parse.
- **`H-01` Bandpass Monotonicity & Canonical Tool Identity (`bandpass_checker.py`, `mcp_proxy.py`):** Sub-verb `transform` calls require `callee.band <= v.band` (`VERB_BAND_ESCALATION`); `perform E.op(...)` requires `eff.band <= v.band` (`BAND_ESCALATION`); runtime proxy rejects NUL bytes and non-NFKC Unicode homoglyphs (`CANONICAL_DENY`).
- **`H-02` Default-Deny Capabilities & Membrane Root Containment (`bandpass_checker.py`, `cqur_runner.py`, `mcp_proxy.py`, `c23_runtime.py`):** Deny-overrides-allow band evaluation (`_membrane_permits`); every `@uses(...)` capability, effect, op, arity, and non-literal argument statically validated; runtime/C23 path arguments canonicalized (`realpath`/`_fullpath` + `commonpath`, `file://` normalized) with NUL-byte and sibling-prefix rejection (`ROOT_ESCAPE`).
- **`H-03` Refractory Rate Ceilings (`bandpass_checker.py`, `cqur_runner.py`, `mcp_proxy.py`, `shm_ipc.py`):** Static and runtime per-effect invocation count bounded by `@refractory(N)` (`REFRACTORY_EXCEEDED` / `REFRACTORY_RUNTIME`).
- **`H-04` Seal Boundary Crossing (`bandpass_checker.py`, `seal_compiler.py`, `cqur_runner.py`):** Any verb holding a `linear` parameter or executing `perform` must cross `seal(...)` with statically validated clauses over `{heat, bytes, band}` (`UNSEALED_BOUNDARY`, `INVALID_SEAL_PREDICATE`, `SEAL_REJECTED`).
- **`H-05` Linear Resource Consumption (`bandpass_checker.py`):** At most one `linear` parameter per verb (`LINEAR_MULTI_PARAM`), which must enter as pipeline `source` (`LINEAR_UNCONSUMED`) and terminate on `seal` or `transform` (`LINEAR_DANGLING_BORROW`).

---

## 3. Track B: Lock-Free Shared-Memory IPC Bridge (`cqurc --bench-shm`)

Cross-platform zero-copy SPSC ring buffer (`33,152` bytes, 64 power-of-two slots, 64-byte cache-line isolated indices; Windows `CreateFileMapping`/`OpenFileMappingA` and POSIX `open`/`mmap` + C23 acquire/release atomics).

### 3.1 Multi-Preset Latency & `p99` Tail Distribution

**Preset A:** `preset:blender` (`Examples.BlenderGuard.v1` | `IR-SHA256: 4f2e17f2b875074b`)

> **Post-v1.0.2 Symlink/Junction Note:** Pure C23<->C23 SHM IPC remains `155.32 ns` (`p99: 200 ns`, `6.44M ops/sec`). With real NTFS kernel handle resolution (`CreateFileA` + `GetFinalPathNameByHandleA`) enabled on path checks, measured `SHM + Path` on Windows NTFS is `35.35 us` (C23<->C23) and `36.40 us` (Python<->C23). The table below retains the original lexical baseline for apples-to-apples comparison.

| Transport Tier | Workload | Mean | `p50` | `p95` | `p99` | Throughput | Gain vs Live Stdio (`60.45 us`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Stdio Proxy Baseline** | 1,000 JSON-RPC calls | `60.45 us` | -- | -- | -- | 16,541 ops/sec | 1.0x |
| **2. Python <-> C23 SHM IPC** | 10,000 round-trips (cap + ref) | `963.7 ns` | `800 ns` | `1,300 ns` | **`1,600 ns`** | 1,037,657 ops/sec | **62.7x** |
| **3. Python <-> C23 SHM + Path** | 10,000 round-trips (+ root check) | `1,163.4 ns` | `1,000 ns` | `1,500 ns` | **`2,000 ns`** | 859,579 ops/sec | **52.0x** |
| **4. C23 <-> C23 SHM IPC** | 100,000 round-trips (cap + ref) | `155.54 ns` | `100 ns` | `200 ns` | **`200 ns`** | 6,429,256 ops/sec | **388.6x** |
| **5. C23 <-> C23 SHM + Path** | 100,000 round-trips (+ root check) | `290.92 ns` | `200 ns` | `300 ns` | **`400 ns`** | 3,437,371 ops/sec | **207.8x** |

**Preset B:** `preset:mcp` (`Examples.McpPipeline.v1` | `IR-SHA256: 1835365c6e2e3de9`)

| Transport Tier | Workload | Mean | `p50` | `p95` | `p99` | Throughput | Gain vs Live Stdio (`61.64 us`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Stdio Proxy Baseline** | 1,000 JSON-RPC calls | `61.64 us` | -- | -- | -- | 16,222 ops/sec | 1.0x |
| **2. Python <-> C23 SHM IPC** | 10,000 round-trips (cap + ref) | `865.4 ns` | `700 ns` | `800 ns` | **`900 ns`** | 1,155,522 ops/sec | **71.3x** |
| **3. Python <-> C23 SHM + Path** | 10,000 round-trips (+ root check) | `1,106.2 ns` | `1,000 ns` | `1,000 ns` | **`1,200 ns`** | 904,028 ops/sec | **55.7x** |
| **4. C23 <-> C23 SHM IPC** | 100,000 round-trips (cap + ref) | `142.95 ns` | `100 ns` | `200 ns` | **`200 ns`** | 6,995,502 ops/sec | **431.2x** |
| **5. C23 <-> C23 SHM + Path** | 100,000 round-trips (+ root check) | `284.26 ns` | `200 ns` | `300 ns` | **`300 ns`** | 3,517,919 ops/sec | **216.8x** |

### 3.2 Hostile SHM Producer Fuzzing & Fail-Closed Hardening (`test_shm_ipc.py`)

- Un-terminated `tool_name[64]` (`tool_len=64` and `tool_len=63`, missing NUL) with `FLAG_WITH_RECEIPT`: rejected with `DECISION_DENY_CANONICAL` (`H-01_CANONICAL_DENY`), zero buffer over-read (local stack snapshot + bounded `%.*s`).
- Un-terminated `path_arg[256]` (`path_len=256` and `path_len=255`, missing NUL) with `FLAG_HAS_PATH`: rejected with `DECISION_DENY_CANONICAL` (`H-01_PATH_UNTERMINATED`); monitor stays healthy for subsequent valid requests.
- Out-of-bounds `req_head` jump (`req_tail + 1000 > CQUR_RING_SLOTS`): monitor sets `ring_fault=1`, emits `DECISION_DENY_RING_FAULT` (`H-00_RING_CORRUPT`), exits cleanly with code `5` (no infinite spin), and host `validate_header()` raises `ShmIpcError`.
- Out-of-bounds `resp_tail` corruption (`resp_head - 500`): monitor sets `ring_fault=1`, exits cleanly with code `5`.
- Mismatched `ir_sha256` handshake at startup: monitor rejects handshake with `ring_fault=1`, exit code `6` (`SHM_IR_MISMATCH`); host `wait_monitor_ready()` fails fast with `ShmIpcError`.
- Mid-session `ir_sha256` tampering: monitor emits `DECISION_DENY_RING_FAULT` (`H-00_IR_MISMATCH`), sets `ring_fault=1`, exits with code `6`; host `validate_header()` raises `ShmIpcError`.

---

## 4. Track C: Ascending Merkle-Chained Ledger (`E_up`) & Offline `cqur-replay`

Commitment per receipt (`C-qUR-Merkle.v1`):
```text
receipt_hash = SHA-256(prev_root || "|" || ir_sha256 || "|" || canonical_json(capability_state) || "|" || action_hash || "|" || timestamp)
merkle_root  = E_up_binary_merkle([receipt_hash_1 .. receipt_hash_seq])   # O(log N) incremental frontier
```

| Workload (`N = 1,000` Receipts, `proof_depth = 10`) | Total Time | Per-Receipt Cost | Throughput |
| :--- | :--- | :--- | :--- |
| **Merkle Append (`append_merkle_receipt`, disk JSONL)** | `383.40 ms` | **383.40 us** / receipt | 2,608 receipts/sec |
| **Offline Full Replay & Proof (`cqur-replay`)** | `27.38 ms` | **27.38 us** / receipt | **36,523 receipts/sec** |

Verified Offline Tamper Detection Matrix (`test_merkle_ledger.py`):
- Argument / payload bit-flip detection (`action_hash`, `receipt_hash`, `entry_sha256`).
- Middle-entry deletion & sequence discontinuity detection (`seq`, `prev_root`, `merkle_root`).
- Entry reordering detection (`prev_sha256`, `prev_root`, `merkle_root`).
- Forged `capability_state` refractory reset (even with re-forged hashes) caught by deterministic pre/post state-transition replay (`Capability state drift`).
- Forged `merkle_root` caught by ascending `E_up` recomputation (`Merkle root mismatch`).
- O(log N) Merkle inclusion proof verification & fail-closed rejection on unknown hashes.

---

## 5. Self-Hosted Closed-Loop Engineering Velocity (Proof-of-Concept)

This section separates **verified session measurements** (exact timestamps, commits, and CI runs from building Tracks B, C, hostile SHM fuzzing, `SPEC.md`, and `WHITEPAPER.md` v1.2 in-loop) from **estimated cross-model workflow ranges** across frontier LLM ecosystems.

### 5.1 Verified Session Scorecard (Exact Ground Truth)

- **Commit Lineage:** `98153a2 -> 327f32b -> a605dab` (`main -> origin/main`)
- **Total Wall-Clock Elapsed:** `56 min 14 sec` (`19:28:38 -> 20:24:52`, including operator review pauses)
- **Estimated Active Agent Execution:** `~20 - 24 min`
- **Net Verified Output:** `~3,700+` net lines (cross-platform Python + C23 Win32/POSIX + pure-C23 FIPS 180-4 SHA-256 + tests + `SPEC.md` + `WHITEPAPER.md` v1.2 + `BENCHMARKS.md`), `62/62` executed unit tests (`63` discovered, 1 pre-existing skip), `57/57` `SHA256SUMS.txt` entries verified, and green Ubuntu Linux CI (`53235486506`, `15s`).

| Phase | Wall-Clock Window | Elapsed | Verified Deliverables |
| :--- | :--- | :---: | :--- |
| Discovery & Baseline | `19:28:38 -> 19:38:50` | ~10m *(incl. pause)* | Dynamic repo discovery, 49-test baseline, live 3-tier C23 bench (`225.26 ns`), `H-00`..`H-05` extraction |
| Track B: Lock-Free SHM IPC | `19:38:50 -> 19:44:47` | **5m 57s** | 1,342-line `shm_ipc.py` (Win32 + POSIX C23 monitor), `mcp_proxy`/`cqurc` integration, 5 live C23 tests |
| Track C: Merkle Ledger + Replay | `19:44:47 -> 19:59:21` | ~14m *(incl. pause)* | 690-line `merkle_ledger.py` (`O(log N)` frontier, 128/128 bit-match), `cqur-replay`, 6-vector tamper suite |
| Whitepaper v1.1 + Push #1 | `19:59:21 -> 20:09:17` | **9m 56s** | Strict-ASCII `WHITEPAPER.md`, clean-room/enterprise separation audit, commit `327f32b` pushed to `main` |
| CI Triage + Hostile Fuzz + `p99` | `20:09:17 -> 20:21:12` | **11m 55s** | Diagnosed Ubuntu `clang -std=c23` failure (`53233442792`), 6/6 hostile SHM fuzz vectors, multi-preset `p99` |
| 5 Mandates + FIPS SHA-256 + Green CI | `20:22:28 -> 20:24:52` | **2m 24s** | Pure-C23 FIPS 180-4 SHA-256 + `hashlib` parity test, `SPEC.md`, `WHITEPAPER.md` v1.2, commit `a605dab`, green CI (`53235486506`) |

### 5.2 Architectural Workflow Comparison Across Model Ecosystems (Estimates)

> **Methodological Note:** Only the first row (`~56 min` wall-clock / `~22 min` active) is a direct measurement from this session. Other rows are realistic optimal-case workflow estimates for completing the identical cross-platform scope (not controlled head-to-head A/B stopwatch runs). At optimal usage, frontier model reasoning quality is comparable; the **2x - 9x** wall-clock multiplier comes primarily from orchestration architecture rather than LLM brand.

| Mode / Stack | Models Covered | Optimal Time (Est.) | Speed vs. Measured Session | Primary Bottleneck |
| :--- | :--- | :---: | :---: | :--- |
| **Two-Phase Plan/Execute IDE + C-qUR Harness + Deterministic Gates** | Antigravity (Planner -> Fast Executor) | **~56 min** *(measured; ~22m active)* | **1.0x (Baseline)** | Human review pauses & C23 compile/CI wall time |
| **Single-Model Agentic IDE / CLI (Unstructured Prompts)** | Claude Code (Opus/Sonnet), Codex CLI / GPT / o-series, Cursor / Windsurf, Gemini CLI | **1.5 - 3.0 hrs** *(est.)* | **2x - 3x slower** | Single-model latency on mechanical edits, ASCII/manifest drift, re-prompting constraints |
| **Standard Web Chat UI (Optimal Copy-Paste Loop)** | Gemini Web, ChatGPT, Claude Web, Grok | **4 - 8 hrs** *(est.)* | **5x - 9x slower** | Human copy-paste friction, no direct compiler/test/CI loop, blind MSVC/Clang/ctypes debugging |
| **Open-Weight Local / Self-Hosted IDE Agent** | DeepSeek-R1/V3, Qwen-Coder, Llama-4 | **2.5 - 6.0 hrs** *(est.)* | **3x - 6x slower** | Higher retry rate on multi-file C23/ctypes ABI edits |
| **Senior Systems Engineer (Manual, Zero AI)** | Human only | **24 - 40 hrs** *(est., 3-5 days)* | **25x - 45x slower** | Manual boilerplate for ABI structs, SHA-256 transform, test matrices, docs, cross-OS debugging |

```text
NORMAL WEB CHAT (Gemini / ChatGPT / Claude -- ~5-7 hrs est.)
[LLM Tokens 15%][Copy-Paste & Re-explain 35%][Blind Build/Test Retries 35%][Cleanup/Docs/CI 15%]

SINGLE-MODEL AGENT IDE (Claude Code / Cursor / Codex / Gemini CLI -- ~2-3 hrs est.)
[Heavy Model on All Steps 30%][Re-stating Constraints & Drift Fixes 30%][Build/Test/CI 20%][Docs 20%]

THIS SESSION (Two-Phase Plan/Execute + C-qUR Harness + Deterministic Gates -- 56m 14s measured)
[Deep Plan 15%][Fast Batched Exec 25%][Live Compile/Test/CI 20%][Human Review Pauses 40%]
```

Four structural multipliers drove the measured throughput:
1. **Bandpass State Injection:** High-signal scoped prompts eliminated clarifying round-trips.
2. **Two-Phase Plan/Execute Split:** Deep reasoning ran only for architectural decisions; fast batched execution handled edits, tests, manifest syncs, and git pushes.
3. **Closed-Loop Compilers & CI:** Real errors were surfaced and fixed in seconds (e.g., `ctypes.addressof(slot.tool_name)` caught on first test run; Linux `clang -std=c23` `PATH_MAX`/`realpath` caught via CI run `53233442792` and turned green in `53235486506`).
4. **Deterministic Verification Gates:** `test_sterilize.py`, `SHA256SUMS.txt`, `--self-test`, and `--redteam` prevented silent error accumulation across consecutive tracks.
