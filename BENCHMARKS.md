# C-qUR (`cqur-lang`) Verified Benchmarks & Track A/B/C Checkpoints

All measurements below are reproducible locally via `cqurc --bench`, `cqurc --bench-shm`, and `merkle_ledger.benchmark_merkle_ledger()`. Strict 7-bit ASCII, zero hardcoded user paths.

---

## 1. Baseline 3-Tier Performance (`cqurc --bench`, `preset:blender`)

| Tier | Workload | Measured Latency | Throughput |
| :--- | :--- | :--- | :--- |
| **1. Compiler & Static Verifier** | 1,000 full `.cqur` lex, parse, & `H-01`..`H-05` lowering | **254.24 us** / compile | **3,933 compiles/sec** |
| **2. Live MCP Stdio Proxy** | 1,000 JSON-RPC `tools/call` calls (`--guard-mcp`) | **62.35 - 66.56 us** / call (ref baseline: `47.15 us`) | **15,024 - 16,038 calls/sec** |
| **3. Native C23 Binary (`/O2`)** | 1,000,000 native C23 membrane checks (`--emit-c`) | **225.26 ns** / op (ref floor: `232.58 ns`) | **4,400,000 ops/sec** |

---

## 2. Track A: Verified Static Invariants (`H-00`..`H-05`, In-Repo Ground Truth)

Extracted directly from `lexer.py`, `parser.py`, `bandpass_checker.py`, `seal_compiler.py`, `hopper_runner.py`, and `mcp_proxy.py` (Track A SMT/proof artifacts maintained separately on disk by operator):

- **`H-00` Lexical & Syntactic Boundary (`lexer.py`, `parser.py`):** Strict 7-bit ASCII (`ord(ch) <= 127`); mandatory root `spec "..."` header; deterministic LL(1) parse.
- **`H-01` Bandpass Monotonicity & Canonical Tool Identity (`bandpass_checker.py`, `mcp_proxy.py`):** Sub-verb `transform` calls require `callee.band <= v.band` (`VERB_BAND_ESCALATION`); `perform E.op(...)` requires `eff.band <= v.band` (`BAND_ESCALATION`); runtime proxy rejects NUL bytes and non-NFKC Unicode homoglyphs (`CANONICAL_DENY`).
- **`H-02` Default-Deny Capabilities & Membrane Root Containment (`bandpass_checker.py`, `hopper_runner.py`, `mcp_proxy.py`, `c23_runtime.py`):** Deny-overrides-allow band evaluation (`_membrane_permits`); every `@uses(...)` capability, effect, op, arity, and non-literal argument statically validated; runtime/C23 path arguments canonicalized (`realpath`/`_fullpath` + `commonpath`, `file://` normalized) with NUL-byte and sibling-prefix rejection (`ROOT_ESCAPE`).
- **`H-03` Refractory Rate Ceilings (`bandpass_checker.py`, `hopper_runner.py`, `mcp_proxy.py`, `shm_ipc.py`):** Static and runtime per-effect invocation count bounded by `@refractory(N)` (`REFRACTORY_EXCEEDED` / `REFRACTORY_RUNTIME`).
- **`H-04` Seal Boundary Crossing (`bandpass_checker.py`, `seal_compiler.py`, `hopper_runner.py`):** Any verb holding a `linear` parameter or executing `perform` must cross `seal(...)` with statically validated clauses over `{heat, bytes, band}` (`UNSEALED_BOUNDARY`, `INVALID_SEAL_PREDICATE`, `SEAL_REJECTED`).
- **`H-05` Linear Resource Consumption (`bandpass_checker.py`):** At most one `linear` parameter per verb (`LINEAR_MULTI_PARAM`), which must enter as pipeline `source` (`LINEAR_UNCONSUMED`) and terminate on `seal` or `transform` (`LINEAR_DANGLING_BORROW`).

---

## 3. Track B: Lock-Free Shared-Memory IPC Bridge (`cqurc --bench-shm`)

Cross-platform zero-copy SPSC ring buffer (`33,152` bytes, 64 power-of-two slots, 64-byte cache-line isolated indices; Windows `CreateFileMapping`/`OpenFileMappingA` and POSIX `open`/`mmap` + C23 acquire/release atomics).

### 3.1 Multi-Preset Latency & `p99` Tail Distribution

**Preset A:** `preset:blender` (`Examples.BlenderGuard.v1` | `IR-SHA256: 4f2e17f2b875074b`)

| Transport Tier | Workload | Mean | `p50` | `p95` | `p99` | Throughput | Gain vs Live Stdio (`60.45 us`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Stdio Proxy Baseline** | 1,000 JSON-RPC calls | `60.45 us` | -- | -- | -- | 16,541 ops/sec | 1.0x |
| **2. Python <-> C23 SHM IPC** | 10,000 round-trips (cap + ref) | `963.7 ns` | `800 ns` | `1,300 ns` | **`1,600 ns`** | 1,037,657 ops/sec | **62.7x** |
| **3. Python <-> C23 SHM + Path** | 10,000 round-trips (+ root check) | `1,163.4 ns` | `1,000 ns` | `1,500 ns` | **`2,000 ns`** | 859,579 ops/sec | **52.0x** |
| **4. C23 <-> C23 SHM IPC** | 100,000 round-trips (cap + ref) | `155.54 ns` | `100 ns` | `200 ns` | **`200 ns`** | 6,429,256 ops/sec | **388.6x** |
| **5. C23 <-> C23 SHM + Path** | 100,000 round-trips (+ root check) | `290.92 ns` | `200 ns` | `300 ns` | **`400 ns`** | 3,437,371 ops/sec | **207.8x** |

**Preset B:** `preset:mcp` (`Examples.McpPipeline.v1` | `IR-SHA256: daa00cf32724f68f`)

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
