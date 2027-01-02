# Bounded Latent Autonomy: Deterministic Capability Governance, Sub-Microsecond Shared-Memory Mediation, and Offline Merkle Replay for Autonomous AI Agents

**Author:** C-qUR
**Version:** 1.1 -- January 2027
**Reference Implementation:** `cqur-lang` v0.9.2 (local workspace tree v0.9.7; `hopper-secure-ai-suite` research suite)
**License:** MIT (open-source single-node core)

---

## Abstract

Contemporary AI agent safety approaches predominantly rely on probabilistic alignment inside neural network weights or secondary LLM-as-a-judge classifiers. Because stochastic language models operate over open-ended, untrusted contexts, adversarial inputs and prompt injections maintain a strictly positive probability of inducing out-of-policy actions: `Pr(M_w(x_adv) not in P) > 0`.

This paper presents **Bounded Latent Autonomy**, the systems architecture embodied in C-qUR (`cqur-lang`), which decouples internal probabilistic exploration ("freedom inside the lattice") from external deterministic side effects ("determinism at the gate"). Rather than attempting to prove zero violation probability inside stochastic weights `M_w`, C-qUR interposes a small, decidable, fail-closed reference monitor `G: A -> {0, 1}` at the I/O boundary so that every committed external action satisfies `Pr(a_exec in P) = 1` under explicit Trusted Computing Base (TCB) and verifier assumptions.

We formalize the static and runtime invariants `H-00` through `H-05` enforced by the `cqurc` compiler and multi-target backends, and introduce two systems layers verified in this release:
1. A zero-copy, lock-free single-producer/single-consumer (SPSC) shared-memory IPC bridge (`shm_ipc.py`) connecting agent/MCP hosts to a compiled native C23 reference monitor, cutting boundary mediation from the `47.15 us` stdio proxy reference baseline (`62.35 us` live) down to `725.3 ns/op` from Python (`65.0x` speedup) and `153.26 ns` mean (`100 ns` p50) between native C23 processes (`307.6x` speedup, `295.81 ns` with canonical root path confinement).
2. An ascending binary Merkle-chained execution ledger (`merkle_ledger.py`, schema `C-qUR-Merkle.v1`) powered by an `O(log N)` incremental frontier and an offline deterministic verifier (`cqur-replay` / `cqurc --replay`) that reconstructs pre-execution capability state and verifies `O(log N)` inclusion proofs at `27.38 us/receipt` (`36,523 receipts/s`).

---

## 1. Problem Statement & Threat Model

### 1.1 Limits of Probabilistic Guardrails

Let `M_w` denote a parameterized stochastic model with weights `w`, `x` an input context (comprising operator prompts, tool schemas, retrieved files, and untrusted external data), `A` the space of external actions (tool calls, filesystem I/O, network requests, subprocess invocations), and `P subseteq A` the set of actions authorized by a declarative security policy.

Established adversarial machine learning and prompt-injection literature demonstrates that for expressive neural models operating over concatenated trusted and untrusted tokens, there exist adversarial inputs `x_adv` such that:

```text
Pr(M_w(x_adv) not in P) > 0
```

Adding a second stochastic classifier `M_guard` reduces empirical attack success rates but preserves the same structural class of failure: both `M_w` and `M_guard` are non-decidable, non-deterministic functions over high-dimensional continuous state. Furthermore, truncating internal chain-of-thought or reasoning search space degrades engineering and analytical capability without providing a formal boundary guarantee.

### 1.2 Saltzer-Schroeder Reference Monitor Framing

C-qUR applies the classical Saltzer-Schroeder reference monitor concept (complete mediation, tamperproofness, and small verifiable TCB) to autonomous agent tool execution. We partition the execution stack into two strictly separated domains:

1. **Untrusted Probabilistic Domain (Outside TCB):**
   The LLM weights `M_w`, system/user conversation history, retrieved documents, MCP tool responses, and any candidate tool call proposals `a_cand in A`. This domain may hallucinate, suffer indirect prompt injection, emit Unicode homoglyphs, smuggle duplicate JSON keys, or propose path traversal payloads.
2. **Trusted Computing Base (Inside TCB):**
   The `cqurc` static compiler (`lexer.py`, `parser.py`, `bandpass_checker.py`, `seal_compiler.py`), the canonical intermediate representation (`C-qUR-IR` bound by `IR-SHA256`), the boundary reference monitor (`mcp_proxy.py`, `hopper_runner.py`, C23 runtime `c23_runtime.py`, and compiled C23 SHM monitor `shm_ipc.py`), the host OS kernel/memory-mapping primitives, and the cryptographic `SHA-256` Merkle ledger (`merkle_ledger.py`).

A non-bypassable deterministic decision function `G_P: A x S -> {0, 1} x S'` evaluates every proposed action `a_cand` against compiled policy `P` and current capability state `S` prior to external dispatch. Every committed action `a_exec` passes `G_P(a_cand, S) = 1`, establishing:

```text
Pr(a_exec in P) = 1    (under TCB integrity and policy-spec soundness assumptions)
```

### 1.3 Symmetric Error Catching & Human Authority

Because `G_P` mediates the boundary purely on compiled structural invariants (`H-00`..`H-05`) rather than speaker identity, enforcement is symmetric: it blocks both AI hallucinations (unauthorized tools, runaway loops, path escapes) and human parameter or structural mistakes (typos escaping root jails, invalid seal predicates, out-of-band privilege escalations). High-level ethical, legal, and clinical judgment remains strictly outside automated execution, anchored in explicit policy authoring and time-bounded break-glass workflows (`INC-*`) in commercial fleet deployments.

---

## 2. The Four Architectural Axioms

Bounded Latent Autonomy rests on four coupled systems axioms:

1. **Axiom I -- Conservation of Latent Entropy:**
   Do not artificially truncate probabilistic exploration upstream inside the model's reasoning lattice. Allow the agent to explore hypotheses, synthesize multi-step plans, and formulate compound intent in `cqur-lang` IR prior to external tool invocation. Entropy is conserved internally and collapsed deterministically at the I/O gate.
2. **Axiom II -- Signal-to-Noise Bandpass:**
   Prevent context drift and token saturation by filtering stale history, redundant tool schemas, and conversational filler via staged bandpass packet routing and thermal KV-cache eviction prior to recurrence (validated across the companion `hopper-secure-ai-suite` proxy benchmarks).
3. **Axiom III -- Complete Boundary Mediation:**
   Route 100% of external side effects through a non-bypassable, fail-closed reference monitor compiled from declarative `.cqur` policies (`225.26 ns` measured / `232.58 ns` reference floor in native C23; `153.26 ns`--`295.81 ns` across lock-free shared memory), binding every allowed and denied decision to a `SHA-256` receipt.
4. **Axiom IV -- Bidirectional Recursive Enumeration (`E_down` / `E_up`):**
   - **Descending (`E_down`):** Decompose compound operator goals top-down into finite, bounded sub-steps (`Goal -> [e_1 .. e_n]`) whose call graphs and `@refractory(N)` counts are statically bounded before dispatch.
   - **Ascending (`E_up`):** Fold verified execution receipts bottom-up (`[r_1 .. r_n] -> State_parent`) into an ascending binary Merkle tree whose rolling `merkle_root` cryptographically commits the entire execution history and pre-execution capability state trajectory.

---

## 3. Formal Static & Runtime Invariants (`H-00` through `H-05`)

Every `.cqur` policy compiles through a deterministic pipeline:

```text
.cqur source -> tokenize (lexer.py) -> Parser (parser.py) -> verify_and_lower (bandpass_checker.py) -> C-qUR-IR (IR-SHA256)
```

Canonical IR serialization (`json.dumps(ir_body, sort_keys=True, separators=(",", ":"))` over strict 7-bit ASCII) binds all downstream backends (`--emit-c`, `--emit-shm-c`, `--emit-mcp`, `--emit-blood`, `--guard-mcp`) to an identical 64-hex `IR-SHA256` fingerprint.

Table 1 enumerates the exact rule-by-rule definitions extracted from the `cqur-lang` codebase.

| ID | Invariant Name | Formal Rule & Enforcement Semantics | Enforcing Modules | Failure Codes |
| :--- | :--- | :--- | :--- | :--- |
| **H-00** | Lexical & Syntactic Boundary | Source must consist strictly of 7-bit ASCII (`ord(ch) <= 127`); every file must open with `spec "..."` and conform to deterministic LL(1) grammar. | `lexer.py`, `parser.py` | `LEX_ERROR`, `PARSE_ERROR` |
| **H-01** | Bandpass Monotonicity & Canonical Tool Identity | For every verb `v` at `@band(B_v)`: (a) sub-verb `transform` call to `callee` requires `callee.band <= B_v`; (b) `perform E.op(...)` requires `E.band <= B_v`. At runtime, tool names must be non-NUL strings invariant under `NFKC` Unicode normalization (and printable 7-bit ASCII in C23 SHM); unlisted tools are denied. | `bandpass_checker.py`, `mcp_proxy.py`, `shm_ipc.py` | `VERB_BAND_ESCALATION`, `BAND_ESCALATION`, `CANONICAL_DENY`, `H-01/H-02 DENIED`, `H-01_CANONICAL_DENY` |
| **H-02** | Default-Deny Capability Scoping & Root Containment | `_membrane_permits(M, b)` starts `allowed = False`; matching `allow band lo..hi` sets `True`; any matching `deny band lo..hi` immediately returns `False` (deny-overrides-allow). Statically verifies intake atoms, numeric `Slice`/`Band` bounds, `@uses(...)` declarations, effect/op resolution, exact arity, bound args, and membrane band permission. At runtime/C23, all candidate paths (recursive dict/list walk, `file://` URI unquote) are canonicalized via `realpath`/`_fullpath` + `commonpath` with strict directory-boundary check, blocking NUL bytes and sibling-prefix escapes (e.g. `assets-evil/`). | `bandpass_checker.py`, `hopper_runner.py`, `mcp_proxy.py`, `c23_runtime.py`, `shm_ipc.py` | `UNKNOWN_ATOM`, `INVALID_TYPE_BOUNDS`, `INTAKE_MEMBRANE_DENIED`, `UNDECLARED_CAPABILITY`, `UNKNOWN_EFFECT`, `MISSING_USES_EFFECT`, `UNKNOWN_EFFECT_OP`, `EFFECT_ARITY_MISMATCH`, `UNBOUND_EFFECT_ARG`, `MEMBRANE_DENIED`, `NULL_BYTE_INJECTION`, `MALFORMED_PATH`, `ROOT_ESCAPE`, `INTAKE_SIZE`, `H-02_NULL_BYTE`, `H-02_ROOT_ESCAPE` |
| **H-03** | Refractory Rate Ceilings | Static count of `perform E.*` invocations per verb and cumulative cross-call session count (JSON state file or C23 SHM `effect_counts[]`) must satisfy `count(E) <= E.@refractory(N)`. Multi-path checks use `FLAG_PATH_CHECK_ONLY` so extra path arguments do not double-increment counts. | `bandpass_checker.py`, `hopper_runner.py`, `mcp_proxy.py`, `shm_ipc.py` | `REFRACTORY_EXCEEDED`, `REFRACTORY_RUNTIME`, `H-03 REFRACTORY`, `H-03_REFRACTORY`, `MCP_TRANSPORT` |
| **H-04** | Seal Boundary Crossing | Any verb declaring a `linear` parameter or invoking `perform` must execute a `seal(...)` stage. `seal_compiler.py` restricts clauses to `{heat, bytes, band}` compared with `{<=, >=, ==, !=, <, >}` against unsigned integer literals under `&&` / `||`. Runtime evaluation must yield True prior to returning a sealed receipt. | `bandpass_checker.py`, `seal_compiler.py`, `hopper_runner.py`, `c23_emitter.py` | `UNSEALED_BOUNDARY`, `INVALID_SEAL_PREDICATE`, `SEAL_REJECTED` |
| **H-05** | Linear Resource Consumption | A verb may declare at most one `linear` parameter, which must enter as pipeline stage 0 (`source`) and terminate on a consuming stage (`seal` or `transform`), eliminating dangling borrows and double-spend replay. | `bandpass_checker.py` | `LINEAR_MULTI_PARAM`, `LINEAR_UNCONSUMED`, `LINEAR_DANGLING_BORROW` |

Additionally, `mcp_proxy.py` enforces transport-layer hardening at ingress: strict duplicate-JSON-key rejection (`_strict_json_loads`, `PARSE_DENY`) and JSON-RPC batch array rejection (`BATCH_DENY`), defeating JSON parser differential smuggling before policy evaluation.

---

## 4. Sub-Microsecond Lock-Free Shared-Memory IPC (`shm_ipc.py`)

### 4.1 Motivation: Closing the Stdio Serialization Gap

In `cqur-lang`, in-process native C23 membrane enforcement executes in `225.26 ns/op` (`232.58 ns` reference floor), whereas the drop-in stdio JSON-RPC proxy (`cqurc --guard-mcp`) incurs `47.15 us`--`66.56 us/call` due to OS pipe syscalls, line buffering, and Python JSON encoding/decoding. To bridge this two-order-of-magnitude gap without sacrificing process isolation between the untrusted agent host and the trusted reference monitor, Track B introduces a cross-platform zero-copy, lock-free SPSC shared-memory ring buffer (`shm_ipc.py`).

### 4.2 Cross-Platform Shared-Memory Mapping & Memory Ordering

- **Windows (`os.name == "nt"`):** The host creates a pure RAM-backed named mapping (`Local\cqur_shm_<pid>_<nonce>`) via `mmap.mmap(-1, 33152, tagname=..., access=mmap.ACCESS_WRITE)` (wrapping `CreateFileMappingW`), and the compiled C23 monitor attaches via `OpenFileMappingA` + `MapViewOfFile`. Acquire/release synchronization uses Win32 `ReadAcquire` / `WriteRelease` and `YieldProcessor` (`_mm_pause` on x86-64, `yield` on ARM64).
- **POSIX (`os.name != "nt"`):** Uses `open` / `ftruncate` + `mmap(MAP_SHARED, PROT_READ | PROT_WRITE)` with C23 `<stdatomic.h>` (`atomic_load_explicit(..., memory_order_acquire)` and `atomic_store_explicit(..., memory_order_release)`) and architecture pause hints.
- **Zero-Copy Host Views:** Python maps `CqurShmRegion.from_buffer(mm)` directly onto the shared pages via `ctypes.Structure` and writes raw byte slices at exact field offsets (`slot_addr + field.offset`), avoiding intermediate `struct.pack` copies while preserving embedded NUL and non-ASCII bytes so the C23 monitor detects canonical/NUL smuggling natively.

### 4.3 Cache-Line-Isolated Binary ABI (`33,152` Bytes)

Every structure in the shared-memory ABI is verified at compile time by C23 `_Static_assert` declarations and at Python import time by `ctypes.sizeof` assertions. Total region size is `33,152` bytes (~32.4 KiB), fitting cleanly inside modern L1/L2 CPU caches.

```text
+------------------------------------------------------------------------------+
| cqur_shm_header_t (384 bytes = 6 x 64B cache lines)                          |
+------------------------------------------------------------------------------+
| Line 0 [  0.. 63]: magic(0x52555143 "CQUR"), version(1), ring_slots(64),     |
|                    req_slot_size(384), resp_slot_size(128), monitor_ready,   |
|                    shutdown_flag, pad0, total_requests, total_denied, pad1   |
| Line 1 [ 64..127]: req_head   (producer: host)             + 60B padding     |
| Line 2 [128..191]: req_tail   (consumer: C23 monitor)      + 60B padding     |
| Line 3 [192..255]: resp_head  (producer: C23 monitor)      + 60B padding     |
| Line 4 [256..319]: resp_tail  (consumer: host)             + 60B padding     |
| Line 5 [320..383]: ir_sha256[64] (policy fingerprint handshake)              |
+------------------------------------------------------------------------------+
| req_ring[64]  : 64 x cqur_req_slot_t  (384B each = 24,576B)                  |
|   seq_id(8), flags(4), tool_len(4), path_len(4), arg_bytes(4),               |
|   tool_name[64], path_arg[256], reserved[40]                                 |
+------------------------------------------------------------------------------+
| resp_ring[64] : 64 x cqur_resp_slot_t (128B each =  8,192B)                  |
|   seq_id(8), decision(4), band(4), remaining_refractory(4), heat(4),         |
|   monitor_ns(8), receipt_sha256[64], reason[32]                              |
+------------------------------------------------------------------------------+
Total size = 384 + 24,576 + 8,192 = 33,152 bytes
```

Separating `req_head`, `req_tail`, `resp_head`, and `resp_tail` onto dedicated 64-byte cache lines eliminates false sharing across cores. Power-of-two ring capacity (`64` slots, mask `0x3F`) replaces modulo division with single-cycle bitmasking. At startup, the compiled C23 monitor pre-canonicalizes all declared membrane roots once (`canon_roots[]`), embeds the static default-deny `CQUR_POLICY_TABLE[]`, publishes its `CQUR_IR_SHA256`, sets `monitor_ready = 1` with release semantics, and enters a zero-allocation mediation loop. `run_mcp_proxy(..., shm_bridge=bridge)` delegates `tools/call` decisions directly to this monitor.

---

## 5. Incremental Merkle Execution Ledger (`C-qUR-Merkle.v1`) & Offline Replay

### 5.1 Ascending Merkle-Chained Commitment (`E_up`)

Track C upgrades standalone linear hash chains into an ascending Merkle-chained execution ledger (`merkle_ledger.py`, schema `C-qUR-Merkle.v1`), unified across `hopper_runner.py`, `mcp_proxy.py` (stdio and SHM paths), and `demo_report.py` without duplicating chaining logic.

For each receipt entry `k >= 1`, let `prev_root` denote the rolling Merkle root after entry `k - 1` (`"0" * 64` at genesis `k = 1`). Before updating session counters, the monitor snapshots the pre-execution capability state:

```text
capability_state_k = {
  "counts":            { effect_name: prior_allowed_count, ... },
  "heat":              pre_exec_heat,
  "ir_sha256":         policy_ir_sha256,
  "refractory_limits": { effect_name: max_refractory, ... },
  "roots":             [ declared_or_canonical_roots ],
  "shm_receipt":       optional_64hex_c23_shm_digest
}
```

The ledger computes three cryptographic commitments:

```text
action_hash_k  = SHA-256(canonical_json({
                   "arguments": args_k, "band": band_k, "effect": effect_k,
                   "tool": tool_k, "verdict": verdict_k
                 }))

receipt_hash_k = SHA-256(
                   prev_root || "|" || ir_sha256 || "|" ||
                   canonical_json(capability_state_k) || "|" ||
                   action_hash_k || "|" || timestamp_k
                 )

merkle_root_k  = E_up_binary_merkle([receipt_hash_1, ..., receipt_hash_k])
```

Domain-separated Merkle nodes (`leaf:<receipt_hash>` and `node:<left>:<right>`, duplicating the trailing odd node at each level) prevent second-preimage ambiguity between leaves and internal nodes. Each JSONL record also preserves `prev_sha256` and `entry_sha256` for 100% backward compatibility with legacy v0 logs.

### 5.2 `O(log N)` Incremental Frontier Accumulator

Naive recomputation of a full binary Merkle tree on every append scales as `O(N^2)` over `N` receipts. `merkle_ledger.py` implements `_IncrementalMerkleTree`, a left-complete binary frontier of size `O(log N)` paired with a `(path, size, mtime_ns)` tail cache. Appending a new leaf performs at most `O(log N)` SHA-256 compressions while producing a root bit-for-bit identical to full bottom-up `compute_merkle_root` (verified exhaustively across `N = 1..128`).

### 5.3 Deterministic Offline Replay (`cqur-replay` & `cqurc --replay`)

The offline verifier (`cqur-replay` console script, `cqur-replay.cmd`, and `cqurc --replay <log-or-hash>`) requires zero network access and zero live MCP servers. Given a ledger file path or a bare `<receipt-hash>` prefix (auto-discovered dynamically across `cwd` and `~/.cqur`), it:

1. Verifies strict sequence continuity (`seq == 1..N`), `prev_sha256`, `entry_sha256`, `action_hash`, `prev_root`, `receipt_hash`, and rolling `merkle_root` across the entire ledger.
2. Deterministically replays capability state transitions (`pre_capability_state -> post_capability_state`): every `ALLOWED` effect increments `counts[effect]` by 1, whereas `DENIED`, `ROOT_ESCAPE`, `REFRACTORY`, and `SEALED` entries leave allowed counts unchanged. Even if an attacker recomputes every hash in a forged ledger to conceal an H-03 refractory reset, replay fails closed with `Capability state drift`.
3. Optionally cross-verifies every entry against a compiled `.cqur` policy (`--policy` / `--preset`), checking `ir_sha256` lock and refractory bounds.
4. Constructs and validates an `O(log N)` Merkle inclusion proof (`build_merkle_proof` / `verify_merkle_proof`) binding the target receipt to the final rolling `merkle_root`.

---

## 6. Empirical Evaluation & Verification

All metrics below were measured locally on Windows (MSVC `/std:clatest /O2` and Python 3.12) against `preset:blender` (`Examples.BlenderGuard.v1`, `IR-SHA256: 4f2e17f2b875074b`) and the `merkle_ledger` benchmark harness, with zero mocked timings.

### 6.1 Boundary Mediation & Compilation Latency (Baseline vs. Track B SHM IPC)

| Tier / Transport | Workload | Measured Latency | Throughput | Speedup vs Ref Stdio (`47.15 us`) | Speedup vs Live Stdio (`62.35 us`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Compiler & Static Verifier (`cqurc --bench`) | 1,000 `.cqur` lex/parse/`H-01`..`H-05` lowers | `254.24 us` / compile | `3,933` compiles/s | -- | -- |
| Live MCP Stdio Proxy (`--guard-mcp`) | 1,000 JSON-RPC `tools/call` calls | `62.35`--`66.56 us` / op (ref: `47.15 us`) | `15,024`--`16,038` ops/s | `0.76x`--`1.0x` | `1.0x` |
| **Track B: Python <-> C23 SHM IPC** | 10,000 lock-free ring round-trips (cap + ref) | **`725.3 ns`** (`0.725 us`) / op | **`1,378,816` ops/s** | **`65.0x`** | **`86.0x`** |
| **Track B: Python <-> C23 SHM + Path** | 10,000 round-trips (+ `_fullpath` root check) | **`1,117.1 ns`** (`1.117 us`) / op | **`895,191` ops/s** | **`42.2x`** | **`55.8x`** |
| **Track B: C23 <-> C23 SHM IPC** | 100,000 cross-process round-trips (cap + ref) | **`153.26 ns`** mean (`100 ns` p50, `200 ns` p95) | **`6,524,775` ops/s** | **`307.6x`** | **`406.8x`** |
| **Track B: C23 <-> C23 SHM + Path** | 100,000 cross-process round-trips (+ root check) | **`295.81 ns`** mean (`200 ns` p50, `300 ns` p95) | **`3,380,503` ops/s** | **`159.4x`** | **`210.8x`** |
| Native C23 In-Process Floor (`--emit-c`) | 1,000,000 in-process membrane checks | `225.26 ns` / op (ref: `232.58 ns`) | `4,400,000` ops/s | `209.3x` | `276.8x` |

Native C23 cross-process mediation (`153.26 ns` capability/refractory; `295.81 ns` with canonical root resolution) operates within `63 ns` of the `232.58 ns` in-process C23 floor while preserving OS-level process isolation between host and monitor.

### 6.2 Track C Merkle Ledger & Offline Replay Performance (`N = 1,000`)

| Operation (`N = 1,000` Receipts, `proof_depth = 10`) | Total Time | Per-Receipt Latency | Throughput |
| :--- | :--- | :--- | :--- |
| Incremental Merkle Append (`append_merkle_receipt`, disk JSONL) | `383.40 ms` | `383.40 us` / receipt | `2,608` ops/s |
| Offline Full Verification + State Replay + Proof (`cqur-replay`) | `27.38 ms` | `27.38 us` / receipt | `36,523` ops/s |

Verified 1,000-entry ascending `E_up` Merkle root checkpoint:
`a78f042f1b22f617302d54f47b92d3f142b8455b50e315df681881ce8a9377e5`

### 6.3 Correctness, Adversarial Red-Team & Clean-Room Verification

| Verification Gate | Command / Artifact | Verified Outcome |
| :--- | :--- | :--- |
| Full Unit & E2E Test Suite | `python -m unittest discover -v -p "test_*.py"` | **59/59 executed passing** (60 discovered; 1 pre-existing skip in `test_stress.py` when `cl` is absent from bare `PATH`; `shm_ipc.py` resolves MSVC dynamically via `vswhere.exe`) |
| Zero-Trust Self-Verification | `cqurc.py --self-test` | **5/5 passing** (`INV-01` ASCII, `INV-02` IR hash, `INV-03` negative band rejection, `INV-04` C23/MCP/Blood emit, `INV-05` live proxy) |
| Live Adversarial Red-Team Gauntlet | `cqurc.py --redteam` | **6/6 attacks defeated** (sibling-prefix root escape, NUL-byte truncation, zero-width Unicode homoglyph, duplicate JSON key smuggling, JSON-RPC batch smuggling, audit ledger tamper) |
| Track B Live C23 SHM Suite | `test_shm_ipc.py` | **5/5 passing** (ABI `33,152B` layout, H-01/H-02/H-03 enforcement, 209-call ring wraparound across 64 slots, `mcp_proxy` delegation, live speedup assertion) |
| Track C Merkle & Tamper Matrix | `test_merkle_ledger.py` | **6/6 passing** (exact commitment formula, `O(log N)` proof verification, SHM receipt folding, argument mutation, deletion, reordering, re-forged `capability_state` drift, forged `merkle_root`, legacy v0 compatibility) |
| Clean-Room & Manifest Integrity | `test_sterilize.py` + `SHA256SUMS.txt` | **PASS** (100% 7-bit ASCII, 0 CRLF drift, 0 hardcoded user paths, full SHA-256 manifest match, 200-mutation compiler fuzzing with 0 crashes) |

---

## 7. Related Work

- **Classical Reference Monitors & Capability Systems:** Saltzer and Schroeder (1975) established complete mediation and economy of mechanism; object-capability architectures (Capsicum, seL4, WASI capabilities) isolate authority via unforgeable capability handles. C-qUR brings these principles to LLM tool boundaries using static band monotonicity, linear consumption, and refractory ceilings compiled into native C23.
- **Software Fault Isolation & Lock-Free IPC:** High-frequency systems (LMAX Disruptor, DPDK rings, io_uring) demonstrate that cache-line-isolated SPSC ring buffers eliminate kernel syscalls and lock contention on the hot path. C-qUR adapts this pattern specifically for cross-process AI boundary mediation.
- **Certificate Transparency & Verifiable Logs:** Merkle-tree audit logs (RFC 6962, Trillian) provide tamper-evident append-only histories with `O(log N)` inclusion proofs. C-qUR extends this model by coupling each leaf to both the policy `IR-SHA256` and the pre-execution `capability_state`, enabling offline deterministic state-transition replay (`cqur-replay`) that catches state-forgery attacks even when log hashes are recomputed.
- **Probabilistic LLM Safety Frameworks:** Guardrail models (Llama Guard, NeMo Guardrails) provide useful semantic filtering over natural language, complementing -- but not replacing -- C-qUR's decidable, fail-closed execution boundary.

---

## 8. Conclusion

Securing autonomous AI agents does not require solving the open problem of proving zero adversarial error inside stochastic neural weights. By decoupling internal probabilistic reasoning from external deterministic side effects, C-qUR (`cqur-lang`) enforces statically verified capability invariants (`H-00`..`H-05`) at the I/O boundary.

With Track B's lock-free shared-memory IPC bridge (`shm_ipc.py`) reducing cross-process mediation from tens of microseconds into the `153 ns`--`725 ns` regime, and Track C's incremental `E_up` Merkle ledger (`merkle_ledger.py`) providing `27.38 us/receipt` offline deterministic replay and inclusion proofs (`cqur-replay`), deterministic governance becomes faster than the serialization overhead of the protocols it protects -- making fail-closed, auditable boundary mediation practical for local developer tools and production agent fleets alike.
