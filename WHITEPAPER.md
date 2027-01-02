# Bounded Latent Autonomy: Deterministic Capability Governance, Sub-Microsecond Shared-Memory Mediation, and Offline Merkle Replay for Autonomous AI Agents

**Author:** C-qUR
**Version:** 1.2 -- January 2027
**Reference Implementation:** `cqur-lang` v1.2.1 (`a5f1640`; compiled declarative policy DSL `C-qUR-IR.v0.1` + Ring 3 stdio/SHM MCP reference monitor)
**Companion Documents:** [SPEC.md](SPEC.md) (formal EBNF, IR, ABI, and Merkle spec) | [BENCHMARKS.md](BENCHMARKS.md)
**License:** MIT (open-source single-node core)

---

## Abstract

Contemporary AI agent safety approaches predominantly rely on probabilistic alignment inside neural network weights or secondary LLM-as-a-judge classifiers. Because stochastic language models operate over open-ended, untrusted contexts, adversarial inputs and prompt injections maintain a strictly positive probability of inducing out-of-policy actions: `Pr(M_w(x_adv) not in P) > 0`.

This paper specifies the **C-qUR (`cqur-lang` v1.2.1) reference monitor architecture**, which decouples stochastic agent tool proposals from deterministic user-space (Ring 3) boundary enforcement. C-qUR is a **compiled declarative policy DSL (`C-qUR-IR.v0.1`) and deterministic stdio/SHM MCP reference monitor**--not a general-purpose programming language, OS kernel module, or neural model. It interposes a small, decidable, fail-closed reference monitor `G: A -> {0, 1}` built on **object-capability membranes**, **linear types**, and **information-flow non-interference** (taint-triggered band-0 latching) so that every forwarded tool call satisfies `Pr(a_exec in P) = 1` under explicit Trusted Computing Base (TCB) and Ring 3 mediation assumptions.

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
   The `cqurc` static compiler (`lexer.py`, `parser.py`, `bandpass_checker.py`, `seal_compiler.py`), the canonical intermediate representation (`C-qUR-IR` bound by `IR-SHA256`), the boundary reference monitor (`mcp_proxy.py`, `cqur_runner.py`, C23 runtime `c23_runtime.py`, and compiled C23 SHM monitor `shm_ipc.py`), the host OS kernel/memory-mapping primitives, and the cryptographic `SHA-256` Merkle ledger (`merkle_ledger.py`).

| Adversary Scope | Explicitly Covered / Excluded Vectors |
| :--- | :--- |
| **In-Scope** | Prompt-injected or hallucinated tool calls; malformed, duplicate-key, or batched MCP stdio JSON-RPC payloads; Unicode homoglyph/ZWSP/NUL smuggling; path traversal, NTFS junction, and POSIX symlink escapes; hostile SHM ring-buffer header/index/TOCTOU corruption (`req_head`/`resp_tail`/`ir_sha256`/unterminated buffers); audit ledger mutation, deletion, reordering, and forged `capability_state` replay; child policy attenuation widening. |
| **Out-of-Scope** | Host OS kernel (Ring 0) compromise; physical or microarchitectural side channels (e.g., cache timing, Spectre); compromised Python interpreter or C23 compiler toolchain; direct out-of-band OS syscalls made by an un-sandboxed downstream MCP server after an `ALLOWED` verdict. |

A non-bypassable deterministic decision function `G_P: A x S -> {0, 1} x S'` evaluates every proposed action `a_cand` against compiled policy `P` and current capability state `S` prior to external dispatch. Every committed action `a_exec` passes `G_P(a_cand, S) = 1`, establishing:

```text
Pr(a_exec in P) = 1    (under TCB integrity and policy-spec soundness assumptions)
```

### 1.3 Symmetric Error Catching & Human Authority

Because `G_P` mediates the boundary purely on compiled structural invariants (`H-00`..`H-05`) rather than speaker identity, enforcement is symmetric: it blocks both AI hallucinations (unauthorized tools, runaway loops, path escapes) and human parameter or structural mistakes (typos escaping root jails, invalid seal predicates, out-of-band privilege escalations). High-level ethical, legal, and clinical judgment remains strictly outside automated execution, anchored in explicit policy authoring and time-bounded break-glass workflows (`INC-*`) in commercial fleet deployments.

---

## 2. The Four Systems Design Properties

C-qUR implements four coupled systems/PL properties across `lexer.py`, `parser.py`, `bandpass_checker.py`, `policy_core.py`, `attenuate.py`, `mcp_proxy.py`, `shm_ipc.py`, `merkle_ledger.py`, and `sterilize_gate.py`:

1. **Property I -- Decoupled Proposal vs. Execution:**
   The monitor does not inspect or constrain internal model weights or reasoning traces. It enforces policy strictly at the external tool-call boundary using `C-qUR-IR.v0.1` object-capability membranes and linear types.
2. **Property II -- Information-Flow Non-Interference:**
   Inbound tool responses scanned by `_scan_inbound_response` in `mcp_proxy.py` trigger a persistent `band 0` taint latch (`taint_latched = True`) upon matching prompt-injection or NUL-byte signatures, blocking subsequent higher-band tool calls until operator review.
3. **Property III -- Complete Ring 3 Boundary Mediation:**
   External MCP tool invocations routed through `cqurc --guard-mcp` pass through a fail-closed user-space reference monitor compiled from declarative `.cqur` policies (`225.26 ns` measured / `232.58 ns` reference floor in native C23; `142.95 ns`--`290.92 ns` across lock-free SPSC ring buffers), binding allowed and denied decisions to `SHA-256` receipts.
4. **Property IV -- Bidirectional Attenuation & Folding (`E_down` / `E_up`):**
   - **Descending (`E_down`):** `attenuate.py` derives strictly narrower child `C-qUR-IR` policies (monotonically shrinking bands, roots, refractory caps, and tool sets); widening attempts fail closed.
   - **Ascending (`E_up`):** `merkle_ledger.py` folds verified execution receipts bottom-up (`[r_1 .. r_n] -> merkle_root`) into an ascending binary Merkle tree committing execution history and pre-execution capability state.

---

## 3. Formal Static & Runtime Invariants (`H-00` through `H-05`)

Every `.cqur` policy compiles through a deterministic pipeline:

```text
.cqur source -> tokenize (lexer.py) -> Parser (parser.py) -> verify_and_lower (bandpass_checker.py) -> C-qUR-IR (IR-SHA256)
```

Canonical IR serialization (`json.dumps(ir_body, sort_keys=True, separators=(",", ":"))` over strict 7-bit ASCII) binds all downstream backends (`--emit-c`, `--emit-shm-c`, `--emit-mcp`, `--emit-blood`, `--guard-mcp`) to an identical 64-hex `IR-SHA256` fingerprint.

Table 1 enumerates the exact rule-by-rule definitions extracted from the `cqur-lang` codebase.

| ID | Invariant Name | Formal Rule & Enforcement Semantics | Enforcing Modules & Functions | Failure Codes |
| :--- | :--- | :--- | :--- | :--- |
| **H-00** | Lexical & Syntactic Boundary | Source must consist strictly of 7-bit ASCII (`ord(ch) <= 127`); every file must open with `spec "..."` and conform to deterministic LL(1) grammar. | `lexer.py:tokenize` (`LexerError`), `parser.py:Parser.parse_program` (`ParseError`), `shm_ipc.py:cqur_header_abi_valid` / `cqur_emit_fault` (`DECISION_DENY_RING_FAULT = 6`, `ring_fault = 1`) | `LEX_ERROR`, `PARSE_ERROR`, `H-00_RING_CORRUPT`, `H-00_IR_MISMATCH` |
| **H-01** | Bandpass Monotonicity & Canonical Tool Identity | For every verb `v` at `@band(B_v)`: (a) sub-verb `transform` call to `callee` requires `callee.band <= B_v`; (b) `perform E.op(...)` requires `E.band <= B_v`. At runtime, tool names must be non-NUL strings invariant under `NFKC` Unicode normalization (and printable 7-bit ASCII in C23 SHM); unlisted tools are denied. | `bandpass_checker.py:verify_and_lower` (`InvariantError`), `mcp_proxy.py:run_mcp_proxy` (`CANONICAL_DENY`, `METHOD_DENIED`, `TAINT_LATCHED`), `shm_ipc.py:cqur_is_canonical_ascii` (`DECISION_DENY_CANONICAL = 4`) | `VERB_BAND_ESCALATION`, `BAND_ESCALATION`, `CANONICAL_DENY`, `H-01/H-02 DENIED`, `H-01_CANONICAL_DENY` |
| **H-02** | Default-Deny Capability Scoping & Root Containment | `_membrane_permits(M, b)` starts `allowed = False`; matching `allow band lo..hi` sets `True`; any matching `deny band lo..hi` immediately returns `False` (deny-overrides-allow). Statically verifies intake atoms, numeric `Slice`/`Band` bounds, `@uses(...)` declarations, effect/op resolution, exact arity, bound args, and membrane band permission. At runtime/C23, all candidate paths (recursive dict/list walk, `file://` URI unquote) are canonicalized via `realpath`/`_fullpath` + `commonpath` with strict directory-boundary check, blocking NUL bytes and sibling-prefix escapes (e.g. `assets-evil/`). | `bandpass_checker.py:_membrane_permits`, `verify_and_lower` (`InvariantError`), `mcp_proxy.py:_check_path_args`, `policy_core.py:is_path_within_roots`, `c23_runtime.py:cqur_within_root` / `cqur_open_confined` (returns `false`/`NULL`, exit `2`) | `UNKNOWN_ATOM`, `INVALID_TYPE_BOUNDS`, `INTAKE_MEMBRANE_DENIED`, `UNDECLARED_CAPABILITY`, `UNKNOWN_EFFECT`, `MISSING_USES_EFFECT`, `UNKNOWN_EFFECT_OP`, `EFFECT_ARITY_MISMATCH`, `UNBOUND_EFFECT_ARG`, `MEMBRANE_DENIED`, `NULL_BYTE_INJECTION`, `MALFORMED_PATH`, `ROOT_ESCAPE`, `INTAKE_SIZE`, `H-02_NULL_BYTE`, `H-02_ROOT_ESCAPE` |
| **H-03** | Refractory Rate Ceilings | Static count of `perform E.*` invocations per verb and cumulative cross-call session count (JSON state file or C23 SHM `effect_counts[]`) must satisfy `count(E) <= E.@refractory(N)`. Multi-path checks use `FLAG_PATH_CHECK_ONLY` so extra path arguments do not double-increment counts. | `bandpass_checker.py:_check_cycle`, `verify_and_lower` (`RECURSIVE_VERB`, `REFRACTORY_EXCEEDED`), `mcp_proxy.py:_check_secret_exfil` / `run_mcp_proxy` (`SECRET_EXFIL_DENY`, `RESPONSE_OVERFLOW`, `REFRACTORY`), `shm_ipc.py` (`DECISION_DENY_REFRACTORY = 3`) | `RECURSIVE_VERB`, `REFRACTORY_EXCEEDED`, `REFRACTORY_RUNTIME`, `H-03 REFRACTORY`, `H-03_REFRACTORY`, `MCP_TRANSPORT` |
| **H-04** | Seal Boundary Crossing | Any verb declaring a `linear` parameter or invoking `perform` must execute a `seal(...)` stage. `seal_compiler.py` restricts clauses to `{heat, bytes, band}` compared with `{<=, >=, ==, !=, <, >}` against unsigned integer literals under `&&` / `||`. Runtime evaluation must yield True prior to returning a sealed receipt. | `bandpass_checker.py:verify_and_lower`, `seal_compiler.py:compile_seal_predicate` (`InvariantError`), `cqur_runner.py:_eval_seal` (`CqurRuntimeError`), `c23_emitter.py:emit_c23` (`out.sealed ? 0 : 1`) | `UNSEALED_BOUNDARY`, `INVALID_SEAL_PREDICATE`, `SEAL_REJECTED` |
| **H-05** | Linear Resource Consumption | A verb may declare at most one `linear` parameter, which must enter as pipeline stage 0 (`source`) and terminate on a consuming stage (`seal` or `transform`), eliminating dangling borrows and double-spend replay. | `bandpass_checker.py:verify_and_lower` (`LINEAR_MULTI_PARAM`, `LINEAR_UNCONSUMED`, `LINEAR_DANGLING_BORROW`), `multilane_shm.py:CqurGateFulcrum.transfer` (`H-05_DOUBLE_SPEND_DENY`) | `LINEAR_MULTI_PARAM`, `LINEAR_UNCONSUMED`, `LINEAR_DANGLING_BORROW`, `H-05_DOUBLE_SPEND_DENY` |

Additionally, `mcp_proxy.py` enforces transport-layer hardening at ingress: strict duplicate-JSON-key rejection (`_strict_json_loads`, `PARSE_DENY`) and JSON-RPC batch array rejection (`BATCH_DENY`), defeating JSON parser differential smuggling before policy evaluation.

---

## 4. Sub-Microsecond Lock-Free Shared-Memory IPC (`shm_ipc.py`)

### 4.1 Motivation: Closing the Stdio Serialization Gap

In `cqur-lang`, in-process native C23 membrane enforcement executes in `225.26 ns/op` (`232.58 ns` reference floor), whereas the drop-in stdio JSON-RPC proxy (`cqurc --guard-mcp`) incurs `47.15 us`--`66.56 us/call` due to OS pipe syscalls, line buffering, and Python JSON encoding/decoding. To bridge this two-order-of-magnitude gap without sacrificing process isolation between the untrusted agent host and the trusted reference monitor, Track B introduces a cross-platform zero-copy, lock-free SPSC shared-memory ring buffer (`shm_ipc.py`).

### 4.2 Cross-Platform Shared-Memory Mapping & Memory Ordering

- **Windows (`os.name == "nt"`):** The host creates a pure RAM-backed named mapping (`Local\cqur_shm_<pid>_<nonce>`) via `mmap.mmap(-1, 33152, tagname=..., access=mmap.ACCESS_WRITE)` (wrapping `CreateFileMappingW`), and the compiled C23 monitor attaches via `OpenFileMappingA` + `MapViewOfFile`. Acquire/release synchronization uses Win32 `ReadAcquire` / `WriteRelease` and `YieldProcessor` (`_mm_pause` on x86-64, `yield` on ARM64). Receipt digests use Windows CNG `BCrypt` FIPS 180-4 SHA-256.
- **POSIX (`os.name != "nt"`):** Uses `_GNU_SOURCE` / `_XOPEN_SOURCE 700` feature macros, `open` / `ftruncate` + `mmap(MAP_SHARED, PROT_READ | PROT_WRITE)` with C23 `<stdatomic.h>` (`atomic_load_explicit(..., memory_order_acquire)` and `atomic_store_explicit(..., memory_order_release)`), and architecture pause hints. Receipt digests use a self-contained, zero-dependency pure-C23 FIPS 180-4 SHA-256 implementation (`cqur_sha256_transform` / `cqur_sha256_64`), guaranteeing bit-for-bit parity with Windows CNG and Python `hashlib.sha256`.
- **Zero-Copy Host Views & Hostile Producer Hardening:** Python maps `CqurShmRegion.from_buffer(mm)` directly onto the shared pages via `ctypes.Structure` and writes raw byte slices at exact field offsets (`slot_addr + field.offset`), avoiding intermediate `struct.pack` copies. Both endpoints enforce fail-closed ABI/header checks (`ring_fault`, `DECISION_DENY_RING_FAULT = 6`), monotonic ring index deltas (`<= CQUR_RING_SLOTS`), startup and per-iteration `ir_sha256` handshake checks, local stack snapshots of `tool_name[64]` and `path_arg[256]` against TOCTOU and unterminated buffers, and bounded `%.*s` receipt formatting.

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

### 4.4 IPC Memory Safety, ABA Prevention & Fuzzing/Sanitizer Evidence

- **Monotonic `seq_id` & ABA Prevention:** `shm_ipc.py` uses fixed-size static ring arrays (no heap-allocated generational pointers) combined with a 64-bit monotonic `seq_id` (`uint64_t`) and 32-bit wrapping SPSC indices (`req_head`, `req_tail`, `resp_head`, `resp_tail`) synchronized via acquire/release atomics (`ReadAcquire`/`WriteRelease` on Win32; `memory_order_acquire`/`memory_order_release` on POSIX). `ShmRingBridge.submit_and_wait` verifies `out["seq_id"] == seq` (raising `ShmIpcError("SHM_SEQ_MISMATCH")` on stale or ABA-replayed response slots).
- **Constant-Time `O(1)` Header Validation:** `cqur_header_abi_valid` (`shm_ipc.py`) checks `magic`, `version`, `ring_slots`, `req_slot_size`, and `resp_slot_size` in 5 integer comparisons (`O(1)`) on every loop iteration, plus `(uint32_t)(req_head - req_tail) <= CQUR_RING_SLOTS` and `ir_sha256` handshake checks; any fault invokes `cqur_emit_fault` (`DECISION_DENY_RING_FAULT = 6`, `ring_fault = 1`, `shutdown_flag = 1`) and halts fail-closed.
- **Empirical Fuzzing & Sanitizer Status:** `test_shm_ipc.py` runs `8/8` passing tests (`66` assertions, `exit=0`), including `6` deterministic hostile SHM producer vectors (unterminated `tool_name[64]`/`path_arg[256]`, out-of-bounds `req_head`/`resp_tail`, startup and mid-session `ir_sha256` tampering); the full repository suite runs `113/113` passing tests (`-W error::ResourceWarning`). Continuous coverage-guided fuzzing (`Hypothesis`/`libFuzzer`) and CI `ASan`/`UBSan` (`-fsanitize=address,undefined` / `/fsanitize=address`) jobs are not yet enabled in `.github/workflows/verify.yml` (C23 compiles use `/std:clatest /O2` on MSVC and `-std=c23 -O2` on Clang/GCC).

---

## 5. Incremental Merkle Execution Ledger (`C-qUR-Merkle.v1`) & Offline Replay

### 5.1 Ascending Merkle-Chained Commitment (`E_up`)

Track C upgrades standalone linear hash chains into an ascending Merkle-chained execution ledger (`merkle_ledger.py`, schema `C-qUR-Merkle.v1`), unified across `cqur_runner.py`, `mcp_proxy.py` (stdio and SHM paths), and `demo_report.py` without duplicating chaining logic.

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

Domain-separated Merkle nodes (`leaf:<receipt_hash>` and `node:<left>:<right>`, duplicating the trailing odd node at each level) prevent second-preimage ambiguity between leaves and internal nodes. Each JSONL record emitted by `merkle_ledger.py:append_merkle_receipt` contains 16 canonical fields (`ledger_version`, `seq`, `timestamp`, `ir_sha256`, `effect`, `tool`, `band`, `verdict`, `arguments`, `capability_state`, `action_hash`, `prev_root`, `receipt_hash`, `merkle_root`, `prev_sha256`, `entry_sha256`), preserving `prev_sha256` and `entry_sha256` for 100% backward compatibility with legacy v0 logs.

### 5.2 `O(log N)` Incremental Frontier Accumulator

Naive recomputation of a full binary Merkle tree on every append scales as `O(N^2)` over `N` receipts. `merkle_ledger.py` implements `_IncrementalMerkleTree`, a left-complete binary frontier of size `O(log N)` paired with a `(path, size, mtime_ns)` tail cache. Appending a new leaf performs at most `O(log N)` SHA-256 compressions while producing a root bit-for-bit identical to full bottom-up `compute_merkle_root` (verified exhaustively across `N = 1..128`).

### 5.3 Deterministic Offline Replay (`cqur-replay` & `cqurc --replay`)

The offline verifier (`cqur-replay` console script, `cqur-replay.cmd`, and `cqurc --replay <log-or-hash>`) requires zero network access and zero live MCP servers. Implemented across `verify_merkle_ledger`, `replay_receipt`, `_advance_capability_state`, `compute_action_hash`, `compute_receipt_hash`, `build_merkle_proof`, and `verify_merkle_proof` in `merkle_ledger.py`, it accepts a ledger file path or a bare `<receipt-hash>` prefix (auto-discovered dynamically across `cwd` and `~/.cqur`) and:

1. Verifies strict sequence continuity (`seq == 1..N`), `prev_sha256`, `entry_sha256`, `action_hash`, `prev_root`, `receipt_hash`, and rolling `merkle_root` across the entire ledger.
2. Deterministically replays capability state transitions (`pre_capability_state -> post_capability_state`): every `ALLOWED` effect increments `counts[effect]` by 1, whereas `DENIED`, `ROOT_ESCAPE`, `REFRACTORY`, and `SEALED` entries leave allowed counts unchanged. Even if an attacker recomputes every hash in a forged ledger to conceal an H-03 refractory reset, replay fails closed with `Capability state drift`.
3. Optionally cross-verifies every entry against a compiled `.cqur` policy (`--policy` / `--preset`), checking `ir_sha256` lock and refractory bounds.
4. Constructs and validates an `O(log N)` Merkle inclusion proof (`build_merkle_proof` / `verify_merkle_proof`) binding the target receipt to the final rolling `merkle_root`.

---

## 6. Empirical Evaluation & Verification

### 6.1 Testbed Hardware, Toolchain & Reproducibility

- **Local Workstation Testbed (`02715b3`):**
  * CPU: `AMD Ryzen 7 9850X3D 8-Core Processor` (reproducible on other Windows 11 workstations, e.g., `AMD Ryzen 7 5800X`)
  * OS: `Windows-11-10.0.26300-SP0`
  * Python: `3.12.10`
  * C23 Compiler: `Microsoft (R) C/C++ Optimizing Compiler Version 19.44.35230 for x64` (`/std:clatest /O2`)
- **CI Portability Testbed (GitHub Actions):**
  * OS: `ubuntu-latest`, Python `3.12`, Clang `-std=c23 -O2` (with `_GNU_SOURCE` / `_XOPEN_SOURCE 700` and pure-C23 FIPS 180-4 SHA-256).
- **Warmup & Isolation:**
  * All benchmarks run in isolated ephemeral `tempfile.TemporaryDirectory()` sandboxes with zero external assets or real user files.
  * Warmups: `500` iterations (Python -> C23 SHM) and `1,000` iterations (C23 <-> C23 SHM) prior to timing.
- **Reproducibility Commands:**
  * `cqurc --bench` (3-tier baseline)
  * `cqurc --preset blender --bench-shm` and `cqurc --preset mcp --bench-shm` (multi-preset `p50`/`p95`/`p99` SHM IPC)
  * `python -m unittest discover -v -p "test_*.py"` (full test suite)

### 6.2 Multi-Preset Boundary Mediation & `p99` Tail Latency

**Preset A: `preset:blender` (`Examples.BlenderGuard.v1`, `IR-SHA256: 4f2e17f2b875074b`)**

| Tier / Transport | Workload | Mean | `p50` | `p95` | `p99` | Throughput | Speedup vs Live Stdio (`60.45 us`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Compiler & Static Verifier (`cqurc --bench`) | 1,000 compiles | `254.24 us` | -- | -- | -- | `3,933` /s | -- |
| Live MCP Stdio Proxy (`--guard-mcp`) | 1,000 calls | `60.45 us` (ref: `47.15 us`) | -- | -- | -- | `16,541` /s | `1.0x` |
| **Track B: Python <-> C23 SHM IPC** | 10,000 calls | **`963.7 ns`** | `800 ns` | `1,300 ns` | **`1,600 ns`** | **`1,037,657` /s** | **`62.7x`** |
| **Track B: Python <-> C23 SHM + Path** | 10,000 calls | **`1,163.4 ns`** | `1,000 ns` | `1,500 ns` | **`2,000 ns`** | **`859,579` /s** | **`52.0x`** |
| **Track B: C23 <-> C23 SHM IPC** | 100,000 calls | **`155.54 ns`** | `100 ns` | `200 ns` | **`200 ns`** | **`6,429,256` /s** | **`388.6x`** |
| **Track B: C23 <-> C23 SHM + Path** | 100,000 calls | **`290.92 ns`** | `200 ns` | `300 ns` | **`400 ns`** | **`3,437,371` /s** | **`207.8x`** |
| Native C23 In-Process Floor (`--emit-c`) | 1,000,000 checks | `225.26 ns` (ref: `232.58 ns`) | -- | -- | -- | `4,400,000` /s | `268.4x` |

**Preset B: `preset:mcp` (`Examples.McpPipeline.v1`, `IR-SHA256: 1835365c6e2e3de9`)**

| Tier / Transport | Workload | Mean | `p50` | `p95` | `p99` | Throughput | Speedup vs Live Stdio (`61.64 us`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Live MCP Stdio Proxy (`--guard-mcp`) | 1,000 calls | `61.64 us` | -- | -- | -- | `16,222` /s | `1.0x` |
| **Track B: Python <-> C23 SHM IPC** | 10,000 calls | **`865.4 ns`** | `700 ns` | `800 ns` | **`900 ns`** | **`1,155,522` /s** | **`71.3x`** |
| **Track B: Python <-> C23 SHM + Path** | 10,000 calls | **`1,106.2 ns`** | `1,000 ns` | `1,000 ns` | **`1,200 ns`** | **`904,028` /s** | **`55.7x`** |
| **Track B: C23 <-> C23 SHM IPC** | 100,000 calls | **`142.95 ns`** | `100 ns` | `200 ns` | **`200 ns`** | **`6,995,502` /s** | **`431.2x`** |
| **Track B: C23 <-> C23 SHM + Path** | 100,000 calls | **`284.26 ns`** | `200 ns` | `300 ns` | **`300 ns`** | **`3,517,919` /s** | **`216.8x`** |

**`v1.2.1` Verified Tail-Latency Distribution (`AMD Ryzen 7 9850X3D`, `Windows-11-10.0.26300-SP0`, `Python 3.12.10`, MSVC `19.44.35230` `/std:clatest /O2`)**

| Workload | Harness / Command | Mean | `p50` | `p95` | `p99` | `p99.9` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Policy Compiler (`N=1,000`, 50 warmups) | `verify_and_lower(Parser(tokenize(src)).parse_program())` | `256.95 us` | `252.00 us` | `280.40 us` | `289.00 us` | `1,612.60 us` |
| Python <-> C23 SHM IPC (`N=10,000`) | `cqurc --preset blender --bench-shm` (`a5f1640`) | `740.7 ns` | `700 ns` | `700 ns` | `800 ns` | -- |
| Python <-> C23 SHM IPC (per-call instrumented, `N=10,000`, 500 warmups) | `time.perf_counter_ns` around `submit_and_wait` | `3,866.2 ns` | `4,300 ns` | `4,400 ns` | `8,000 ns` | `57,300 ns` |
| C23 <-> C23 SHM IPC (`N=100,000`) | `cqurc --preset blender --bench-shm` (`a5f1640`) | `141.83 ns` | `100 ns` | `200 ns` | `200 ns` | -- |
| Offline Merkle Replay (`N=1,000` x 20 trials) | `merkle_ledger.replay_receipt` (per receipt) | `19.31 us` | `18.93 us` | `23.94 us` | `23.94 us` | `23.94 us` |

Note: `cqurc --bench` (`bench_runner.py`) reports aggregate means only (`254.24 us` compiler, `60.45-64.60 us` stdio proxy, `225.26 ns` lexical / `~55 us` NTFS C23) without per-call `p95`/`p99`/`p99.9` histograms.

Native C23 cross-process mediation (`141.83`--`155.54 ns` capability/refractory; `284.26`--`290.92 ns` with lexical root check) matches or sits within `~60 ns` of the `232.58 ns` lexical C23 floor while preserving OS-level process isolation between host and monitor. Starting in `v1.0.2`/`v1.0.3`, standalone C23 file intake (`cqur_open_confined`) and `cqur_within_root` perform real OS-kernel symlink/junction resolution (`CreateFileA` + `GetFinalPathNameByHandleA` on Windows NTFS; `open(O_NOFOLLOW)` + `realpath` + `dev/ino` verification on POSIX), intentionally incurring OS handle overhead (`~55 us` on NTFS) to eliminate symlink escapes and check-then-use TOCTOU races.

### 6.3 Track C Merkle Ledger & Offline Replay Performance (`N = 1,000`)

| Operation (`N = 1,000` Receipts, `proof_depth = 10`) | Total Time | Per-Receipt Latency | Throughput |
| :--- | :--- | :--- | :--- |
| Incremental Merkle Append (`append_merkle_receipt`, disk JSONL) | `383.40 ms` | `383.40 us` / receipt | `2,608` ops/s |
| Offline Full Verification + State Replay + Proof (`cqur-replay`) | `27.38 ms` | `27.38 us` / receipt | `36,523` ops/s |

Verified 1,000-entry ascending `E_up` Merkle root checkpoint:
`a78f042f1b22f617302d54f47b92d3f142b8455b50e315df681881ce8a9377e5`

### 6.4 Correctness, Hostile Fuzzing, Red-Team & Clean-Room Verification

| Verification Gate | Command / Artifact | Verified Outcome |
| :--- | :--- | :--- |
| Full Unit & E2E Test Suite | `python -W error::ResourceWarning -m unittest discover -s . -p "test_*.py"` | **113/113 passing** at `v1.2.1` (0 skips, 0 `ResourceWarning`s; includes `test_proxy.py` concurrent state regression, `test_multilane_shm.py`, `test_gauntlet_storm.py`, `test_hardening_v102.py`, `test_l4_frontiers.py`, `test_ux_plug_and_play.py`, `test_v110_architecture.py`, `test_4d_audit_v111.py`, and `test_policy_core_v120.py`) |
| Zero-Trust Self-Verification | `python cqurc.py --self-test` | **5/5 passing** (`INV-01` ASCII, `INV-02` IR hash, `INV-03` negative band rejection, `INV-04` C23/MCP/Blood emit, `INV-05` live proxy) |
| Live Adversarial Red-Team Gauntlet | `python cqurc.py --redteam` | **6/6 attacks defeated** (sibling-prefix root escape, NUL-byte truncation, zero-width Unicode homoglyph, duplicate JSON key smuggling, JSON-RPC batch smuggling, audit ledger tamper) |
| Track B Live C23 SHM & Hostile Fuzz Suite | `test_shm_ipc.py` | **8/8 passing** (ABI `33,152B` layout, exact FIPS 180-4 SHA-256 parity, H-01/H-02/H-03 enforcement, 209-call ring wraparound, `mcp_proxy` delegation, 6/6 hostile producer vectors: unterminated `tool_name[64]`/`path_arg[256]`, out-of-bounds `req_head`/`resp_tail`, startup & mid-session `ir_sha256` tampering, multi-preset `p99` reporting) |
| Track C Merkle & Tamper Matrix | `test_merkle_ledger.py` | **6/6 passing** (exact commitment formula, `O(log N)` proof verification, SHM receipt folding, argument mutation, deletion, reordering, re-forged `capability_state` drift, forged `merkle_root`, legacy v0 compatibility) |
| Clean-Room & Release Preflight | `python cqurc.py --preflight` + `SHA256SUMS.txt` | **`PREFLIGHT_SEALED`** (`STERILIZE_SEALED`, **81/81 files** linearly consumed at `v1.2.1`, 0 violations, 0 disclosures, 100% 7-bit ASCII, LF-only) |

### 6.5 Self-Hosted Closed-Loop Engineering Case Study

As a single-session empirical proof-of-concept of Bounded Latent Autonomy in real engineering work, Tracks B and C, hostile SHM producer fuzzing, `SPEC.md`, and `WHITEPAPER.md` v1.2 were implemented, audited, and shipped using a two-phase plan/execute agentic harness paired with deterministic repository gates (`98153a2 -> 327f32b -> a605dab`). Total elapsed wall-clock time was `56 min 14 sec` (`~20-24 min` active execution, remainder human review pauses), producing `~3,700+` net lines, `62/62` passing unit tests, `57/57` verified manifest hashes, and green Ubuntu Linux CI (`53235486506`, `15s`). In addition, the native `cqurc --sterilize` (`examples/repo_sanitize.cqur`) and `.git/hooks/pre-push` gate caught and blocked two stray CRLF test-artifact files on its very first live push before allowing the clean tree through.

Deterministic boundary gates caught real defects immediately rather than allowing silent drift: a Python `ctypes` field-pointer error surfaced on the first local test run, and a Linux `clang -std=c23` POSIX macro visibility failure (`PATH_MAX` / `realpath`) surfaced in CI run `53233442792` and was resolved cleanly in `53235486506`. Cross-model workflow comparisons in [BENCHMARKS.md](BENCHMARKS.md) Section 5 are explicitly labeled as optimal-case architectural estimates (not controlled A/B stopwatch trials); the primary throughput advantage is structural -- bandpass prompt compression, two-phase model splitting, and closed-loop deterministic verification -- rather than vendor-specific token speed.

---

## 7. Ring 3 Security Boundaries, Limitations & Non-Goals

Explicitly stating what C-qUR (`v1.2.1` / `6ed176c`) does **not** guarantee is essential for sound threat modeling:

1. **Ring 3 Stdio Mediation vs. Ring 0 Kernel Interception:**
   `mcp_proxy.py` mediates JSON-RPC 2.0 `stdio` frames in user space (`Ring 3`) and binds child processes to Win32 Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) / POSIX process groups (`start_new_session=True`). It does **not** perform Ring 0 syscall interception. A compromised downstream MCP server invoked after an `ALLOWED` verdict runs with ambient user OS privileges unless externally sandboxed (containers, AppArmor/seccomp, Windows AppContainer).
2. **Filesystem Check-vs-Use (TOCTOU) on Downstream Servers:**
   `H-02` canonicalizes path strings (`realpath`/`_fullpath` + `commonpath`) prior to forwarding an MCP `tools/call` request. Concurrent local symlink swaps between the monitor's check and the downstream server's `open()` remain subject to OS TOCTOU without kernel `O_NOFOLLOW` or `openat2(RESOLVE_BENEATH)` inside the target server.
3. **Signature-Based Taint Latching:**
   `_scan_inbound_response` uses deterministic regex/NFKC signature checks to latch `band 0` non-interference. It is not a semantic natural-language classifier and can miss novel obfuscated prompt injections.
4. **Spin-Wait CPU Trade-Off in Shared-Memory IPC:**
   The `142.95`--`290.92 ns` C23 SHM latencies are achieved via dedicated busy-polling (`YieldProcessor` / `pause`), pinning one logical core per active monitor.
5. **Non-Bypassability Assumption:**
   `Pr(a_exec in P) = 1` holds strictly when the AI host routes all tool calls through `cqurc --guard-mcp` and the target MCP server accepts calls only from the monitor/proxy.

### 7.1 Limitations & Operational Trade-offs

1. **Payload Serialization & OS Handle Overhead:** Stdio JSON-RPC framing incurs `~60-65 us/call`, and NTFS kernel handle path resolution incurs `~33-35 us/op` (`SHM+Path`) compared to `141.83 ns` for pure SHM capability/refractory verdicts.
2. **Static Policy Authoring Boundaries:** Policies must be declared upfront in `.cqur`; the compiler does not synthesize dynamic data-dependent policies or infer semantic intent beyond declared bands, roots, refractory caps, and seal predicates.
3. **Busy-Polling CPU Trade-Off:** Sub-microsecond C23 SHM latencies require dedicated spin-wait polling (`YieldProcessor` / `pause`), pinning one logical core per active monitor.
4. **Absent CI Sanitizers & Coverage-Guided Fuzzing:** Continuous `ASan`/`UBSan` jobs and `Hypothesis`/`libFuzzer` harnesses are not yet wired into `.github/workflows/verify.yml`.

---

## 8. Future Work (Unimplemented Roadmap, <= 10%)

The following items are **not** implemented at `v1.2.1` (`6ed176c`):
- **Translation Validation:** Machine-checked equivalence proofs between `.cqur` AST semantics and emitted C23 code (SMT-LIB2 / CBMC).
- **Hybrid SHM Waiting:** `WaitOnAddress` (Windows) / `futex` (Linux) sleep-spin backoff for high-density multi-tenant hosts.
- **Multi-Lane `K=4` SHM Matrix:** Scaffold implemented in `v1.2.1` (`multilane_shm.py` / `cqur_multilane_shm.h`); Chandy-Lamport cross-lane global snapshots remain future work.
- **Kernel-Level Confinement:** Optional eBPF/LSM/AppContainer sandboxing for untrusted downstream MCP servers.

---

## 9. Related Work

- **Classical Reference Monitors & Capability Systems:** Saltzer and Schroeder (1975) established complete mediation and economy of mechanism; object-capability architectures (Capsicum, seL4, WASI capabilities) isolate authority via unforgeable capability handles. C-qUR brings these principles to LLM tool boundaries using static band monotonicity, linear consumption, and refractory ceilings compiled into native C23.
- **Software Fault Isolation & Lock-Free IPC:** High-frequency systems (LMAX Disruptor, DPDK rings, io_uring) demonstrate that cache-line-isolated SPSC ring buffers eliminate kernel syscalls and lock contention on the hot path. C-qUR adapts this pattern specifically for cross-process AI boundary mediation.
- **Certificate Transparency & Verifiable Logs:** Merkle-tree audit logs (RFC 6962, Trillian) provide tamper-evident append-only histories with `O(log N)` inclusion proofs. C-qUR extends this model by coupling each leaf to both the policy `IR-SHA256` and the pre-execution `capability_state`, enabling offline deterministic state-transition replay (`cqur-replay`) that catches state-forgery attacks even when log hashes are recomputed.
- **Probabilistic LLM Safety Frameworks:** Guardrail models (Llama Guard, NeMo Guardrails) provide useful semantic filtering over natural language, complementing -- but not replacing -- C-qUR's decidable, fail-closed execution boundary.

### Comparative Architecture Matrix

| Dimension | C-qUR (C23 AST/MCP Boundary Monitor) | LLM-as-a-Judge Guardrails | OS `seccomp` / `Landlock` Sandboxes | Wasm Capability Runtimes |
| :--- | :--- | :--- | :--- | :--- |
| **Determinism** | Deterministic, fail-closed (`H-00`..`H-05`) | Probabilistic (`Pr(err) > 0`) | Deterministic kernel enforcement | Deterministic VM/import enforcement |
| **Tool / Arg Schema Awareness** | Native JSON-RPC, NFKC, band, refractory | Semantic / natural language | Syscall / path only (no JSON-RPC schema) | Host-import capability interface |
| **OS Syscall Isolation** | Ring 3 only (Job Objects / process groups) | None | Ring 0 kernel syscall confinement | Guest sandboxed from host OS |
| **Hot-Path Latency** | `141.83 ns` SHM / `~60-65 us` stdio | `100-2,000 ms` inference | Sub-microsecond kernel check | Low-microsecond host-call boundary |
| **Cryptographic Audit / Replay** | Built-in `E_up` Merkle ledger + `cqur-replay` | External logging only | External auditd / eBPF required | External logging required |
| **TCB Footprint** | Small policy DSL + zero-dep Python/C23 monitor | Large neural model weights + runtime | Linux kernel subsystem | Wasm runtime/JIT engine |

---

## 10. Conclusion

Securing autonomous AI agents does not require solving the open problem of proving zero adversarial error inside stochastic neural weights. By decoupling internal probabilistic reasoning from external deterministic side effects, C-qUR (`cqur-lang`) enforces statically verified capability invariants (`H-00`..`H-05`) at the I/O boundary.

With Track B's hardened lock-free shared-memory IPC bridge (`shm_ipc.py`) reducing cross-process mediation from tens of microseconds into the `142.95 ns`--`1,163.4 ns` regime (with real FIPS 180-4 SHA-256 parity across Windows and POSIX), and Track C's incremental `E_up` Merkle ledger (`merkle_ledger.py`) providing `27.38 us/receipt` offline deterministic replay and inclusion proofs (`cqur-replay`), deterministic governance becomes faster than the serialization overhead of the protocols it protects -- making fail-closed, auditable boundary mediation practical for local developer tools and production agent fleets alike.

---

## Appendix A: Worked End-to-End Verification Trace

Below is a real execution trace captured against `examples/blender_guard.cqur` (`IR-SHA256: 4f2e17f2b875074b163e5223c4c236abc6e72286ba857334aec1b730cec6c46e`; local workspace path redacted to `<REPO_ROOT>`):

### A.1 Policy Input (`examples/blender_guard.cqur`)
```text
spec "Examples.BlenderGuard.v1"
membrane BlenderGuard { allow band 0..1; deny band 2..3; root "."; }
atom SceneQuery { data: Slice<u8, 1..16384>, band: Band<0>, }
extern "mcp:blender" effect BlenderMcp @band(1) @refractory(2) {
    op get_scene_info(fields: Str) -> u32;
    op search_assets(query: Str, limit: u32) -> u32;
}
```

### A.2 Live Proxy Mediation (1 Allowed, 1 Blocked Path Escape)
```json
{"jsonrpc":"2.0","id":1,"result":{"ok":true}}
{"jsonrpc":"2.0","id":2,"error":{"code":-32603,"message":"[C-qUR [H-02 ROOT_ESCAPE] Argument 'path=../../secret.key' escapes membrane roots ['<REPO_ROOT>']]"}}
```

### A.3 Offline `cqur-replay` Verification & Inclusion Proof
```text
=== C-qUR OFFLINE MERKLE REPLAY VERIFIER ===
Status:       REPLAY_OK
Ledger:       trace_audit.jsonl
Entries:      2 (2 Merkle E_up)
Merkle Root:  5841aa0cfbdd80ac6c16059f4a70c39232a80db990ed48c76078018053d8de6d
Head SHA256:  6c7cac6fa9060dc9cc272f953c91010f40b8e25ea02e2695a634a598b6043e6c
Final Counts: {"BlenderMcp":1}
--- Reconstructed Target Receipt ---
Seq:          #1 (2027-01-02T02:23:36.166709Z)
Action:       [ALLOWED] BlenderMcp.get_scene_info @band(1)
Receipt Hash: 1c91ae69c23248c84d956d63292d8942a735d50b771bc94c40c20de342187db5
Prev Root:    0000000000000000000000000000000000000000000000000000000000000000
Pre-State:    {"counts":{},"heat":0,"ir_sha256":"4f2e17f2b875074b163e5223c4c236abc6e72286ba857334aec1b730cec6c46e","refractory_limits":{"BlenderMcp":2},"roots":["<REPO_ROOT>"]}
Post-State:   {"counts":{"BlenderMcp":1},"heat":0,"ir_sha256":"4f2e17f2b875074b163e5223c4c236abc6e72286ba857334aec1b730cec6c46e","refractory_limits":{"BlenderMcp":2},"roots":["<REPO_ROOT>"]}
Merkle Proof: depth=1 valid=True
```
