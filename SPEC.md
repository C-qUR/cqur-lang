# C-qUR Language Formal Specification (`SPEC.md`)

**Version:** 1.2 (`02715b3`) -- January 2027
**Scope:** Compiled declarative policy DSL and deterministic user-space (Ring 3) stdio/SHM MCP reference monitor (not a general-purpose programming language, OS kernel module, or neural model).
**Canonical IR Schema:** `C-qUR-IR.v0.1`
**SHM Binary ABI:** `CQUR_SHM_MAGIC = 0x52555143`, version `1`, `33,152` bytes
**Audit Ledger Schema:** `C-qUR-Merkle.v1`
**Encoding:** Strict 7-bit ASCII (`0x00`-`0x7F`), LF line endings (`\n`)

---

## 1. Lexical Rules (`lexer.py`, `tokens.py`)

Every `.cqur` source file must contain strictly 7-bit ASCII bytes (`ord(ch) <= 127`). Any byte `> 0x7F` triggers `[H-00 LEX_ERROR]`.

- **Whitespace:** ` `, `\t`, `\r`, `\n` (ignored; `\n` increments line counter).
- **Line Comments:** `//` through end of line.
- **Literals:**
  - `STRING`: double-quoted ASCII string supporting escapes `\n`, `\t`, `\\`, `\"`.
  - `INT`: non-empty sequence of decimal digits `[0-9]+`.
- **Identifiers:** `[A-Za-z_][A-Za-z0-9_]*` (contextual keywords permitted as atom field names).
- **Keywords (`tokens.py`):**
  `spec`, `membrane`, `atom`, `arena`, `verb`, `effect`, `intake`, `observe`, `seal`,
  `allow`, `deny`, `band`, `root`, `op`, `linear`, `requires`, `ensures`, `let`,
  `return`, `perform`, `extern`.
- **Symbols (`tokens.py`):**
  `|>`, `&&`, `||`, `->`, `..`, `<=`, `>=`, `==`, `!=`,
  `@`, `{`, `}`, `(`, `)`, `<`, `>`, `:`, `;`, `,`, `.`, `=`, `?`.

---

## 2. Formal EBNF Grammar (`parser.py`)

```ebnf
program        ::= "spec" STRING decl* EOF ;
decl           ::= membrane_decl | atom_decl | effect_decl | intake_decl | verb_decl ;

membrane_decl  ::= "membrane" IDENT "{" membrane_rule* "}" ;
membrane_rule  ::= ( "allow" | "deny" ) "band" INT ( ".." INT )? ";"
                 | "root" STRING ";" ;

atom_decl      ::= "atom" IDENT "{" atom_field* "}" ;
atom_field     ::= ( KW | IDENT ) ":" type_expr ","? ;

effect_decl    ::= ( "extern" STRING )? "effect" IDENT effect_attr* "{" effect_op* "}" ;
effect_attr    ::= "@" ( "band" "(" INT ")" | "refractory" "(" INT ")" ) ;
effect_op      ::= "op" IDENT "(" param_list? ")" "->" type_expr ";" ;
param_list     ::= param ( "," param )* ;
param          ::= IDENT ":" type_expr ;

intake_decl    ::= "intake" IDENT "(" IDENT ":" "Arg" "<" INT ">" ")" "->" IDENT uses_attr? ;
uses_attr      ::= "@" "uses" "(" ident_list? ")" ;
ident_list     ::= IDENT ( "," IDENT )* ;

verb_decl      ::= "verb" IDENT "(" verb_params? ")" "->" type_expr verb_attr* "{" pipe_expr? "}" ;
verb_params    ::= verb_param ( "," verb_param )* ;
verb_param     ::= IDENT ":" "linear"? type_expr ;
verb_attr      ::= "@" "band" "(" INT ")" | uses_attr ;

pipe_expr      ::= IDENT ( "|>" pipe_stage )* ;
pipe_stage     ::= "observe" "(" IDENT ")"
                 | "seal" "(" seal_expr ")"
                 | "perform" IDENT "." IDENT "(" call_args? ")"
                 | IDENT ;
call_args      ::= arg ( "," arg )* ;
arg            ::= STRING | INT | IDENT ;

seal_expr      ::= seal_clause ( ( "&&" | "||" ) seal_clause )* ;
seal_clause    ::= ( "heat" | "bytes" | "band" ) ( "<=" | ">=" | "==" | "!=" | "<" | ">" ) INT ;

type_expr      ::= IDENT ( "<" type_arg+ ">" )? ;
```

---

## 3. Static & Runtime Invariants (`H-00` through `H-05`)

- **`H-00` Lexical & Syntactic Boundary (`lexer.py`, `parser.py`):**
  Strict 7-bit ASCII input (`LEX_ERROR`), mandatory `spec` header, deterministic LL(1) parse (`PARSE_ERROR`).
- **`H-01` Bandpass Monotonicity & Canonical Tool Identity (`bandpass_checker.py`, `mcp_proxy.py`, `shm_ipc.py`):**
  - Static: for every verb `v` calling `transform callee`, `callee.band <= v.band` (`VERB_BAND_ESCALATION`); for every `perform E.op(...)`, `E.band <= v.band` (`BAND_ESCALATION`).
  - Runtime: tool name must be non-NUL and invariant under `NFKC` normalization (and printable 7-bit ASCII in C23 SHM); unlisted tools are denied (`CANONICAL_DENY`, `H-01/H-02 DENIED`, `H-01_CANONICAL_DENY`).
- **`H-02` Default-Deny Capability Scoping & Root Containment (`bandpass_checker.py`, `hopper_runner.py`, `mcp_proxy.py`, `c23_runtime.py`, `shm_ipc.py`):**
  - `_membrane_permits(M, b)` initializes `allowed = False`; matching `allow band lo..hi` sets `True`; matching `deny band lo..hi` immediately returns `False` (deny-overrides-allow).
  - Statically checks: `UNKNOWN_ATOM`, `INVALID_TYPE_BOUNDS`, `INTAKE_MEMBRANE_DENIED`, `UNDECLARED_CAPABILITY`, `UNKNOWN_EFFECT`, `MISSING_USES_EFFECT`, `UNKNOWN_EFFECT_OP`, `EFFECT_ARITY_MISMATCH`, `UNBOUND_EFFECT_ARG`, `MEMBRANE_DENIED`.
  - Runtime/C23 checks: recursive path extraction, `file://` URI decoding, `realpath`/`_fullpath` + `commonpath` containment with boundary separator check, NUL-byte rejection (`NULL_BYTE_INJECTION`, `H-02_NULL_BYTE`), sibling-prefix escape rejection (`ROOT_ESCAPE`, `H-02_ROOT_ESCAPE`), and intake byte bounds (`INTAKE_SIZE`).
- **`H-03` Refractory Rate Ceilings (`bandpass_checker.py`, `hopper_runner.py`, `mcp_proxy.py`, `shm_ipc.py`):**
  Static per-verb and runtime per-session call counts for effect `E` satisfy `count(E) <= E.@refractory(N)` (`REFRACTORY_EXCEEDED`, `REFRACTORY_RUNTIME`, `H-03 REFRACTORY`, `H-03_REFRACTORY`).
- **`H-04` Seal Boundary Crossing (`bandpass_checker.py`, `seal_compiler.py`, `hopper_runner.py`):**
  Any verb declaring a `linear` parameter or invoking `perform` must include a `seal(...)` stage (`UNSEALED_BOUNDARY`). Clauses are restricted to `{heat, bytes, band}` (`INVALID_SEAL_PREDICATE`) and must evaluate to True at exit (`SEAL_REJECTED`).
- **`H-05` Linear Resource Consumption (`bandpass_checker.py`):**
  At most one `linear` parameter per verb (`LINEAR_MULTI_PARAM`); must enter as stage 0 `source` (`LINEAR_UNCONSUMED`); must terminate on `seal` or `transform` (`LINEAR_DANGLING_BORROW`).

---

## 4. Canonical IR Schema (`C-qUR-IR.v0.1`)

`verify_and_lower` produces:
```json
{
  "ir_version": "C-qUR-IR.v0.1",
  "spec_id": "<string>",
  "membranes": [ ... ],
  "atoms": [ ... ],
  "effects": [ ... ],
  "intakes": [ ... ],
  "verbs": [ ... ],
  "ir_sha256": "<64-hex SHA-256 of canonical ASCII JSON without ir_sha256>"
}
```
Canonicalization uses `json.dumps(ir_body, sort_keys=True, separators=(",", ":")).encode("ascii")`.

---

## 5. Lock-Free Shared-Memory Binary ABI (`shm_ipc.py`)

Total region size: `33,152` bytes (`384 + 64 * 384 + 64 * 128`).
- `cqur_shm_header_t` (`384` bytes = 6 x 64-byte cache lines):
  `magic` (`0x52555143`), `version` (`1`), `ring_slots` (`64`), `req_slot_size` (`384`),
  `resp_slot_size` (`128`), `monitor_ready`, `shutdown_flag`, `ring_fault`,
  `total_requests`, `total_denied`, cache-line-isolated `req_head`, `req_tail`,
  `resp_head`, `resp_tail`, and `ir_sha256[64]`.
- `cqur_req_slot_t` (`384` bytes): `seq_id(8)`, `flags(4)`, `tool_len(4)`, `path_len(4)`,
  `arg_bytes(4)`, `tool_name[64]`, `path_arg[256]`, `reserved[40]`.
- `cqur_resp_slot_t` (`128` bytes): `seq_id(8)`, `decision(4)`, `band(4)`,
  `remaining_refractory(4)`, `heat(4)`, `monitor_ns(8)`, `receipt_sha256[64]`, `reason[32]`.
- **Flags:** `FLAG_HAS_PATH = 1`, `FLAG_WITH_RECEIPT = 2`, `FLAG_PATH_CHECK_ONLY = 4`.
- **Decisions:** `0 ALLOW`, `1 DENY_TOOL`, `2 DENY_ROOT_ESCAPE`, `3 DENY_REFRACTORY`,
  `4 DENY_CANONICAL`, `5 DENY_BAND`, `6 DENY_RING_FAULT`.
- **Receipt Hashing:** Real FIPS 180-4 SHA-256 on all platforms (Windows CNG `BCrypt`;
  POSIX self-contained pure-C23 implementation, zero external dependencies).

---

## 6. Ascending Merkle-Chained Ledger (`C-qUR-Merkle.v1`, `merkle_ledger.py`)

For each entry `k >= 1` (`prev_root = "0" * 64` at genesis):
```text
action_hash_k  = SHA-256(canonical_json({arguments, band, effect, tool, verdict}))
receipt_hash_k = SHA-256(prev_root || "|" || ir_sha256 || "|" || canonical_json(capability_state_k) || "|" || action_hash_k || "|" || timestamp_k)
merkle_root_k  = E_up_binary_merkle([receipt_hash_1 .. receipt_hash_k])
```
- **Domain Separation:** `leaf:<receipt_hash>` and `node:<left>:<right>` (trailing odd node duplicated).
- **Pre/Post State Continuity:** Every `ALLOWED` entry increments `counts[effect]` by 1; `DENIED`, `ROOT_ESCAPE`, `REFRACTORY`, and `SEALED` leave allowed counts unchanged. Offline `cqur-replay` detects forged resets even if all entry hashes are recomputed (`Capability state drift`).
- **Inclusion Proofs:** `O(log N)` sibling-path proofs verified via `verify_merkle_proof`.
