"""Ascending Merkle-Chained Execution Ledger (E_up) and Offline Replay Verifier.

Each receipt commits:
    receipt_hash = SHA-256(
        prev_root || "|" || ir_sha256 || "|" || canonical_json(capability_state)
        || "|" || action_hash || "|" || timestamp
    )
and folds upward into an ascending binary Merkle tree (E_up) yielding the
rolling `merkle_root` exposed in every receipt log entry.

Also provides `cqur-replay` offline verification, O(log N) Merkle inclusion
proofs, and deterministic reconstruction of pre-execution capability state.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

GENESIS_ROOT = "0" * 64
LEDGER_VERSION = "C-qUR-Merkle.v1"
_LEDGER_TAIL_CACHE: Dict[str, Tuple[int, int, int, str, str, Any, Dict[str, int]]] = {}


class _IncrementalMerkleTree:
    """O(log N) frontier accumulator yielding the exact binary Merkle root of compute_merkle_root."""

    def __init__(self, frontier: Optional[List[Optional[str]]] = None):
        self.frontier: List[Optional[str]] = list(frontier) if frontier else []

    def copy(self) -> "_IncrementalMerkleTree":
        return _IncrementalMerkleTree(self.frontier)

    def append(self, receipt_hash: str) -> str:
        node = _merkle_leaf_node(receipt_hash)
        lvl = 0
        while True:
            if lvl == len(self.frontier):
                self.frontier.append(node)
                break
            if self.frontier[lvl] is None:
                self.frontier[lvl] = node
                break
            left = self.frontier[lvl]
            assert left is not None
            self.frontier[lvl] = None
            node = _merkle_parent_node(left, node)
            lvl += 1
        return self.root()

    def root(self) -> str:
        top = len(self.frontier) - 1
        while top >= 0 and self.frontier[top] is None:
            top -= 1
        if top < 0:
            return GENESIS_ROOT
        first = 0
        while self.frontier[first] is None:
            first += 1
        acc = self.frontier[first]
        assert acc is not None
        if first == top:
            return acc
        acc = _merkle_parent_node(acc, acc)
        for lvl in range(first + 1, top + 1):
            cur = self.frontier[lvl]
            if cur is not None:
                acc = _merkle_parent_node(cur, acc)
            else:
                acc = _merkle_parent_node(acc, acc)
        return acc


class MerkleLedgerError(RuntimeError):
    """Raised when Merkle ledger integrity, state continuity, or replay fails."""


def canonical_json(obj: Any) -> str:
    """Serialize obj to deterministic canonical ASCII JSON."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def utc_timestamp() -> str:
    """Return a strict 7-bit ASCII ISO-8601 UTC timestamp with microsecond precision."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def compute_action_hash(
    effect: str,
    tool: str,
    band: int,
    arguments: Dict[str, Any],
    verdict: str,
) -> str:
    """Compute SHA-256 over the canonical action descriptor."""
    payload = {
        "arguments": arguments,
        "band": int(band),
        "effect": str(effect),
        "tool": str(tool),
        "verdict": str(verdict),
    }
    return hashlib.sha256(canonical_json(payload).encode("ascii")).hexdigest()


def compute_receipt_hash(
    prev_root: str,
    ir_sha256: str,
    capability_state: Dict[str, Any],
    action_hash: str,
    timestamp: str,
) -> str:
    """Commit SHA-256(prev_root || ir_sha256 || capability_state || action_hash || timestamp)."""
    preimage = "|".join([
        str(prev_root),
        str(ir_sha256),
        canonical_json(capability_state),
        str(action_hash),
        str(timestamp),
    ]).encode("ascii")
    return hashlib.sha256(preimage).hexdigest()


def _merkle_leaf_node(receipt_hash: str) -> str:
    return hashlib.sha256(f"leaf:{receipt_hash}".encode("ascii")).hexdigest()


def _merkle_parent_node(left: str, right: str) -> str:
    return hashlib.sha256(f"node:{left}:{right}".encode("ascii")).hexdigest()


def compute_merkle_root(receipt_hashes: List[str]) -> str:
    """Compute the ascending binary Merkle root (E_up) over ordered receipt hashes."""
    if not receipt_hashes:
        return GENESIS_ROOT
    level = [_merkle_leaf_node(h) for h in receipt_hashes]
    while len(level) > 1:
        nxt: List[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if (i + 1) < len(level) else left
            nxt.append(_merkle_parent_node(left, right))
        level = nxt
    return level[0]


def build_merkle_proof(receipt_hashes: List[str], index: int) -> List[Dict[str, str]]:
    """Build an O(log N) Merkle inclusion proof for receipt_hashes[index]."""
    if index < 0 or index >= len(receipt_hashes):
        raise MerkleLedgerError(f"Merkle proof index {index} out of range (0..{len(receipt_hashes) - 1})")
    level = [_merkle_leaf_node(h) for h in receipt_hashes]
    proof: List[Dict[str, str]] = []
    idx = index
    while len(level) > 1:
        if idx % 2 == 0:
            sib = level[idx + 1] if (idx + 1) < len(level) else level[idx]
            proof.append({"side": "right", "hash": sib})
        else:
            sib = level[idx - 1]
            proof.append({"side": "left", "hash": sib})
        nxt: List[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if (i + 1) < len(level) else left
            nxt.append(_merkle_parent_node(left, right))
        level = nxt
        idx //= 2
    return proof


def verify_merkle_proof(receipt_hash: str, proof: List[Dict[str, str]], expected_root: str) -> bool:
    """Verify an O(log N) Merkle inclusion proof against expected_root."""
    cur = _merkle_leaf_node(receipt_hash)
    for step in proof:
        side = step.get("side")
        sib = step.get("hash", "")
        if side == "right":
            cur = _merkle_parent_node(cur, sib)
        elif side == "left":
            cur = _merkle_parent_node(sib, cur)
        else:
            return False
    return cur == expected_root


def _default_verdict(effect_name: str, tool_name: str) -> str:
    if effect_name == "SEAL":
        return "SEALED"
    if effect_name == "DENIED" or tool_name.startswith("SHM:"):
        return "DENIED"
    if tool_name.startswith("BLOCKED:"):
        return "ROOT_ESCAPE"
    if tool_name.startswith("REFRACTORY:"):
        return "REFRACTORY"
    return "ALLOWED"


def _normalize_capability_state(capability_state: Optional[Dict[str, Any]], ir_sha256: str) -> Dict[str, Any]:
    src = capability_state or {}
    counts_raw = src.get("counts", {})
    counts = {str(k): int(v) for k, v in sorted(counts_raw.items())} if isinstance(counts_raw, dict) else {}
    limits_raw = src.get("refractory_limits", {})
    limits = {str(k): int(v) for k, v in sorted(limits_raw.items())} if isinstance(limits_raw, dict) else {}
    roots_raw = src.get("roots", [])
    roots = [str(r) for r in roots_raw] if isinstance(roots_raw, list) else []
    out: Dict[str, Any] = {
        "counts": counts,
        "heat": int(src.get("heat", 0)),
        "ir_sha256": str(src.get("ir_sha256", ir_sha256)),
        "refractory_limits": limits,
        "roots": roots,
    }
    if src.get("shm_receipt"):
        out["shm_receipt"] = str(src["shm_receipt"])
    if "taint_latched" in src:
        out["taint_latched"] = bool(src["taint_latched"])
    return out


def _advance_capability_state(
    pre_state: Dict[str, Any],
    effect: str,
    verdict: str,
) -> Dict[str, Any]:
    """Deterministically derive expected post-execution capability state from pre_state."""
    nxt_counts = dict(pre_state.get("counts", {}))
    nxt_heat = int(pre_state.get("heat", 0))
    if verdict == "ALLOWED" and effect not in ("DENIED", "SEAL"):
        nxt_counts[effect] = int(nxt_counts.get(effect, 0)) + 1
    return {
        "counts": nxt_counts,
        "heat": nxt_heat,
        "ir_sha256": pre_state.get("ir_sha256", ""),
        "refractory_limits": dict(pre_state.get("refractory_limits", {})),
        "roots": list(pre_state.get("roots", [])),
    }


def append_merkle_receipt(
    audit_path: Optional[str],
    ir_sha256: str,
    effect_name: str,
    tool_name: str,
    band: int,
    arguments: Dict[str, Any],
    capability_state: Optional[Dict[str, Any]] = None,
    verdict: Optional[str] = None,
    timestamp: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Append an ascending Merkle-chained E_up receipt to audit_path and return the record."""
    if not audit_path:
        return None
    ap = Path(audit_path)
    ap.parent.mkdir(parents=True, exist_ok=True)
    lock_path = ap.with_suffix(ap.suffix + ".lock")
    lock_fd: Optional[int] = None
    for _ in range(50):
        try:
            lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            break
        except FileExistsError:
            try:
                if time.time() - lock_path.stat().st_mtime > 10.0:
                    lock_path.unlink(missing_ok=True)
                    continue
            except OSError:
                pass
            time.sleep(0.01)
    try:
        cache_key = str(ap.resolve())
        prev_entry_sha = GENESIS_ROOT
        prev_root = GENESIS_ROOT
        seq = 1
        tree = _IncrementalMerkleTree()
        inferred_counts: Dict[str, int] = {}

        if ap.exists():
            st = ap.stat()
            cached = _LEDGER_TAIL_CACHE.get(cache_key)
            if cached and cached[0] == st.st_size and cached[1] == st.st_mtime_ns:
                _, _, seq, prev_entry_sha, prev_root, cached_tree, cached_counts = cached
                tree = cached_tree.copy()
                inferred_counts = dict(cached_counts)
            else:
                existing = [ln for ln in ap.read_text(encoding="utf-8").splitlines() if ln.strip()]
                for ln in existing:
                    row = json.loads(ln)
                    prev_entry_sha = str(row["entry_sha256"])
                    seq = int(row["seq"]) + 1
                    if "receipt_hash" in row:
                        prev_root = tree.append(str(row["receipt_hash"]))
                    else:
                        prev_root = tree.append(prev_entry_sha)
                    row_verdict = row.get("verdict") or _default_verdict(str(row.get("effect", "")), str(row.get("tool", "")))
                    if row_verdict == "ALLOWED" and row.get("effect") not in ("DENIED", "SEAL"):
                        eff_k = str(row["effect"])
                        inferred_counts[eff_k] = inferred_counts.get(eff_k, 0) + 1

        resolved_verdict = verdict or _default_verdict(effect_name, tool_name)
        ts = timestamp or utc_timestamp()
        if capability_state is None:
            cap_state = _normalize_capability_state({"counts": inferred_counts, "ir_sha256": ir_sha256}, ir_sha256)
        else:
            cap_state = _normalize_capability_state(capability_state, ir_sha256)

        action_hash = compute_action_hash(effect_name, tool_name, band, arguments, resolved_verdict)
        receipt_hash = compute_receipt_hash(prev_root, ir_sha256, cap_state, action_hash, ts)
        merkle_root = tree.append(receipt_hash)

        rec: Dict[str, Any] = {
            "ledger_version": LEDGER_VERSION,
            "seq": seq,
            "timestamp": ts,
            "ir_sha256": ir_sha256,
            "effect": effect_name,
            "tool": tool_name,
            "band": int(band),
            "verdict": resolved_verdict,
            "arguments": arguments,
            "capability_state": cap_state,
            "action_hash": action_hash,
            "prev_root": prev_root,
            "receipt_hash": receipt_hash,
            "merkle_root": merkle_root,
            "prev_sha256": prev_entry_sha,
        }
        rec["entry_sha256"] = hashlib.sha256(
            json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

        with ap.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n")
        st_after = ap.stat()
        next_counts = dict(cap_state.get("counts", {}))
        if resolved_verdict == "ALLOWED" and effect_name not in ("DENIED", "SEAL"):
            next_counts[effect_name] = next_counts.get(effect_name, 0) + 1
        _LEDGER_TAIL_CACHE[cache_key] = (
            st_after.st_size,
            st_after.st_mtime_ns,
            seq + 1,
            rec["entry_sha256"],
            merkle_root,
            tree.copy(),
            next_counts,
        )
        return rec
    finally:
        if lock_fd is not None:
            os.close(lock_fd)
            try:
                lock_path.unlink(missing_ok=True)
            except OSError:
                pass


def _resolve_expected_root(expect_root: str) -> str:
    p = Path(expect_root)
    val = p.read_text(encoding="ascii").strip() if p.is_file() else expect_root.strip()
    if not _is_hex_hash(val):
        raise MerkleLedgerError(f"Invalid expected Merkle root anchor: {expect_root}")
    return val.lower()


def verify_merkle_ledger(
    audit_path: str,
    policy_ir: Optional[Dict[str, Any]] = None,
    expect_root: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify full Merkle ledger integrity, state transitions, and optional policy lock.

    Supports both Track C Merkle-chained logs (C-qUR-Merkle.v1) and legacy
    linear-chained v0 audit logs for backward compatibility.
    """
    ap = Path(audit_path)
    if not ap.exists():
        raise MerkleLedgerError(f"Audit ledger not found: {audit_path}")

    lines = [ln for ln in ap.read_text(encoding="utf-8").splitlines() if ln.strip()]
    prev_entry_sha = GENESIS_ROOT
    prev_root = GENESIS_ROOT
    receipt_hashes: List[str] = []
    tree = _IncrementalMerkleTree()
    expected_counts: Optional[Dict[str, int]] = None
    records: List[Dict[str, Any]] = []
    merkle_entries = 0
    prev_ts: Optional[str] = None
    seen_taint_latch = False

    policy_ir_sha = policy_ir["ir_sha256"] if policy_ir else None
    policy_limits = (
        {e["name"]: int(e["refractory"]) for e in policy_ir.get("effects", [])}
        if policy_ir
        else {}
    )
    policy_tools: Dict[str, Tuple[str, int]] = {}
    if policy_ir:
        from policy_core import resolve_ir_policy
        for tname, tinfo in resolve_ir_policy(policy_ir)["tools"].items():
            policy_tools[tname] = (tinfo["effect"], int(tinfo["band"]))

    for idx, raw in enumerate(lines, 1):
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise MerkleLedgerError(f"Malformed JSON at line {idx}: {exc}") from exc
        if not isinstance(rec, dict) or "entry_sha256" not in rec:
            raise MerkleLedgerError(f"Missing entry_sha256 at line {idx}")

        seq = rec.get("seq")
        if seq != idx:
            raise MerkleLedgerError(f"Sequence discontinuity at line {idx}: expected seq {idx}, got {seq}")

        got_entry_sha = rec["entry_sha256"]
        if rec.get("prev_sha256") != prev_entry_sha:
            raise MerkleLedgerError(f"Audit chain broken at seq {seq}")

        check_obj = {k: v for k, v in rec.items() if k != "entry_sha256"}
        calc_entry_sha = hashlib.sha256(
            json.dumps(check_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if calc_entry_sha != got_entry_sha:
            raise MerkleLedgerError(f"Audit hash tampered at seq {seq}")

        if policy_ir_sha and rec.get("ir_sha256") != policy_ir_sha:
            raise MerkleLedgerError(
                f"Policy IR mismatch at seq {seq}: ledger={rec.get('ir_sha256')} != policy={policy_ir_sha}"
            )

        if rec.get("ledger_version") == LEDGER_VERSION or "merkle_root" in rec:
            merkle_entries += 1
            for req_field in ("timestamp", "verdict", "capability_state", "action_hash", "prev_root", "receipt_hash", "merkle_root"):
                if req_field not in rec:
                    raise MerkleLedgerError(f"Missing Merkle field '{req_field}' at seq {seq}")

            if rec["prev_root"] != prev_root:
                raise MerkleLedgerError(
                    f"Merkle prev_root broken at seq {seq}: expected {prev_root[:16]}, got {str(rec['prev_root'])[:16]}"
                )

            calc_action = compute_action_hash(
                rec["effect"], rec["tool"], int(rec["band"]), rec["arguments"], rec["verdict"]
            )
            if calc_action != rec["action_hash"]:
                raise MerkleLedgerError(f"Action hash tampered at seq {seq}")

            cap_state = rec["capability_state"]
            if not isinstance(cap_state, dict):
                raise MerkleLedgerError(f"Malformed capability_state at seq {seq}")

            # Verify deterministic pre-execution capability count continuity across steps
            rec_counts = {str(k): int(v) for k, v in cap_state.get("counts", {}).items()}
            if expected_counts is not None and rec_counts != expected_counts:
                raise MerkleLedgerError(
                    f"Capability state drift at seq {seq}: expected pre-counts {expected_counts}, got {rec_counts}"
                )

            if policy_ir and rec["verdict"] == "ALLOWED" and rec["effect"] not in ("DENIED", "SEAL"):
                tname = str(rec.get("tool", ""))
                if tname not in policy_tools:
                    raise MerkleLedgerError(
                        f"Offline policy replay violation at seq {seq}: tool '{tname}' is not permitted by policy"
                    )
                exp_eff, exp_band = policy_tools[tname]
                if int(rec.get("band", -1)) != exp_band:
                    raise MerkleLedgerError(
                        f"Offline policy replay violation at seq {seq}: tool '{tname}' band {rec.get('band')} != policy band {exp_band}"
                    )

            if policy_limits and rec["verdict"] == "ALLOWED" and rec["effect"] in policy_limits:
                post_count = rec_counts.get(rec["effect"], 0) + 1
                if post_count > policy_limits[rec["effect"]]:
                    raise MerkleLedgerError(
                        f"Offline policy replay violation at seq {seq}: {rec['effect']} count {post_count} > refractory {policy_limits[rec['effect']]}"
                    )

            calc_receipt = compute_receipt_hash(
                prev_root, rec["ir_sha256"], cap_state, calc_action, str(rec["timestamp"])
            )
            if calc_receipt != rec["receipt_hash"]:
                raise MerkleLedgerError(f"Receipt commitment tampered at seq {seq}")

            ts_str = str(rec["timestamp"])
            if prev_ts is not None and ts_str < prev_ts:
                raise MerkleLedgerError(f"Temporal monotonicity violation at seq {seq}: {ts_str} < {prev_ts}")
            prev_ts = ts_str

            if (
                seen_taint_latch
                and rec["verdict"] == "ALLOWED"
                and rec["effect"] not in ("DENIED", "SEAL", "INBOUND_GUARD")
                and int(rec.get("band", 0)) > 0
            ):
                raise MerkleLedgerError(
                    f"Causal taint-latch violation at seq {seq}: ALLOWED band {rec.get('band')} after TAINT_FLAGGED"
                )
            if rec["verdict"] in ("TAINT_FLAGGED", "TAINT_LATCHED"):
                seen_taint_latch = True

            receipt_hashes.append(calc_receipt)
            calc_root = tree.append(calc_receipt)
            if calc_root != rec["merkle_root"]:
                raise MerkleLedgerError(
                    f"Merkle root mismatch at seq {seq}: expected {calc_root[:16]}, got {str(rec['merkle_root'])[:16]}"
                )
            prev_root = calc_root
            post_state = _advance_capability_state(cap_state, rec["effect"], rec["verdict"])
            expected_counts = post_state["counts"]
        else:
            if merkle_entries > 0:
                raise MerkleLedgerError(
                    f"Ledger downgrade rejected at seq {seq}: legacy v0 entry inside v1 Merkle ledger"
                )
            receipt_hashes.append(got_entry_sha)
            prev_root = tree.append(got_entry_sha)

        prev_entry_sha = got_entry_sha
        records.append(rec)

    final_state = (
        _advance_capability_state(
            records[-1].get("capability_state", {"counts": {}, "heat": 0, "ir_sha256": records[-1].get("ir_sha256", ""), "refractory_limits": {}, "roots": []}),
            records[-1].get("effect", ""),
            records[-1].get("verdict", _default_verdict(records[-1].get("effect", ""), records[-1].get("tool", ""))),
        )
        if records
        else {"counts": {}, "heat": 0, "ir_sha256": "", "refractory_limits": {}, "roots": []}
    )

    if expect_root is not None:
        exp = _resolve_expected_root(expect_root)
        if not prev_root.lower().startswith(exp):
            raise MerkleLedgerError(
                f"ANCHOR_MISMATCH: expected root prefix {exp}, got {prev_root}"
            )

    return {
        "status": "MERKLE_OK",
        "ledger_path": str(ap),
        "entries": len(records),
        "merkle_entries": merkle_entries,
        "merkle_root": prev_root,
        "head_entry_sha256": prev_entry_sha,
        "receipt_hashes": receipt_hashes,
        "final_capability_state": final_state,
        "records": records,
    }


def _is_hex_hash(val: str) -> bool:
    s = val.strip().lower()
    return 8 <= len(s) <= 64 and all(c in "0123456789abcdef" for c in s)


def _discover_ledger_for_hash(target_hash: str, search_dirs: Optional[List[Path]] = None) -> Path:
    """Locate a JSONL ledger containing target_hash across dynamic local directories."""
    needle = target_hash.strip().lower()
    dirs = search_dirs if search_dirs is not None else [Path.cwd(), Path.home() / ".cqur"]
    candidates: List[Path] = []
    seen = set()
    for d in dirs:
        if not d.exists() or not d.is_dir():
            continue
        for p in sorted(d.glob("*.jsonl")):
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                candidates.append(rp)
    for cand in candidates:
        try:
            text = cand.read_text(encoding="utf-8")
        except OSError:
            continue
        if needle in text.lower():
            return cand
    raise MerkleLedgerError(f"Receipt hash '{target_hash}' not found in searched ledgers")


def replay_receipt(
    target: str,
    receipt_hash: Optional[str] = None,
    policy_ir: Optional[Dict[str, Any]] = None,
    search_dirs: Optional[List[Path]] = None,
    expect_root: Optional[str] = None,
) -> Dict[str, Any]:
    """Deterministically verify ledger and reconstruct pre-execution capability state offline.

    `target` may be either a path to a JSONL receipt ledger or a bare receipt
    hash/prefix (which triggers dynamic lookup across cwd and ~/.cqur).
    """
    target_path = Path(target)
    if target_path.exists() and target_path.is_file():
        ledger_path = target_path
        query_hash = receipt_hash
    elif receipt_hash is None and _is_hex_hash(target):
        ledger_path = _discover_ledger_for_hash(target, search_dirs=search_dirs)
        query_hash = target
    else:
        raise MerkleLedgerError(f"Target ledger or receipt hash not found: {target}")

    verified = verify_merkle_ledger(str(ledger_path), policy_ir=policy_ir, expect_root=expect_root)
    result: Dict[str, Any] = {
        "status": "REPLAY_OK",
        "ledger_path": str(ledger_path),
        "entries": verified["entries"],
        "merkle_entries": verified["merkle_entries"],
        "merkle_root": verified["merkle_root"],
        "head_entry_sha256": verified["head_entry_sha256"],
        "final_capability_state": verified["final_capability_state"],
    }

    if query_hash:
        needle = query_hash.strip().lower()
        matches: List[Tuple[int, Dict[str, Any]]] = []
        for idx, rec in enumerate(verified["records"]):
            rh = str(rec.get("receipt_hash", "")).lower()
            eh = str(rec.get("entry_sha256", "")).lower()
            mr = str(rec.get("merkle_root", "")).lower()
            if rh.startswith(needle) or eh.startswith(needle) or mr.startswith(needle):
                matches.append((idx, rec))
        if not matches:
            raise MerkleLedgerError(f"Receipt hash '{query_hash}' not found in {ledger_path}")
        if len(matches) > 1:
            raise MerkleLedgerError(f"Ambiguous receipt hash prefix '{query_hash}' matched {len(matches)} entries")
        idx, rec = matches[0]
        rec_hashes = verified["receipt_hashes"]
        proof = build_merkle_proof(rec_hashes, idx)
        proof_valid = verify_merkle_proof(rec_hashes[idx], proof, verified["merkle_root"])
        if not proof_valid:
            raise MerkleLedgerError(f"Merkle inclusion proof failed for seq {rec.get('seq')}")

        pre_state = rec.get("capability_state", {})
        post_state = _advance_capability_state(
            pre_state,
            str(rec.get("effect", "")),
            str(rec.get("verdict", _default_verdict(str(rec.get("effect", "")), str(rec.get("tool", ""))))),
        )
        result["target_receipt"] = {
            "seq": rec["seq"],
            "timestamp": rec.get("timestamp", ""),
            "ir_sha256": rec["ir_sha256"],
            "effect": rec["effect"],
            "tool": rec["tool"],
            "band": rec["band"],
            "verdict": rec.get("verdict", ""),
            "arguments": rec["arguments"],
            "prev_root": rec.get("prev_root", GENESIS_ROOT),
            "action_hash": rec.get("action_hash", ""),
            "receipt_hash": rec.get("receipt_hash", rec["entry_sha256"]),
            "merkle_root_at_seq": rec.get("merkle_root", verified["merkle_root"]),
            "pre_capability_state": pre_state,
            "post_capability_state": post_state,
            "merkle_proof": proof,
            "merkle_proof_valid": proof_valid,
        }
    return result


def format_replay_report(report: Dict[str, Any]) -> str:
    """Format an offline replay report in strict 7-bit ASCII."""
    lines = [
        "=== C-qUR OFFLINE MERKLE REPLAY VERIFIER ===",
        f"Status:       {report['status']}",
        f"Ledger:       {Path(report['ledger_path']).name}",
        f"Entries:      {report['entries']} ({report['merkle_entries']} Merkle E_up)",
        f"Merkle Root:  {report['merkle_root']}",
        f"Head SHA256:  {report['head_entry_sha256']}",
        f"Final Counts: {canonical_json(report['final_capability_state'].get('counts', {}))}",
    ]
    tr = report.get("target_receipt")
    if tr:
        lines.extend([
            "--- Reconstructed Target Receipt ---",
            f"Seq:          #{tr['seq']} ({tr['timestamp']})",
            f"Action:       [{tr['verdict']}] {tr['effect']}.{tr['tool']} @band({tr['band']})",
            f"Receipt Hash: {tr['receipt_hash']}",
            f"Prev Root:    {tr['prev_root']}",
            f"Pre-State:    {canonical_json(tr['pre_capability_state'])}",
            f"Post-State:   {canonical_json(tr['post_capability_state'])}",
            f"Merkle Proof: depth={len(tr['merkle_proof'])} valid={tr['merkle_proof_valid']}",
        ])
    return "\n".join(lines)


def fold_ledger_checkpoint(
    audit_path: str,
    policy_ir: Optional[Dict[str, Any]] = None,
    expect_root: Optional[str] = None,
) -> Dict[str, Any]:
    """Fold a verified Merkle ledger into a compact high-SNR E_up checkpoint packet."""
    verified = verify_merkle_ledger(audit_path, policy_ir=policy_ir, expect_root=expect_root)
    verdict_counts: Dict[str, int] = {}
    ir_set = set()
    blocked_tools = set()
    taint_events = 0
    for rec in verified["records"]:
        v = str(rec.get("verdict") or _default_verdict(str(rec.get("effect", "")), str(rec.get("tool", ""))))
        verdict_counts[v] = verdict_counts.get(v, 0) + 1
        if rec.get("ir_sha256"):
            ir_set.add(str(rec["ir_sha256"]))
        if v in ("TAINT_FLAGGED", "TAINT_LATCHED"):
            taint_events += 1
        if v in ("DENIED", "ROOT_ESCAPE", "REFRACTORY", "SECRET_EXFIL", "TAINT_LATCHED", "RESPONSE_NULL_BYTE", "RESPONSE_OVERFLOW"):
            blocked_tools.add(str(rec.get("tool", "")))

    body: Dict[str, Any] = {
        "schema": "C-qUR-EupCheckpoint.v1",
        "entries": verified["entries"],
        "merkle_root": verified["merkle_root"],
        "head_entry_sha256": verified["head_entry_sha256"],
        "ir_sha256_set": sorted(ir_set),
        "verdict_counts": dict(sorted(verdict_counts.items())),
        "taint_events": taint_events,
        "blocked_tools": sorted(blocked_tools),
        "final_capability_state": verified["final_capability_state"],
    }
    body["checkpoint_sha256"] = hashlib.sha256(canonical_json(body).encode("ascii")).hexdigest()
    return body


def format_folded_checkpoint(cp: Dict[str, Any]) -> str:
    """Format an E_up folded context checkpoint in strict 7-bit ASCII."""
    return "\n".join([
        "=== C-qUR E_up FOLDED CHECKPOINT (C-qUR-EupCheckpoint.v1) ===",
        f"Entries:         {cp['entries']}",
        f"Merkle Root:     {cp['merkle_root']}",
        f"Checkpoint SHA:  {cp['checkpoint_sha256']}",
        f"Verdicts:        {canonical_json(cp['verdict_counts'])}",
        f"Taint Events:    {cp['taint_events']}",
        f"Blocked Tools:   {canonical_json(cp['blocked_tools'])}",
        f"Final Counts:    {canonical_json(cp['final_capability_state'].get('counts', {}))}",
    ])


def benchmark_merkle_ledger(n_entries: int = 1000) -> Dict[str, Any]:
    """Measure ascending E_up Merkle ledger append and offline cqur-replay verification."""
    import tempfile

    ir_sha = hashlib.sha256(b"C-qUR.TrackC.MerkleBench.v1").hexdigest()
    with tempfile.TemporaryDirectory() as td:
        aud = Path(td) / "bench_merkle.jsonl"
        counts: Dict[str, int] = {}
        t0 = time.perf_counter()
        last_rec: Optional[Dict[str, Any]] = None
        for i in range(1, n_entries + 1):
            pre_state = {
                "counts": dict(counts),
                "heat": 10 + (i % 40),
                "ir_sha256": ir_sha,
                "refractory_limits": {"BlenderMcp": n_entries + 10},
                "roots": ["."],
            }
            last_rec = append_merkle_receipt(
                str(aud),
                ir_sha,
                "BlenderMcp",
                "get_scene_info",
                1,
                {"fields": "name", "seq": i},
                capability_state=pre_state,
                verdict="ALLOWED",
            )
            counts["BlenderMcp"] = counts.get("BlenderMcp", 0) + 1
        append_ms = (time.perf_counter() - t0) * 1000.0

        assert last_rec is not None
        t1 = time.perf_counter()
        rep = replay_receipt(str(aud), receipt_hash=last_rec["receipt_hash"])
        replay_ms = (time.perf_counter() - t1) * 1000.0

    return {
        "entries": n_entries,
        "append_total_ms": round(append_ms, 3),
        "append_us_per_entry": round((append_ms * 1000.0) / n_entries, 2),
        "replay_total_ms": round(replay_ms, 3),
        "replay_us_per_entry": round((replay_ms * 1000.0) / n_entries, 2),
        "merkle_root": rep["merkle_root"],
        "proof_depth": len(rep["target_receipt"]["merkle_proof"]),
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="cqur-replay",
        description="C-qUR Offline Merkle-Chained Receipt Ledger Verifier & State Reconstructor",
    )
    ap.add_argument("target", help="Path to JSONL audit ledger OR receipt hash (prefix or 64-hex)")
    ap.add_argument("receipt", nargs="?", default=None, help="Optional receipt hash/prefix to inspect and prove")
    ap.add_argument("--policy", metavar="CQUR_FILE", help="Optional .cqur policy file to cross-verify IR-SHA256 & limits")
    ap.add_argument("--expect-root", metavar="HASH_OR_FILE", help="Verify final Merkle root matches pinned hash or anchor file")
    ap.add_argument("--anchor-out", metavar="PATH", help="Write verified final Merkle root anchor to PATH")
    ap.add_argument("--fold", action="store_true", help="Emit a compact high-SNR E_up checkpoint packet")
    ap.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output")
    args = ap.parse_args(argv)

    policy_ir = None
    if args.policy:
        from bandpass_checker import verify_and_lower
        from lexer import tokenize
        from parser import Parser

        src = Path(args.policy).read_text(encoding="utf-8")
        policy_ir = verify_and_lower(Parser(tokenize(src)).parse_program())

    try:
        if args.fold:
            cp = fold_ledger_checkpoint(args.target, policy_ir=policy_ir, expect_root=args.expect_root)
            if args.anchor_out:
                Path(args.anchor_out).write_bytes((cp["merkle_root"] + "\n").encode("ascii"))
            if args.as_json:
                print(json.dumps(cp, indent=2, sort_keys=True))
            else:
                print(format_folded_checkpoint(cp))
            return 0
        report = replay_receipt(args.target, receipt_hash=args.receipt, policy_ir=policy_ir, expect_root=args.expect_root)
    except MerkleLedgerError as exc:
        print(f"[C-qUR-REPLAY-ERR] {exc}", file=sys.stderr)
        return 2

    if args.anchor_out:
        Path(args.anchor_out).write_bytes((report["merkle_root"] + "\n").encode("ascii"))

    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_replay_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
