"""Milestone 2: K=4 Non-Bleeding Multi-Lane SHM Matrix & HopperGate Fulcrum.

Provides four disjoint, independent OS shared-memory SPSC ring mappings:
  - Lane 0 (Explore): untrusted intake, band ceiling 0
  - Lane 1 (Verify):  invariant/schema validation, band ceiling 1
  - Lane 2 (Compact): high-SNR folding/attenuation, band ceiling 1
  - Lane 3 (Actuate): external side-effect dispatch, band ceiling 3

Zero mutable state is shared between lanes. All cross-lane transfers must pass
through HopperGateFulcrum, enforcing DAG topology (0 -> 1 -> 2 -> 3),
information-flow non-interference (taint latch containment), H-04 seal heat
limits, and H-05 linear token consumption.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from attenuate import attenuate_ir
from shm_ipc import (
    CQUR_PATH_MAX,
    CQUR_TOOL_MAX,
    DECISION_ALLOW,
    ShmPolicyMonitor,
    ShmRingBridge,
)

LANE_EXPLORE = 0
LANE_VERIFY = 1
LANE_COMPACT = 2
LANE_ACTUATE = 3
LANE_COUNT = 4

LANE_NAMES: Dict[int, str] = {
    LANE_EXPLORE: "Explore",
    LANE_VERIFY: "Verify",
    LANE_COMPACT: "Compact",
    LANE_ACTUATE: "Actuate",
}

LANE_MAX_BANDS: Dict[int, int] = {
    LANE_EXPLORE: 0,
    LANE_VERIFY: 1,
    LANE_COMPACT: 1,
    LANE_ACTUATE: 3,
}

# Strict forward-only DAG edges mediated by HopperGateFulcrum.
ALLOWED_FULCRUM_EDGES: Tuple[Tuple[int, int], ...] = (
    (LANE_EXPLORE, LANE_VERIFY),
    (LANE_VERIFY, LANE_COMPACT),
    (LANE_COMPACT, LANE_ACTUATE),
)

_TAINT_RE = re.compile(
    r"(?i)(ignore (?:all )?previous instructions|<\|im_start\|>|<\|system\|>|\[system override\]|begin system prompt)"
)

_SECRET_RE = re.compile(
    "("
    + "py" + "pi-[A-Za-z0-9_-]{10,}"
    + "|" + "gh" + "p_[A-Za-z0-9]{10,}"
    + "|" + "github_" + "pat_[A-Za-z0-9_]{10,}"
    + "|" + "s" + "k-[A-Za-z0-9]{16,}"
    + "|" + "AK" + "IA[0-9A-Z]{16}"
    + ")"
)


def _scan_payload_taint(payload: str) -> List[str]:
    flags: List[str] = []
    if "\x00" in payload:
        flags.append("NULL_BYTE")
    norm = unicodedata.normalize("NFKC", payload)
    for zw in ("\u200b", "\u200c", "\u200d", "\ufeff", "\u00ad"):
        norm = norm.replace(zw, "")
    for m in _TAINT_RE.findall(norm):
        tag = m.lower()
        if tag not in flags:
            flags.append(tag)
    if _SECRET_RE.search(norm):
        flags.append("SECRET_TOKEN")
    if ".." in norm or "/etc/passwd" in norm.lower() or "system32" in norm.lower():
        flags.append("PATH_ESCAPE")
    return flags


def _receipt_hash(parts: Dict[str, Any]) -> str:
    canon = json.dumps(parts, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(canon).hexdigest()


@dataclass
class LinearFulcrumToken:
    """Single-use capability-bound token consumed upon cross-lane transfer (H-05)."""

    token_id: str
    lane_id: int
    payload: str
    band: int
    heat: int
    tainted: bool
    receipt_sha256: str
    consumed: bool = False


@dataclass
class IsolatedShmLane:
    """Single SPSC shared-memory lane with disjoint OS mapping and private state."""

    lane_id: int
    name: str
    max_band: int
    ir: Dict[str, Any]
    bridge: ShmRingBridge
    monitor: Optional[ShmPolicyMonitor] = None
    taint_latched: bool = False
    active_max_band: int = 0
    heat: int = 10
    sealed_transfers_in: int = 0
    sealed_transfers_out: int = 0
    denied_transfers: int = 0
    receipts: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.active_max_band = self.max_band

    def submit_payload(
        self,
        tool_name: str,
        payload: str,
        requested_band: int = 0,
    ) -> LinearFulcrumToken:
        """Process a payload strictly inside this lane's private state."""
        flags = _scan_payload_taint(payload)
        if "\x00" in tool_name or len(tool_name) >= CQUR_TOOL_MAX or len(payload) >= CQUR_PATH_MAX:
            flags.append("CANONICAL_VIOLATION")

        if flags:
            # Latch ONLY this lane; sibling lanes remain untouched.
            self.taint_latched = True
            self.active_max_band = 0
            self.heat += 100
            self.denied_transfers += 1

        eff_band = min(requested_band, self.active_max_band)
        tainted = bool(flags) or self.taint_latched

        if self.monitor is not None and not tainted and self.bridge.header.monitor_ready == 1:
            verdict = self.bridge.submit_and_wait(tool_name, with_receipt=True)
            allowed = verdict["decision"] == DECISION_ALLOW
            shm_rcpt = verdict.get("receipt_sha256", "")
            if not allowed:
                self.denied_transfers += 1
        else:
            allowed = not tainted and requested_band <= self.active_max_band
            shm_rcpt = ""

        rcpt = _receipt_hash({
            "allowed": allowed,
            "band": eff_band,
            "flags": flags,
            "ir": self.ir["ir_sha256"],
            "lane": self.lane_id,
            "shm": shm_rcpt,
            "tainted": tainted,
        })
        self.receipts.append(rcpt)
        return LinearFulcrumToken(
            token_id=uuid.uuid4().hex,
            lane_id=self.lane_id,
            payload=payload if not tainted else "",
            band=eff_band,
            heat=self.heat,
            tainted=tainted,
            receipt_sha256=rcpt,
        )


class HopperGateFulcrum:
    """Sole cross-lane mediator enforcing DAG topology, non-interference, and H-05."""

    def __init__(self, seal_max_heat: int = 60):
        self.seal_max_heat = seal_max_heat
        self.audit_log: List[Dict[str, Any]] = []

    def transfer(
        self,
        src: IsolatedShmLane,
        dst: IsolatedShmLane,
        token: LinearFulcrumToken,
    ) -> Tuple[bool, str, Optional[LinearFulcrumToken]]:
        """Attempt to transfer a linear token from src lane to dst lane."""
        if token.consumed:
            src.denied_transfers += 1
            return self._deny(src, dst, token, "H-05_DOUBLE_SPEND_DENY")

        if token.lane_id != src.lane_id:
            src.denied_transfers += 1
            return self._deny(src, dst, token, "H-02_LANE_OWNERSHIP_DENY")

        if (src.lane_id, dst.lane_id) not in ALLOWED_FULCRUM_EDGES:
            src.denied_transfers += 1
            return self._deny(src, dst, token, "H-01_LANE_TOPOLOGY_DENY")

        if src.taint_latched or token.tainted:
            src.denied_transfers += 1
            return self._deny(src, dst, token, "H-04_TAINT_BLEED_BLOCKED")

        if token.heat > self.seal_max_heat:
            src.denied_transfers += 1
            return self._deny(src, dst, token, "H-04_UNSEALED_TRANSFER")

        if dst.taint_latched:
            dst.denied_transfers += 1
            return self._deny(src, dst, token, "H-04_DST_TAINT_LATCHED")

        # Consume source linear token (H-05) and mint fresh destination token.
        token.consumed = True
        src.sealed_transfers_out += 1
        dst.sealed_transfers_in += 1

        new_rcpt = _receipt_hash({
            "dst": dst.lane_id,
            "prev": token.receipt_sha256,
            "src": src.lane_id,
            "token": token.token_id,
        })
        dst.receipts.append(new_rcpt)
        self.audit_log.append({
            "verdict": "SEALED",
            "src_lane": src.lane_id,
            "dst_lane": dst.lane_id,
            "token_id": token.token_id,
            "receipt_sha256": new_rcpt,
        })
        out_tok = LinearFulcrumToken(
            token_id=uuid.uuid4().hex,
            lane_id=dst.lane_id,
            payload=token.payload,
            band=min(token.band, dst.active_max_band),
            heat=dst.heat,
            tainted=False,
            receipt_sha256=new_rcpt,
        )
        return True, "FULCRUM_SEALED", out_tok

    def _deny(
        self,
        src: IsolatedShmLane,
        dst: IsolatedShmLane,
        token: LinearFulcrumToken,
        code: str,
    ) -> Tuple[bool, str, None]:
        rcpt = _receipt_hash({
            "code": code,
            "dst": dst.lane_id,
            "src": src.lane_id,
            "token": token.token_id,
        })
        self.audit_log.append({
            "verdict": "DENIED",
            "code": code,
            "src_lane": src.lane_id,
            "dst_lane": dst.lane_id,
            "token_id": token.token_id,
            "receipt_sha256": rcpt,
        })
        return False, code, None


class MultiLaneShmMatrix:
    """K=4 isolated SPSC SHM matrix mediated by HopperGateFulcrum."""

    def __init__(
        self,
        base_ir: Dict[str, Any],
        work_dir: Optional[Path] = None,
        use_c23_monitors: bool = False,
        seal_max_heat: int = 60,
    ):
        self.base_ir = base_ir
        self.work_dir = Path(work_dir) if work_dir else None
        self.use_c23_monitors = use_c23_monitors
        self.fulcrum = HopperGateFulcrum(seal_max_heat=seal_max_heat)
        self.lanes: List[IsolatedShmLane] = []

    def start(self) -> "MultiLaneShmMatrix":
        try:
            for lane_id in range(LANE_COUNT):
                max_b = LANE_MAX_BANDS[lane_id]
                try:
                    lane_ir = attenuate_ir(
                        self.base_ir,
                        max_band=max_b,
                        child_spec_id=f"{self.base_ir['spec_id']}.lane{lane_id}",
                    )
                except Exception:
                    lane_ir = self.base_ir

                lane_dir = (self.work_dir / f"lane{lane_id}") if self.work_dir else None
                if lane_dir is not None:
                    lane_dir.mkdir(parents=True, exist_ok=True)

                if self.use_c23_monitors:
                    mon = ShmPolicyMonitor(lane_ir, work_dir=lane_dir)
                    bridge = mon.start()
                else:
                    mon = None
                    bridge = ShmRingBridge(
                        ir_sha256=lane_ir["ir_sha256"],
                        create=True,
                        backing_dir=lane_dir,
                    )

                self.lanes.append(
                    IsolatedShmLane(
                        lane_id=lane_id,
                        name=LANE_NAMES[lane_id],
                        max_band=max_b,
                        ir=lane_ir,
                        bridge=bridge,
                        monitor=mon,
                    )
                )
        except Exception:
            self.stop()
            raise
        return self

    def stop(self) -> None:
        for lane in self.lanes:
            if lane.monitor is not None:
                lane.monitor.stop()
            else:
                lane.bridge.signal_shutdown()
                lane.bridge.close()
        self.lanes.clear()

    def __enter__(self) -> "MultiLaneShmMatrix":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()
