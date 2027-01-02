"""Lock-free shared-memory SPSC ring buffer IPC bridge for C-qUR.

Provides a cross-platform zero-copy shared-memory transport (Windows
CreateFileMapping / mmap tagname and POSIX shm_open / mmap) between an
agent/MCP host and a compiled native C23 reference monitor.
"""

from __future__ import annotations

import ctypes
import gc
import io
import json
import mmap
import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from bandpass_checker import verify_and_lower
from lexer import tokenize
from mcp_proxy import run_mcp_proxy
from parser import Parser

CQUR_SHM_MAGIC = 0x52555143  # "CQUR" little-endian
CQUR_SHM_VERSION = 1
CQUR_RING_SLOTS = 64
CQUR_RING_MASK = CQUR_RING_SLOTS - 1
CQUR_TOOL_MAX = 64
CQUR_PATH_MAX = 256
CQUR_REASON_MAX = 32
CQUR_RECEIPT_MAX = 64

FLAG_HAS_PATH = 1 << 0
FLAG_WITH_RECEIPT = 1 << 1
FLAG_PATH_CHECK_ONLY = 1 << 2

DECISION_ALLOW = 0
DECISION_DENY_TOOL = 1
DECISION_DENY_ROOT_ESCAPE = 2
DECISION_DENY_REFRACTORY = 3
DECISION_DENY_CANONICAL = 4
DECISION_DENY_BAND = 5
DECISION_DENY_RING_FAULT = 6

DECISION_NAMES = {
    DECISION_ALLOW: "ALLOW",
    DECISION_DENY_TOOL: "DENY_TOOL",
    DECISION_DENY_ROOT_ESCAPE: "DENY_ROOT_ESCAPE",
    DECISION_DENY_REFRACTORY: "DENY_REFRACTORY",
    DECISION_DENY_CANONICAL: "DENY_CANONICAL",
    DECISION_DENY_BAND: "DENY_BAND",
    DECISION_DENY_RING_FAULT: "DENY_RING_FAULT",
}


class ShmIpcError(RuntimeError):
    """Raised when the shared-memory IPC bridge encounters a protocol or transport error."""


class CqurShmHeader(ctypes.Structure):
    """384-byte (6 cache-line) lock-free SPSC control header."""

    _fields_ = [
        # Cache line 0: immutable config and status (64 bytes)
        ("magic", ctypes.c_uint32),
        ("version", ctypes.c_uint32),
        ("ring_slots", ctypes.c_uint32),
        ("req_slot_size", ctypes.c_uint32),
        ("resp_slot_size", ctypes.c_uint32),
        ("monitor_ready", ctypes.c_uint32),
        ("shutdown_flag", ctypes.c_uint32),
        ("ring_fault", ctypes.c_uint32),
        ("total_requests", ctypes.c_uint64),
        ("total_denied", ctypes.c_uint64),
        ("pad1", ctypes.c_uint8 * 16),
        # Cache line 1: request producer head (written by host)
        ("req_head", ctypes.c_uint32),
        ("pad_req_head", ctypes.c_uint8 * 60),
        # Cache line 2: request consumer tail (written by C23 monitor)
        ("req_tail", ctypes.c_uint32),
        ("pad_req_tail", ctypes.c_uint8 * 60),
        # Cache line 3: response producer head (written by C23 monitor)
        ("resp_head", ctypes.c_uint32),
        ("pad_resp_head", ctypes.c_uint8 * 60),
        # Cache line 4: response consumer tail (written by host)
        ("resp_tail", ctypes.c_uint32),
        ("pad_resp_tail", ctypes.c_uint8 * 60),
        # Cache line 5: 64-byte ASCII policy IR-SHA256 fingerprint
        ("ir_sha256", ctypes.c_char * 64),
    ]


class CqurReqSlot(ctypes.Structure):
    """384-byte (6 cache-line) zero-copy request slot."""

    _fields_ = [
        ("seq_id", ctypes.c_uint64),
        ("flags", ctypes.c_uint32),
        ("tool_len", ctypes.c_uint32),
        ("path_len", ctypes.c_uint32),
        ("arg_bytes", ctypes.c_uint32),
        ("tool_name", ctypes.c_char * CQUR_TOOL_MAX),
        ("path_arg", ctypes.c_char * CQUR_PATH_MAX),
        ("reserved", ctypes.c_uint8 * 40),
    ]


class CqurRespSlot(ctypes.Structure):
    """128-byte (2 cache-line) zero-copy response slot."""

    _fields_ = [
        ("seq_id", ctypes.c_uint64),
        ("decision", ctypes.c_uint32),
        ("band", ctypes.c_uint32),
        ("remaining_refractory", ctypes.c_uint32),
        ("heat", ctypes.c_uint32),
        ("monitor_ns", ctypes.c_uint64),
        ("receipt_sha256", ctypes.c_char * CQUR_RECEIPT_MAX),
        ("reason", ctypes.c_char * CQUR_REASON_MAX),
    ]


class CqurShmRegion(ctypes.Structure):
    """Full shared-memory layout (33,152 bytes, L1/L2 cache resident)."""

    _fields_ = [
        ("header", CqurShmHeader),
        ("req_ring", CqurReqSlot * CQUR_RING_SLOTS),
        ("resp_ring", CqurRespSlot * CQUR_RING_SLOTS),
    ]


assert ctypes.sizeof(CqurShmHeader) == 384, f"Header size {ctypes.sizeof(CqurShmHeader)}"
assert ctypes.sizeof(CqurReqSlot) == 384, f"Req slot size {ctypes.sizeof(CqurReqSlot)}"
assert ctypes.sizeof(CqurRespSlot) == 128, f"Resp slot size {ctypes.sizeof(CqurRespSlot)}"
SHM_REGION_SIZE = ctypes.sizeof(CqurShmRegion)
assert SHM_REGION_SIZE == 33152, f"Region size {SHM_REGION_SIZE}"


class ShmRingBridge:
    """Zero-copy lock-free shared-memory SPSC ring buffer host endpoint."""

    def __init__(
        self,
        shm_name: Optional[str] = None,
        ir_sha256: str = "",
        create: bool = True,
        backing_dir: Optional[Path] = None,
    ):
        token = f"cqur_shm_{os.getpid()}_{uuid.uuid4().hex[:12]}"
        self.is_windows = os.name == "nt"
        self.create = create
        self._fd: Optional[int] = None
        self._backing_path: Optional[Path] = None
        self._mm: Optional[mmap.mmap] = None
        self._region: Optional[CqurShmRegion] = None
        self._seq: int = 0
        self._closed = False
        self._expected_ir_sha256: str = ir_sha256

        if self.is_windows:
            self.shm_name = shm_name or f"Local\\{token}"
            self._mm = mmap.mmap(
                -1,
                SHM_REGION_SIZE,
                tagname=self.shm_name,
                access=mmap.ACCESS_WRITE,
            )
        else:
            if shm_name and os.path.isabs(shm_name):
                self._backing_path = Path(shm_name)
                self.shm_name = str(self._backing_path)
            else:
                base = backing_dir or Path(tempfile.gettempdir())
                fname = (shm_name or token).lstrip("/").replace("\\", "_")
                self._backing_path = base / f"{fname}.shm"
                self.shm_name = str(self._backing_path)
            flags = os.O_RDWR | (os.O_CREAT if create else 0)
            self._fd = os.open(self.shm_name, flags, 0o600)
            if create:
                os.ftruncate(self._fd, SHM_REGION_SIZE)
            self._mm = mmap.mmap(
                self._fd,
                SHM_REGION_SIZE,
                mmap.MAP_SHARED,
                mmap.PROT_READ | mmap.PROT_WRITE,
            )

        self._region = CqurShmRegion.from_buffer(self._mm)
        if create:
            ctypes.memset(ctypes.addressof(self._region), 0, SHM_REGION_SIZE)
            hdr = self._region.header
            hdr.magic = CQUR_SHM_MAGIC
            hdr.version = CQUR_SHM_VERSION
            hdr.ring_slots = CQUR_RING_SLOTS
            hdr.req_slot_size = ctypes.sizeof(CqurReqSlot)
            hdr.resp_slot_size = ctypes.sizeof(CqurRespSlot)
            hdr.monitor_ready = 0
            hdr.shutdown_flag = 0
            if ir_sha256:
                hdr.ir_sha256 = ir_sha256.encode("ascii")[:64]

    @property
    def header(self) -> CqurShmHeader:
        assert self._region is not None
        return self._region.header

    def validate_header(self, check_ir: bool = True) -> None:
        """Fail-closed validation of SHM ABI, monotonic ring indices, and IR handshake."""
        assert self._region is not None
        hdr = self._region.header
        if (
            hdr.magic != CQUR_SHM_MAGIC
            or hdr.version != CQUR_SHM_VERSION
            or hdr.ring_slots != CQUR_RING_SLOTS
            or hdr.req_slot_size != ctypes.sizeof(CqurReqSlot)
            or hdr.resp_slot_size != ctypes.sizeof(CqurRespSlot)
        ):
            raise ShmIpcError("SHM_ABI_MISMATCH: corrupted ring header metadata")
        if hdr.ring_fault != 0:
            raise ShmIpcError("SHM_RING_FAULT: monitor signaled fail-closed fault")
        pending_req = (hdr.req_head - hdr.req_tail) & 0xFFFFFFFF
        if pending_req > CQUR_RING_SLOTS:
            raise ShmIpcError(f"SHM_RING_CORRUPT: out-of-bounds request ring delta ({pending_req})")
        pending_resp = (hdr.resp_head - hdr.resp_tail) & 0xFFFFFFFF
        if pending_resp > CQUR_RING_SLOTS:
            raise ShmIpcError(f"SHM_RING_CORRUPT: out-of-bounds response ring delta ({pending_resp})")
        if check_ir and self._expected_ir_sha256:
            exp = self._expected_ir_sha256.encode("ascii")[:64]
            got = bytes(hdr.ir_sha256)
            if got != exp:
                raise ShmIpcError("SHM_IR_MISMATCH: policy ir_sha256 handshake tampered")

    def wait_monitor_ready(self, timeout_s: float = 5.0) -> None:
        assert self._region is not None
        deadline = time.perf_counter() + timeout_s
        hdr = self._region.header
        while hdr.monitor_ready == 0:
            if hdr.ring_fault != 0:
                raise ShmIpcError("SHM_STARTUP_FAULT: monitor rejected ABI or ir_sha256 handshake")
            if time.perf_counter() > deadline:
                raise ShmIpcError("Timed out waiting for C23 SHM monitor readiness")
            time.sleep(0.0005)
        self.validate_header(check_ir=True)

    def submit_and_wait(
        self,
        tool_name: str,
        path_arg: str = "",
        arg_bytes: int = 0,
        with_receipt: bool = False,
        path_check_only: bool = False,
        timeout_s: float = 5.0,
    ) -> Dict[str, Any]:
        assert self._region is not None
        self.validate_header(check_ir=True)
        hdr = self._region.header
        head = hdr.req_head
        if ((head - hdr.req_tail) & 0xFFFFFFFF) >= CQUR_RING_SLOTS:
            deadline = time.perf_counter() + timeout_s
            while ((head - hdr.req_tail) & 0xFFFFFFFF) >= CQUR_RING_SLOTS:
                if hdr.ring_fault != 0 or hdr.shutdown_flag != 0:
                    raise ShmIpcError("SHM_RING_FAULT: monitor halted during backpressure")
                if time.perf_counter() > deadline:
                    raise ShmIpcError("SHM request ring buffer full (backpressure timeout)")

        self._seq += 1
        seq = self._seq
        slot = self._region.req_ring[head & CQUR_RING_MASK]
        slot.seq_id = seq

        flags = 0
        if path_arg:
            flags |= FLAG_HAS_PATH
        if with_receipt:
            flags |= FLAG_WITH_RECEIPT
        if path_check_only:
            flags |= FLAG_PATH_CHECK_ONLY
        slot.flags = flags
        slot.arg_bytes = arg_bytes

        # Encode raw bytes without stripping NUL or non-ASCII so C23 monitor
        # catches canonical and null-byte smuggling natively at the boundary.
        # Fail closed on overlong arguments instead of silently truncating.
        tool_b = tool_name.encode("utf-8")
        if len(tool_b) >= CQUR_TOOL_MAX:
            return {
                "seq_id": 0,
                "decision": DECISION_DENY_CANONICAL,
                "decision_name": "DENY_CANONICAL",
                "allowed": False,
                "band": 0xFFFFFFFF,
                "remaining_refractory": 0,
                "heat": 0,
                "monitor_ns": 0,
                "reason": "H-01_OVERLONG_ARGUMENT",
                "receipt_sha256": "",
            }
        path_b = path_arg.encode("utf-8") if path_arg else b""
        if path_arg and len(path_b) >= CQUR_PATH_MAX:
            return {
                "seq_id": 0,
                "decision": DECISION_DENY_CANONICAL,
                "decision_name": "DENY_CANONICAL",
                "allowed": False,
                "band": 0xFFFFFFFF,
                "remaining_refractory": 0,
                "heat": 0,
                "monitor_ns": 0,
                "reason": "H-01_OVERLONG_ARGUMENT",
                "receipt_sha256": "",
            }

        slot_addr = ctypes.addressof(slot)
        slot.tool_len = len(tool_b)
        tool_ptr = slot_addr + CqurReqSlot.tool_name.offset
        ctypes.memset(tool_ptr, 0, CQUR_TOOL_MAX)
        if tool_b:
            ctypes.memmove(tool_ptr, tool_b, len(tool_b))

        if path_arg:
            slot.path_len = len(path_b)
            path_ptr = slot_addr + CqurReqSlot.path_arg.offset
            ctypes.memset(path_ptr, 0, CQUR_PATH_MAX)
            ctypes.memmove(path_ptr, path_b, len(path_b))
        else:
            slot.path_len = 0

        # Publish request (x86-64/Python store release visibility)
        hdr.req_head = (head + 1) & 0xFFFFFFFF

        # Spin-wait for response slot
        rtail = hdr.resp_tail
        if hdr.resp_head == rtail:
            deadline = time.perf_counter() + timeout_s
            spins = 0
            while hdr.resp_head == rtail:
                spins += 1
                if (spins & 0x3FF) == 0:
                    if hdr.ring_fault != 0:
                        raise ShmIpcError("SHM_RING_FAULT: monitor faulted while awaiting verdict")
                    if time.perf_counter() > deadline:
                        raise ShmIpcError(f"Timed out waiting for C23 SHM verdict (seq={seq})")

        rslot = self._region.resp_ring[rtail & CQUR_RING_MASK]
        out = {
            "seq_id": int(rslot.seq_id),
            "decision": int(rslot.decision),
            "decision_name": DECISION_NAMES.get(int(rslot.decision), "UNKNOWN"),
            "allowed": int(rslot.decision) == DECISION_ALLOW,
            "band": int(rslot.band),
            "remaining_refractory": int(rslot.remaining_refractory),
            "heat": int(rslot.heat),
            "monitor_ns": int(rslot.monitor_ns),
            "reason": rslot.reason.split(b"\x00", 1)[0].decode("ascii", "replace"),
            "receipt_sha256": rslot.receipt_sha256.split(b"\x00", 1)[0].decode("ascii", "replace"),
        }
        hdr.resp_tail = (rtail + 1) & 0xFFFFFFFF
        return out

    def submit_fast_allow_check(self, tool_bytes: bytes, path_bytes: bytes = b"") -> int:
        """Minimal-overhead hot path returning the integer decision code."""
        if len(tool_bytes) >= CQUR_TOOL_MAX or len(path_bytes) >= CQUR_PATH_MAX:
            return DECISION_DENY_CANONICAL
        assert self._region is not None
        hdr = self._region.header
        head = hdr.req_head
        self._seq += 1
        slot = self._region.req_ring[head & CQUR_RING_MASK]
        slot.seq_id = self._seq
        slot.flags = FLAG_HAS_PATH if path_bytes else 0
        tlen = len(tool_bytes)
        slot.tool_len = tlen
        slot.tool_name = tool_bytes
        if path_bytes:
            plen = len(path_bytes)
            slot.path_len = plen
            slot.path_arg = path_bytes
        else:
            slot.path_len = 0
        hdr.req_head = (head + 1) & 0xFFFFFFFF
        rtail = hdr.resp_tail
        while hdr.resp_head == rtail:
            pass
        decision = self._region.resp_ring[rtail & CQUR_RING_MASK].decision
        hdr.resp_tail = (rtail + 1) & 0xFFFFFFFF
        return int(decision)

    def signal_shutdown(self) -> None:
        if self._region is not None and not self._closed:
            self._region.header.shutdown_flag = 1

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._region = None
        if self._mm is not None:
            try:
                self._mm.close()
            except BufferError:
                gc.collect()
                try:
                    self._mm.close()
                except BufferError:
                    pass
            self._mm = None
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        if self.create and self._backing_path is not None and self._backing_path.exists():
            try:
                self._backing_path.unlink()
            except OSError:
                pass

    def __enter__(self) -> "ShmRingBridge":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.signal_shutdown()
        self.close()


def _c_escape(s: str) -> str:
    return (
        s.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def _c_comment_safe(s: str) -> str:
    return s.replace("*/", "* /").replace("\n", " ").replace("\r", " ")


def _extract_ir_policy(ir: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Extract compiled allowed tool entries and membrane root paths from C-qUR-IR."""
    membranes = ir.get("membranes", [])
    roots: List[str] = []
    for m in membranes:
        for r in m.get("rules", []):
            if r.get("action") == "root" and r.get("root_path"):
                rp = r["root_path"]
                if rp not in roots:
                    roots.append(rp)
    for inc in ir.get("intakes", []):
        for rp in inc.get("root_paths", []):
            if rp and rp not in roots:
                roots.append(rp)

    def _band_permitted(band: int) -> bool:
        if not membranes:
            return True
        any_allowed = False
        for m in membranes:
            m_allow = False
            m_deny = False
            for r in m.get("rules", []):
                act = r.get("action")
                if act == "deny" and int(r["band_min"]) <= band <= int(r["band_max"]):
                    m_deny = True
                elif act == "allow" and int(r["band_min"]) <= band <= int(r["band_max"]):
                    m_allow = True
            if m_deny:
                return False
            if m_allow:
                any_allowed = True
        return any_allowed

    tools: List[Dict[str, Any]] = []
    for eff_idx, eff in enumerate(ir.get("effects", [])):
        band = int(eff["band"])
        if not _band_permitted(band):
            continue
        refractory = int(eff["refractory"])
        for op in eff.get("ops", []):
            tools.append({
                "tool": op["name"],
                "effect": eff["name"],
                "effect_idx": eff_idx,
                "band": band,
                "refractory": refractory,
            })
    return tools, roots


_C23_SHM_HEADER = r"""/* Generated by cqurc Track B | Lock-Free Shared-Memory C23 Reference Monitor */
#if !defined(_WIN32)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#endif

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#define CQUR_LOAD_ACQ32(ptr)       ((uint32_t)ReadAcquire((volatile LONG*)(ptr)))
#define CQUR_STORE_REL32(ptr, val) WriteRelease((volatile LONG*)(ptr), (LONG)(val))
#define CQUR_PAUSE()               YieldProcessor()
#else
#include <fcntl.h>
#include <limits.h>
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#define CQUR_LOAD_ACQ32(ptr)       atomic_load_explicit((_Atomic uint32_t*)(ptr), memory_order_acquire)
#define CQUR_STORE_REL32(ptr, val) atomic_store_explicit((_Atomic uint32_t*)(ptr), (uint32_t)(val), memory_order_release)
#if defined(__x86_64__) || defined(__i386__)
#define CQUR_PAUSE()               __asm__ __volatile__("pause" ::: "memory")
#elif defined(__aarch64__)
#define CQUR_PAUSE()               __asm__ __volatile__("yield" ::: "memory")
#else
#define CQUR_PAUSE()               do {} while (0)
#endif
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CQUR_SHM_MAGIC   0x52555143u
#define CQUR_SHM_VERSION 1u
#define CQUR_RING_SLOTS  64u
#define CQUR_RING_MASK   (CQUR_RING_SLOTS - 1u)
#define CQUR_TOOL_MAX    64u
#define CQUR_PATH_MAX    256u
#define CQUR_REASON_MAX  32u
#define CQUR_RECEIPT_MAX 64u

#define FLAG_HAS_PATH        1u
#define FLAG_WITH_RECEIPT    2u
#define FLAG_PATH_CHECK_ONLY 4u

#define DECISION_ALLOW             0u
#define DECISION_DENY_TOOL         1u
#define DECISION_DENY_ROOT_ESCAPE  2u
#define DECISION_DENY_REFRACTORY   3u
#define DECISION_DENY_CANONICAL    4u
#define DECISION_DENY_BAND         5u
#define DECISION_DENY_RING_FAULT   6u

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t ring_slots;
    uint32_t req_slot_size;
    uint32_t resp_slot_size;
    uint32_t monitor_ready;
    uint32_t shutdown_flag;
    uint32_t ring_fault;
    uint64_t total_requests;
    uint64_t total_denied;
    uint8_t  pad1[16];

    uint32_t req_head;
    uint8_t  pad_req_head[60];

    uint32_t req_tail;
    uint8_t  pad_req_tail[60];

    uint32_t resp_head;
    uint8_t  pad_resp_head[60];

    uint32_t resp_tail;
    uint8_t  pad_resp_tail[60];

    char     ir_sha256[64];
} cqur_shm_header_t;

typedef struct {
    uint64_t seq_id;
    uint32_t flags;
    uint32_t tool_len;
    uint32_t path_len;
    uint32_t arg_bytes;
    char     tool_name[CQUR_TOOL_MAX];
    char     path_arg[CQUR_PATH_MAX];
    uint8_t  reserved[40];
} cqur_req_slot_t;

typedef struct {
    uint64_t seq_id;
    uint32_t decision;
    uint32_t band;
    uint32_t remaining_refractory;
    uint32_t heat;
    uint64_t monitor_ns;
    char     receipt_sha256[CQUR_RECEIPT_MAX];
    char     reason[CQUR_REASON_MAX];
} cqur_resp_slot_t;

typedef struct {
    cqur_shm_header_t header;
    cqur_req_slot_t   req_ring[CQUR_RING_SLOTS];
    cqur_resp_slot_t  resp_ring[CQUR_RING_SLOTS];
} cqur_shm_region_t;

_Static_assert(sizeof(cqur_shm_header_t) == 384u, "header must be 6 cache lines");
_Static_assert(sizeof(cqur_req_slot_t) == 384u, "req slot must be 6 cache lines");
_Static_assert(sizeof(cqur_resp_slot_t) == 128u, "resp slot must be 2 cache lines");
_Static_assert(sizeof(cqur_shm_region_t) == 33152u, "region size mismatch");

static inline uint64_t cqur_now_ns(void) {
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
"""


_C23_SHM_MONITOR_HELPERS = r"""
static int cqur_hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool cqur_strip_and_decode_file_uri(const char* in, char* out, size_t cap, bool is_win) {
    if (!in || !out || cap == 0u) return false;
    const char* p = in;
    bool is_uri = false;
    if (p[0] && p[1] && p[2] && p[3] && p[4] && p[5] && p[6]) {
        if ((p[0] == 'f' || p[0] == 'F') && (p[1] == 'i' || p[1] == 'I') &&
            (p[2] == 'l' || p[2] == 'L') && (p[3] == 'e' || p[3] == 'E') &&
            p[4] == ':' && p[5] == '/' && p[6] == '/') {
            is_uri = true;
            p += 7;
            if (is_win && p[0] == '/' && p[1] != '\0' && p[2] == ':') p += 1;
        }
    }
    size_t pos = 0u;
    while (*p != '\0') {
        unsigned char ch = (unsigned char)*p;
        if (is_uri && ch == '%' && p[1] != '\0' && p[2] != '\0') {
            int hi = cqur_hex_val(p[1]);
            int lo = cqur_hex_val(p[2]);
            if (hi >= 0 && lo >= 0) {
                ch = (unsigned char)((hi << 4) | lo);
                if (ch == 0u) return false;
                p += 3;
            } else {
                p += 1;
            }
        } else {
            p += 1;
        }
        if (pos + 1u >= cap) return false;
        out[pos++] = (char)ch;
    }
    out[pos] = '\0';
    return true;
}

#if defined(_WIN32)
static void cqur_sha256_64(const uint8_t* data, size_t len, char out[64]) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    uint8_t raw[32] = {0};
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0) == 0) {
            BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0);
            BCryptFinishHash(hHash, raw, 32, 0);
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        out[i * 2]     = hex[(raw[i] >> 4) & 0xF];
        out[i * 2 + 1] = hex[raw[i] & 0xF];
    }
}

static bool cqur_resolve_win32_final(const char* in, char out[MAX_PATH]) {
    char tmp[MAX_PATH];
    if (!in || !_fullpath(tmp, in, MAX_PATH)) return false;
    size_t len = strlen(tmp);
    while (len > 3 && (tmp[len - 1] == '\\' || tmp[len - 1] == '/')) tmp[--len] = '\0';

    char cur[MAX_PATH];
    memcpy(cur, tmp, len + 1);
    size_t split = len;
    HANDLE h = INVALID_HANDLE_VALUE;
    while (true) {
        h = CreateFileA(
            cur, 0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL
        );
        if (h != INVALID_HANDLE_VALUE) break;
        while (split > 0 && cur[split - 1] != '\\' && cur[split - 1] != '/') split--;
        if (split <= 3) break;
        while (split > 0 && (cur[split - 1] == '\\' || cur[split - 1] == '/')) split--;
        cur[split] = '\0';
    }

    if (h != INVALID_HANDLE_VALUE) {
        char realbuf[MAX_PATH];
        DWORD n = GetFinalPathNameByHandleA(h, realbuf, MAX_PATH, FILE_NAME_NORMALIZED);
        CloseHandle(h);
        if (n == 0 || n >= MAX_PATH) return false;
        const char* p = realbuf;
        if (strncmp(p, "\\\\?\\UNC\\", 8) == 0) {
            if (strlen(p + 8) + 3 >= MAX_PATH) return false;
            out[0] = '\\'; out[1] = '\\';
            strcpy(out + 2, p + 8);
        } else if (strncmp(p, "\\\\?\\", 4) == 0) {
            strcpy(out, p + 4);
        } else {
            strcpy(out, p);
        }
        if (split < len) {
            const char* tail = tmp + split;
            if (strstr(tail, "..") != NULL) return false;
            size_t base_len = strlen(out);
            size_t tail_len = strlen(tail);
            if (base_len + tail_len + 2 >= MAX_PATH) return false;
            if (base_len > 0 && out[base_len - 1] != '\\' && tail[0] != '\\' && tail[0] != '/') {
                out[base_len++] = '\\';
                out[base_len] = '\0';
            }
            strcat(out, tail);
        }
    } else {
        if (strstr(tmp, "..") != NULL) return false;
        strcpy(out, tmp);
    }

    size_t olen = strlen(out);
    while (olen > 3 && (out[olen - 1] == '\\' || out[olen - 1] == '/')) out[--olen] = '\0';
    return true;
}

static bool cqur_canonicalize_root(const char* root, char out[MAX_PATH], size_t* out_len) {
    if (!cqur_resolve_win32_final(root, out)) return false;
    *out_len = strlen(out);
    return true;
}

static bool cqur_path_within_canonical_root(const char* path, const char* canon_root, size_t rlen) {
    char decoded[MAX_PATH];
    char rp[MAX_PATH];
    if (!path || !canon_root) return false;
    if (!cqur_strip_and_decode_file_uri(path, decoded, sizeof(decoded), true)) return false;
    if (!cqur_resolve_win32_final(decoded, rp)) return false;
    if (_strnicmp(rp, canon_root, rlen) != 0) return false;
    return rp[rlen] == '\0' || rp[rlen] == '\\' || rp[rlen] == '/';
}

static cqur_shm_region_t* cqur_open_shm(const char* name, HANDLE* out_handle) {
    HANDLE h = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, name);
    if (!h) return NULL;
    void* ptr = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(cqur_shm_region_t));
    if (!ptr) {
        CloseHandle(h);
        return NULL;
    }
    *out_handle = h;
    return (cqur_shm_region_t*)ptr;
}

static void cqur_close_shm(cqur_shm_region_t* ptr, HANDLE h) {
    if (ptr) UnmapViewOfFile(ptr);
    if (h) CloseHandle(h);
}
#else
static inline uint32_t cqur_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void cqur_sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    static const uint32_t K[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = cqur_rotr32(w[i - 15], 7u) ^ cqur_rotr32(w[i - 15], 18u) ^ (w[i - 15] >> 3);
        uint32_t s1 = cqur_rotr32(w[i - 2], 17u) ^ cqur_rotr32(w[i - 2], 19u) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = cqur_rotr32(e, 6u) ^ cqur_rotr32(e, 11u) ^ cqur_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = cqur_rotr32(a, 2u) ^ cqur_rotr32(a, 13u) ^ cqur_rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

static void cqur_sha256_64(const uint8_t* data, size_t len, char out[64]) {
    uint32_t state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint8_t buf[64];
    size_t pos = 0;
    for (size_t i = 0; i < len; ++i) {
        buf[pos++] = data[i];
        if (pos == 64u) {
            cqur_sha256_transform(state, buf);
            pos = 0u;
        }
    }
    buf[pos++] = 0x80u;
    if (pos > 56u) {
        while (pos < 64u) buf[pos++] = 0u;
        cqur_sha256_transform(state, buf);
        pos = 0u;
    }
    while (pos < 56u) buf[pos++] = 0u;
    uint64_t bitlen = (uint64_t)len * 8ull;
    for (int i = 0; i < 8; ++i) {
        buf[56 + i] = (uint8_t)((bitlen >> (56 - i * 8)) & 0xFFu);
    }
    cqur_sha256_transform(state, buf);
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 8; ++i) {
        for (int j = 0; j < 4; ++j) {
            uint8_t byte = (uint8_t)((state[i] >> (24 - j * 8)) & 0xFFu);
            out[(i * 4 + j) * 2]     = hex[(byte >> 4) & 0xFu];
            out[(i * 4 + j) * 2 + 1] = hex[byte & 0xFu];
        }
    }
}

static bool cqur_resolve_posix_final(const char* in_path, char out[PATH_MAX]) {
    if (!in_path || in_path[0] == '\0') return false;
    char tmp[PATH_MAX];
    if (in_path[0] == '/') {
        if (strlen(in_path) >= PATH_MAX) return false;
        strcpy(tmp, in_path);
    } else {
        char cwd[PATH_MAX];
        if (!getcwd(cwd, sizeof(cwd))) return false;
        int n = snprintf(tmp, sizeof(tmp), "%s/%s", cwd, in_path);
        if (n < 0 || (size_t)n >= sizeof(tmp)) return false;
    }
    char cur[PATH_MAX];
    strcpy(cur, tmp);
    size_t len = strlen(cur);
    size_t split = len;
    char real_base[PATH_MAX];
    bool found = false;
    while (true) {
        if (realpath(cur, real_base) != NULL) {
            found = true;
            break;
        }
        while (split > 0 && cur[split - 1] != '/') split--;
        if (split == 0) break;
        if (split == 1) {
            cur[1] = '\0';
            if (realpath(cur, real_base) != NULL) found = true;
            break;
        }
        cur[--split] = '\0';
    }
    if (!found) return false;

    if (split >= len) {
        strcpy(out, real_base);
    } else {
        char tail[PATH_MAX];
        if (strlen(tmp + split) >= PATH_MAX) return false;
        strcpy(tail, tmp + split);
        char* segs[256];
        int nseg = 0;
        char* tok = strtok(tail, "/");
        while (tok) {
            if (strcmp(tok, ".") == 0) {
            } else if (strcmp(tok, "..") == 0) {
                return false;
            } else if (nseg < 256) {
                segs[nseg++] = tok;
            }
            tok = strtok(NULL, "/");
        }
        strcpy(out, real_base);
        size_t pos = strlen(out);
        for (int i = 0; i < nseg; ++i) {
            size_t sl = strlen(segs[i]);
            if (pos + sl + 2 >= PATH_MAX) return false;
            if (pos > 0 && out[pos - 1] != '/') out[pos++] = '/';
            memcpy(out + pos, segs[i], sl);
            pos += sl;
            out[pos] = '\0';
        }
    }
    size_t olen = strlen(out);
    while (olen > 1 && out[olen - 1] == '/') out[--olen] = '\0';
    return true;
}

static bool cqur_canonicalize_root(const char* root, char out[PATH_MAX], size_t* out_len) {
    if (!cqur_resolve_posix_final(root, out)) return false;
    *out_len = strlen(out);
    return true;
}

static bool cqur_path_within_canonical_root(const char* path, const char* canon_root, size_t rlen) {
    char decoded[PATH_MAX];
    char rp[PATH_MAX];
    if (!path || !canon_root) return false;
    if (!cqur_strip_and_decode_file_uri(path, decoded, sizeof(decoded), false)) return false;
    if (!cqur_resolve_posix_final(decoded, rp)) return false;
    if (strncmp(rp, canon_root, rlen) != 0) return false;
    return rp[rlen] == '\0' || rp[rlen] == '/';
}

static cqur_shm_region_t* cqur_open_shm(const char* name, int* out_fd) {
    int fd = open(name, O_RDWR);
    if (fd < 0) return NULL;
    void* ptr = mmap(NULL, sizeof(cqur_shm_region_t), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (ptr == MAP_FAILED) {
        close(fd);
        return NULL;
    }
    *out_fd = fd;
    return (cqur_shm_region_t*)ptr;
}

static void cqur_close_shm(cqur_shm_region_t* ptr, int fd) {
    if (ptr) munmap(ptr, sizeof(cqur_shm_region_t));
    if (fd >= 0) close(fd);
}
#endif

static bool cqur_is_canonical_ascii(const char* buf, uint32_t declared_len, uint32_t max_cap) {
    if (declared_len == 0u || declared_len >= max_cap) return false;
    for (uint32_t i = 0; i < declared_len; ++i) {
        unsigned char c = (unsigned char)buf[i];
        if (c == 0u || c >= 0x80u || c < 0x20u) return false;
    }
    return buf[declared_len] == '\0';
}

static bool cqur_path_has_no_nul(const char* buf, uint32_t declared_len, uint32_t max_cap) {
    if (declared_len >= max_cap) return false;
    for (uint32_t i = 0; i < declared_len; ++i) {
        if (buf[i] == '\0') return false;
    }
    return buf[declared_len] == '\0';
}

static bool cqur_header_abi_valid(const cqur_shm_header_t* hdr) {
    return hdr->magic == CQUR_SHM_MAGIC
        && hdr->version == CQUR_SHM_VERSION
        && hdr->ring_slots == CQUR_RING_SLOTS
        && hdr->req_slot_size == sizeof(cqur_req_slot_t)
        && hdr->resp_slot_size == sizeof(cqur_resp_slot_t);
}

static void cqur_emit_fault(
    cqur_shm_region_t* reg,
    uint32_t* resp_head,
    uint64_t seq_id,
    const char* fault_reason
) {
    uint32_t obs_rtail = CQUR_LOAD_ACQ32(&reg->header.resp_tail);
    if ((uint32_t)(*resp_head - obs_rtail) < CQUR_RING_SLOTS) {
        cqur_resp_slot_t* resp = &reg->resp_ring[(*resp_head) & CQUR_RING_MASK];
        resp->seq_id = seq_id;
        resp->decision = DECISION_DENY_RING_FAULT;
        resp->band = 0xFFFFFFFFu;
        resp->remaining_refractory = 0u;
        resp->heat = 0u;
        resp->monitor_ns = 0ull;
        resp->receipt_sha256[0] = '\0';
        strncpy(resp->reason, fault_reason, CQUR_REASON_MAX - 1u);
        resp->reason[CQUR_REASON_MAX - 1u] = '\0';
        *resp_head += 1u;
        CQUR_STORE_REL32(&reg->header.resp_head, *resp_head);
    }
    reg->header.total_denied += 1ull;
    CQUR_STORE_REL32(&reg->header.ring_fault, 1u);
    CQUR_STORE_REL32(&reg->header.shutdown_flag, 1u);
}
"""


def emit_c23_shm_monitor(ir: Dict[str, Any]) -> str:
    """Lower a compiled C-qUR-IR policy into a zero-allocation C23 SHM reference monitor."""
    tools, roots = _extract_ir_policy(ir)
    num_effects = max(1, len(ir.get("effects", [])))
    lines: List[str] = [
        f"/* Spec: {_c_comment_safe(ir['spec_id'])} | IR-SHA256: {ir['ir_sha256']} */",
        _C23_SHM_HEADER,
        _C23_SHM_MONITOR_HELPERS,
        f'static const char CQUR_IR_SHA256[65] = "{ir["ir_sha256"]}";',
        "",
        "typedef struct {",
        "    const char* tool_name;",
        "    uint32_t    tool_len;",
        "    uint32_t    effect_idx;",
        "    uint32_t    band;",
        "    uint32_t    refractory;",
        "} cqur_policy_entry_t;",
        "",
    ]

    if tools:
        lines.append(f"static const cqur_policy_entry_t CQUR_POLICY_TABLE[{len(tools)}] = {{")
        for t in tools:
            tn = _c_escape(t["tool"])
            lines.append(
                f'    {{ "{tn}", {len(t["tool"])}u, {t["effect_idx"]}u, {t["band"]}u, {t["refractory"]}u }},'
            )
        lines.append("};")
        lines.append(f"#define CQUR_POLICY_COUNT {len(tools)}u")
    else:
        lines.append("static const cqur_policy_entry_t CQUR_POLICY_TABLE[1] = { { \"\", 0u, 0u, 0u, 0u } };")
        lines.append("#define CQUR_POLICY_COUNT 0u")

    lines.append("")
    if roots:
        lines.append(f"static const char* CQUR_RAW_ROOTS[{len(roots)}] = {{")
        for r in roots:
            lines.append(f'    "{_c_escape(r)}",')
        lines.append("};")
        lines.append(f"#define CQUR_ROOT_COUNT {len(roots)}u")
    else:
        lines.append('static const char* CQUR_RAW_ROOTS[1] = { "" };')
        lines.append("#define CQUR_ROOT_COUNT 0u")

    lines.extend([
        f"#define CQUR_EFFECT_COUNT {num_effects}u",
        "",
        "int main(int argc, char** argv) {",
        '    if (argc < 2) { fprintf(stderr, "usage: cqur_shm_monitor <shm_name>\\n"); return 2; }',
        "    const char* shm_name = argv[1];",
        "#if defined(_WIN32)",
        "    HANDLE shm_handle = NULL;",
        "    cqur_shm_region_t* reg = cqur_open_shm(shm_name, &shm_handle);",
        "    char canon_roots[CQUR_ROOT_COUNT > 0 ? CQUR_ROOT_COUNT : 1][MAX_PATH];",
        "#else",
        "    int shm_fd = -1;",
        "    cqur_shm_region_t* reg = cqur_open_shm(shm_name, &shm_fd);",
        "    char canon_roots[CQUR_ROOT_COUNT > 0 ? CQUR_ROOT_COUNT : 1][PATH_MAX];",
        "#endif",
        "    if (!reg) { fprintf(stderr, \"SHM_OPEN_FAILED\\n\"); return 3; }",
        "    if (!cqur_header_abi_valid(&reg->header)) {",
        "        CQUR_STORE_REL32(&reg->header.ring_fault, 1u);",
        "        CQUR_STORE_REL32(&reg->header.shutdown_flag, 1u);",
        "        fprintf(stderr, \"SHM_ABI_MISMATCH\\n\");",
        "#if defined(_WIN32)",
        "        cqur_close_shm(reg, shm_handle);",
        "#else",
        "        cqur_close_shm(reg, shm_fd);",
        "#endif",
        "        return 4;",
        "    }",
        "    if (reg->header.ir_sha256[0] != '\\0' && memcmp(reg->header.ir_sha256, CQUR_IR_SHA256, 64u) != 0) {",
        "        CQUR_STORE_REL32(&reg->header.ring_fault, 1u);",
        "        CQUR_STORE_REL32(&reg->header.shutdown_flag, 1u);",
        "        fprintf(stderr, \"SHM_IR_MISMATCH\\n\");",
        "#if defined(_WIN32)",
        "        cqur_close_shm(reg, shm_handle);",
        "#else",
        "        cqur_close_shm(reg, shm_fd);",
        "#endif",
        "        return 6;",
        "    }",
        "    uint32_t init_req_head = CQUR_LOAD_ACQ32(&reg->header.req_head);",
        "    uint32_t init_req_tail = CQUR_LOAD_ACQ32(&reg->header.req_tail);",
        "    uint32_t init_resp_head = CQUR_LOAD_ACQ32(&reg->header.resp_head);",
        "    uint32_t init_resp_tail = CQUR_LOAD_ACQ32(&reg->header.resp_tail);",
        "    if ((uint32_t)(init_req_head - init_req_tail) > CQUR_RING_SLOTS ||",
        "        (uint32_t)(init_resp_head - init_resp_tail) > CQUR_RING_SLOTS) {",
        "        CQUR_STORE_REL32(&reg->header.ring_fault, 1u);",
        "        CQUR_STORE_REL32(&reg->header.shutdown_flag, 1u);",
        "        fprintf(stderr, \"SHM_RING_CORRUPT\\n\");",
        "#if defined(_WIN32)",
        "        cqur_close_shm(reg, shm_handle);",
        "#else",
        "        cqur_close_shm(reg, shm_fd);",
        "#endif",
        "        return 5;",
        "    }",
        "",
        "    size_t canon_root_lens[CQUR_ROOT_COUNT > 0 ? CQUR_ROOT_COUNT : 1];",
        "    uint32_t active_roots = 0u;",
        "    for (uint32_t i = 0; i < CQUR_ROOT_COUNT; ++i) {",
        "        if (cqur_canonicalize_root(CQUR_RAW_ROOTS[i], canon_roots[active_roots], &canon_root_lens[active_roots])) {",
        "            active_roots++;",
        "        }",
        "    }",
        "",
        "    uint32_t effect_counts[CQUR_EFFECT_COUNT];",
        "    memset(effect_counts, 0, sizeof(effect_counts));",
        "    uint32_t heat = 10u;",
        "    int exit_code = 0;",
        "",
        "    memcpy(reg->header.ir_sha256, CQUR_IR_SHA256, 64u);",
        "    CQUR_STORE_REL32(&reg->header.monitor_ready, 1u);",
        "",
        "    uint32_t req_tail = init_req_tail;",
        "    uint32_t resp_head = init_resp_head;",
        "",
        "    while (CQUR_LOAD_ACQ32(&reg->header.shutdown_flag) == 0u) {",
        "        if (!cqur_header_abi_valid(&reg->header) || CQUR_LOAD_ACQ32(&reg->header.ring_fault) != 0u) {",
        '            cqur_emit_fault(reg, &resp_head, 0ull, "H-00_ABI_FAULT");',
        "            exit_code = 4;",
        "            break;",
        "        }",
        "        if (memcmp(reg->header.ir_sha256, CQUR_IR_SHA256, 64u) != 0) {",
        '            cqur_emit_fault(reg, &resp_head, 0ull, "H-00_IR_MISMATCH");',
        "            exit_code = 6;",
        "            break;",
        "        }",
        "        uint32_t req_head = CQUR_LOAD_ACQ32(&reg->header.req_head);",
        "        uint32_t obs_req_tail = CQUR_LOAD_ACQ32(&reg->header.req_tail);",
        "        uint32_t obs_resp_head = CQUR_LOAD_ACQ32(&reg->header.resp_head);",
        "        uint32_t obs_resp_tail = CQUR_LOAD_ACQ32(&reg->header.resp_tail);",
        "        if (obs_req_tail != req_tail || obs_resp_head != resp_head ||",
        "            (uint32_t)(req_head - req_tail) > CQUR_RING_SLOTS ||",
        "            (uint32_t)(resp_head - obs_resp_tail) > CQUR_RING_SLOTS) {",
        '            cqur_emit_fault(reg, &resp_head, 0ull, "H-00_RING_CORRUPT");',
        "            exit_code = 5;",
        "            break;",
        "        }",
        "        if (req_head == req_tail) {",
        "            CQUR_PAUSE();",
        "            continue;",
        "        }",
        "",
        "        /* Snapshot request slot locally to defeat TOCTOU and unterminated reads */",
        "        cqur_req_slot_t* req = &reg->req_ring[req_tail & CQUR_RING_MASK];",
        "        uint64_t seq_id = req->seq_id;",
        "        uint32_t flags = req->flags;",
        "        uint32_t tlen = req->tool_len;",
        "        uint32_t plen = req->path_len;",
        "        char local_tool[CQUR_TOOL_MAX];",
        "        char local_path[CQUR_PATH_MAX];",
        "        memcpy(local_tool, req->tool_name, CQUR_TOOL_MAX);",
        "        memcpy(local_path, req->path_arg, CQUR_PATH_MAX);",
        "        uint64_t t_start = (flags & FLAG_WITH_RECEIPT) ? cqur_now_ns() : 0ull;",
        "",
        "        uint32_t decision = DECISION_ALLOW;",
        "        uint32_t band = 0xFFFFFFFFu;",
        "        uint32_t rem_ref = 0u;",
        '        const char* reason = "ALLOW";',
        "",
        "        if (!cqur_is_canonical_ascii(local_tool, tlen, CQUR_TOOL_MAX)) {",
        "            decision = DECISION_DENY_CANONICAL;",
        '            reason = "H-01_CANONICAL_DENY";',
        "        } else {",
        "            const cqur_policy_entry_t* matched = NULL;",
        "            for (uint32_t i = 0; i < CQUR_POLICY_COUNT; ++i) {",
        "                if (CQUR_POLICY_TABLE[i].tool_len == tlen &&",
        "                    memcmp(CQUR_POLICY_TABLE[i].tool_name, local_tool, tlen) == 0) {",
        "                    matched = &CQUR_POLICY_TABLE[i];",
        "                    break;",
        "                }",
        "            }",
        "            if (!matched) {",
        "                decision = DECISION_DENY_TOOL;",
        '                reason = "H-01_H02_DENIED";',
        "            } else {",
        "                band = matched->band;",
        "                if ((flags & FLAG_HAS_PATH) != 0u) {",
        "                    if (plen >= CQUR_PATH_MAX || local_path[plen] != '\\0') {",
        "                        decision = DECISION_DENY_CANONICAL;",
        '                        reason = "H-01_PATH_UNTERMINATED";',
        "                    } else if (!cqur_path_has_no_nul(local_path, plen, CQUR_PATH_MAX)) {",
        "                        decision = DECISION_DENY_ROOT_ESCAPE;",
        '                        reason = "H-02_NULL_BYTE";',
        "                    } else if (active_roots > 0u) {",
        "                        bool inside = false;",
        "                        for (uint32_t r = 0; r < active_roots; ++r) {",
        "                            if (cqur_path_within_canonical_root(local_path, canon_roots[r], canon_root_lens[r])) {",
        "                                inside = true; break;",
        "                            }",
        "                        }",
        "                        if (!inside) {",
        "                            decision = DECISION_DENY_ROOT_ESCAPE;",
        '                            reason = "H-02_ROOT_ESCAPE";',
        "                        }",
        "                    }",
        "                }",
        "                if (decision == DECISION_ALLOW) {",
        "                    uint32_t eidx = matched->effect_idx;",
        "                    if ((flags & FLAG_PATH_CHECK_ONLY) != 0u) {",
        "                        rem_ref = (matched->refractory > effect_counts[eidx]) ? (matched->refractory - effect_counts[eidx]) : 0u;",
        "                    } else {",
        "                        uint32_t used = effect_counts[eidx] + 1u;",
        "                        if (used > matched->refractory) {",
        "                            decision = DECISION_DENY_REFRACTORY;",
        '                            reason = "H-03_REFRACTORY";',
        "                            rem_ref = 0u;",
        "                        } else {",
        "                            effect_counts[eidx] = used;",
        "                            rem_ref = matched->refractory - used;",
        "                            if (heat < 0xFFFFFFFFu) heat += 1u;",
        "                        }",
        "                    }",
        "                }",
        "            }",
        "        }",
        "",
        "        /* Wait until response ring has free space, failing closed on corruption */",
        "        while (true) {",
        "            uint32_t rt_now = CQUR_LOAD_ACQ32(&reg->header.resp_tail);",
        "            uint32_t pending_r = (uint32_t)(resp_head - rt_now);",
        "            if (pending_r > CQUR_RING_SLOTS) {",
        '                cqur_emit_fault(reg, &resp_head, seq_id, "H-00_RING_CORRUPT");',
        "                exit_code = 5;",
        "                goto monitor_exit;",
        "            }",
        "            if (pending_r < CQUR_RING_SLOTS) break;",
        "            if (CQUR_LOAD_ACQ32(&reg->header.shutdown_flag) != 0u ||",
        "                CQUR_LOAD_ACQ32(&reg->header.ring_fault) != 0u) {",
        "                goto monitor_exit;",
        "            }",
        "            CQUR_PAUSE();",
        "        }",
        "",
        "        cqur_resp_slot_t* resp = &reg->resp_ring[resp_head & CQUR_RING_MASK];",
        "        resp->seq_id = seq_id;",
        "        resp->decision = decision;",
        "        resp->band = band;",
        "        resp->remaining_refractory = rem_ref;",
        "        resp->heat = heat;",
        "        if ((flags & FLAG_WITH_RECEIPT) != 0u) {",
        "            uint8_t digest_in[160];",
        "            int safe_tlen = (int)((tlen < CQUR_TOOL_MAX) ? tlen : (CQUR_TOOL_MAX - 1u));",
        "            int n = snprintf((char*)digest_in, sizeof(digest_in), \"%llu|%u|%.*s|%s\",",
        "                             (unsigned long long)seq_id, decision, safe_tlen, local_tool, reason);",
        "            if (n > 0) cqur_sha256_64(digest_in, (size_t)n, resp->receipt_sha256);",
        "            resp->monitor_ns = cqur_now_ns() - t_start;",
        "        } else {",
        "            resp->receipt_sha256[0] = '\\0';",
        "            resp->monitor_ns = 0ull;",
        "        }",
        "        strncpy(resp->reason, reason, CQUR_REASON_MAX - 1u);",
        "        resp->reason[CQUR_REASON_MAX - 1u] = '\\0';",
        "",
        "        reg->header.total_requests += 1ull;",
        "        if (decision != DECISION_ALLOW) reg->header.total_denied += 1ull;",
        "",
        "        req_tail += 1u;",
        "        resp_head += 1u;",
        "        CQUR_STORE_REL32(&reg->header.req_tail, req_tail);",
        "        CQUR_STORE_REL32(&reg->header.resp_head, resp_head);",
        "    }",
        "",
        "monitor_exit:",
        "#if defined(_WIN32)",
        "    cqur_close_shm(reg, shm_handle);",
        "#else",
        "    cqur_close_shm(reg, shm_fd);",
        "#endif",
        "    return exit_code;",
        "}",
    ])
    return "\n".join(lines) + "\n"


def emit_c23_shm_bench_client() -> str:
    """Emit a standalone native C23 host benchmark client for SHM round-trip latency."""
    return "\n".join([
        _C23_SHM_HEADER,
        _C23_SHM_MONITOR_HELPERS,
        "",
        "static int cmp_u64(const void* a, const void* b) {",
        "    uint64_t x = *(const uint64_t*)a, y = *(const uint64_t*)b;",
        "    return (x > y) - (x < y);",
        "}",
        "",
        "int main(int argc, char** argv) {",
        '    if (argc < 4) { fprintf(stderr, "usage: cqur_shm_bench <shm_name> <tool> <iters> [path]\\n"); return 2; }',
        "    const char* shm_name = argv[1];",
        "    const char* tool = argv[2];",
        "    uint32_t iters = (uint32_t)strtoul(argv[3], NULL, 10);",
        "    const char* path = (argc >= 5) ? argv[4] : NULL;",
        "    uint32_t tlen = (uint32_t)strlen(tool);",
        "    uint32_t plen = path ? (uint32_t)strlen(path) : 0u;",
        "#if defined(_WIN32)",
        "    HANDLE shm_handle = NULL;",
        "    cqur_shm_region_t* reg = cqur_open_shm(shm_name, &shm_handle);",
        "#else",
        "    int shm_fd = -1;",
        "    cqur_shm_region_t* reg = cqur_open_shm(shm_name, &shm_fd);",
        "#endif",
        "    if (!reg) { fprintf(stderr, \"CLIENT_SHM_OPEN_FAILED\\n\"); return 3; }",
        "    while (CQUR_LOAD_ACQ32(&reg->header.monitor_ready) == 0u) CQUR_PAUSE();",
        "",
        "    uint32_t sample_cap = (iters < 100000u) ? iters : 100000u;",
        "    uint64_t* samples = (uint64_t*)malloc(sizeof(uint64_t) * sample_cap);",
        "    if (!samples) return 4;",
        "",
        "    uint32_t req_head = CQUR_LOAD_ACQ32(&reg->header.req_head);",
        "    uint32_t resp_tail = CQUR_LOAD_ACQ32(&reg->header.resp_tail);",
        "    uint64_t allow_count = 0ull;",
        "",
        "    /* Warmup 1000 iterations */",
        "    for (uint32_t w = 0; w < 1000u; ++w) {",
        "        cqur_req_slot_t* req = &reg->req_ring[req_head & CQUR_RING_MASK];",
        "        req->seq_id = w + 1ull;",
        "        req->flags = path ? FLAG_HAS_PATH : 0u;",
        "        req->tool_len = tlen;",
        "        memcpy(req->tool_name, tool, tlen + 1u);",
        "        if (path) { req->path_len = plen; memcpy(req->path_arg, path, plen + 1u); } else { req->path_len = 0u; }",
        "        req_head += 1u;",
        "        CQUR_STORE_REL32(&reg->header.req_head, req_head);",
        "        while (CQUR_LOAD_ACQ32(&reg->header.resp_head) == resp_tail) CQUR_PAUSE();",
        "        resp_tail += 1u;",
        "        CQUR_STORE_REL32(&reg->header.resp_tail, resp_tail);",
        "    }",
        "",
        "    uint64_t t_all_0 = cqur_now_ns();",
        "    for (uint32_t i = 0; i < iters; ++i) {",
        "        uint64_t t0 = (i < sample_cap) ? cqur_now_ns() : 0ull;",
        "        cqur_req_slot_t* req = &reg->req_ring[req_head & CQUR_RING_MASK];",
        "        req->seq_id = 1000ull + i + 1ull;",
        "        req->flags = path ? FLAG_HAS_PATH : 0u;",
        "        req->tool_len = tlen;",
        "        memcpy(req->tool_name, tool, tlen + 1u);",
        "        if (path) { req->path_len = plen; memcpy(req->path_arg, path, plen + 1u); } else { req->path_len = 0u; }",
        "        req_head += 1u;",
        "        CQUR_STORE_REL32(&reg->header.req_head, req_head);",
        "        while (CQUR_LOAD_ACQ32(&reg->header.resp_head) == resp_tail) CQUR_PAUSE();",
        "        cqur_resp_slot_t* resp = &reg->resp_ring[resp_tail & CQUR_RING_MASK];",
        "        if (resp->decision == DECISION_ALLOW) allow_count++;",
        "        resp_tail += 1u;",
        "        CQUR_STORE_REL32(&reg->header.resp_tail, resp_tail);",
        "        if (i < sample_cap) samples[i] = cqur_now_ns() - t0;",
        "    }",
        "    uint64_t t_all_ns = cqur_now_ns() - t_all_0;",
        "    if (t_all_ns == 0ull) t_all_ns = 1ull;",
        "",
        "    qsort(samples, sample_cap, sizeof(uint64_t), cmp_u64);",
        "    uint64_t p50 = samples[sample_cap / 2u];",
        "    uint64_t p95 = samples[(sample_cap * 95u) / 100u];",
        "    uint64_t p99 = samples[(sample_cap * 99u) / 100u];",
        "    double mean_ns = (double)t_all_ns / (double)iters;",
        "    double ops_sec = ((double)iters * 1e9) / (double)t_all_ns;",
        '    printf("SHM_C23_OK|%u|%.3f|%.2f|%llu|%llu|%llu|%.0f|%llu\\n",',
        "           iters, (double)t_all_ns / 1e6, mean_ns,",
        "           (unsigned long long)p50, (unsigned long long)p95, (unsigned long long)p99,",
        "           ops_sec, (unsigned long long)allow_count);",
        "    free(samples);",
        "#if defined(_WIN32)",
        "    cqur_close_shm(reg, shm_handle);",
        "#else",
        "    cqur_close_shm(reg, shm_fd);",
        "#endif",
        "    return 0;",
        "}",
    ]) + "\n"


def _find_vcvars() -> Optional[str]:
    if os.name != "nt":
        return None
    pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    vswhere = Path(pf86) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    if not vswhere.exists():
        return None
    r = subprocess.run(
        [
            str(vswhere),
            "-latest",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ],
        capture_output=True,
        text=True,
    )
    inst = r.stdout.strip()
    if not inst:
        return None
    vc = Path(inst) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
    return str(vc) if vc.exists() else None


def find_c23_toolchain() -> Optional[Tuple[str, str]]:
    """Return (kind, path) for an available C23 compiler ('msvc', 'clang', 'gcc') or None."""
    if os.name == "nt":
        if shutil.which("cl"):
            return ("msvc_direct", shutil.which("cl") or "cl")
        vc = _find_vcvars()
        if vc:
            return ("msvc_vcvars", vc)
    for cc in ("clang", "gcc"):
        found = shutil.which(cc)
        if found:
            return (cc, found)
    return None


def compile_c23_binary(c_source: str, out_exe: Path) -> Path:
    """Compile C23 source text to an executable binary at out_exe."""
    tc = find_c23_toolchain()
    if tc is None:
        raise ShmIpcError("No C23 compiler (MSVC cl, clang, or gcc) available")
    kind, tool = tc
    c_file = out_exe.with_suffix(".c")
    c_file.write_text(c_source, encoding="ascii")

    if kind == "msvc_vcvars":
        obj_file = out_exe.with_suffix(".obj")
        cmd = (
            f'"{tool}" >nul && cl /nologo /std:clatest /O2 '
            f'/Fo:"{obj_file}" "{c_file}" /Fe:"{out_exe}"'
        )
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        if r.returncode != 0:
            raise ShmIpcError(f"MSVC compile failed: {r.stdout}\n{r.stderr}")
    elif kind == "msvc_direct":
        obj_file = out_exe.with_suffix(".obj")
        r = subprocess.run(
            [tool, "/nologo", "/std:clatest", "/O2", f"/Fo:{obj_file}", str(c_file), f"/Fe:{out_exe}"],
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            raise ShmIpcError(f"MSVC compile failed: {r.stdout}\n{r.stderr}")
    else:
        r = subprocess.run(
            [tool, "-std=c23", "-O2", str(c_file), "-o", str(out_exe)],
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            raise ShmIpcError(f"{kind} compile failed: {r.stdout}\n{r.stderr}")
    return out_exe


class ShmPolicyMonitor:
    """Lifecycle wrapper compiling and spawning a live C23 SHM reference monitor."""

    def __init__(self, ir: Dict[str, Any], work_dir: Optional[Path] = None):
        self.ir = ir
        self._tmp_ctx: Optional[tempfile.TemporaryDirectory] = None
        if work_dir is None:
            self._tmp_ctx = tempfile.TemporaryDirectory()
            self.work_dir = Path(self._tmp_ctx.name)
        else:
            self.work_dir = Path(work_dir)
            self.work_dir.mkdir(parents=True, exist_ok=True)
        self.exe_path = self.work_dir / ("cqur_shm_monitor.exe" if os.name == "nt" else "cqur_shm_monitor")
        self.bridge: Optional[ShmRingBridge] = None
        self.proc: Optional[subprocess.Popen] = None

    def start(self, timeout_s: float = 5.0) -> ShmRingBridge:
        c_src = emit_c23_shm_monitor(self.ir)
        compile_c23_binary(c_src, self.exe_path)
        self.bridge = ShmRingBridge(
            ir_sha256=self.ir["ir_sha256"],
            create=True,
            backing_dir=self.work_dir,
        )
        self.proc = subprocess.Popen(
            [str(self.exe_path), self.bridge.shm_name],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            self.bridge.wait_monitor_ready(timeout_s=timeout_s)
        except Exception:
            self.stop()
            raise
        return self.bridge

    def stop(self) -> None:
        if self.bridge is not None:
            self.bridge.signal_shutdown()
        if self.proc is not None:
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=2)
            finally:
                if self.proc.stdout:
                    self.proc.stdout.close()
                if self.proc.stderr:
                    self.proc.stderr.close()
            self.proc = None
        if self.bridge is not None:
            self.bridge.close()
            self.bridge = None
        if self._tmp_ctx is not None:
            self._tmp_ctx.cleanup()
            self._tmp_ctx = None

    def __enter__(self) -> ShmRingBridge:
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


def run_shm_benchmark(
    src_text: str,
    label: str = "preset:blender",
    py_iters: int = 10000,
    c23_iters: int = 100000,
) -> Dict[str, Any]:
    """Benchmark stdio MCP proxy vs lock-free SHM IPC (Python host & C23 host) vs C23 floor."""
    ir = verify_and_lower(Parser(tokenize(src_text)).parse_program())
    ir_bench = json.loads(json.dumps(ir))
    for e in ir_bench["effects"]:
        e["refractory"] = max(int(e["refractory"]), py_iters + c23_iters + 100000)

    ops = ir_bench["effects"][0].get("ops", []) if ir_bench["effects"] else []
    tool_name = ops[0]["name"] if ops else "ping"
    tool_bytes = tool_name.encode("ascii")

    results: Dict[str, Any] = {
        "label": label,
        "spec_id": ir["spec_id"],
        "ir_sha256": ir["ir_sha256"],
        "tool": tool_name,
        "shm_region_bytes": SHM_REGION_SIZE,
        "ring_slots": CQUR_RING_SLOTS,
    }

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)

        # Tier 1: Live stdio MCP proxy baseline (1,000 JSON-RPC calls)
        srv = tdp / "fast_mcp.py"
        srv.write_text(
            "import json, sys\n"
            "for line in sys.stdin:\n"
            "    m = json.loads(line)\n"
            "    if 'id' in m:\n"
            "        sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'ok':True}}) + '\\n')\n"
            "        sys.stdout.flush()\n",
            encoding="ascii",
        )
        stdio_iters = 1000
        reqs = [
            json.dumps({
                "jsonrpc": "2.0",
                "id": i,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": {}},
            })
            for i in range(1, stdio_iters + 1)
        ]
        payload = "\n".join(reqs) + "\n"
        t0 = time.perf_counter()
        run_mcp_proxy(ir_bench, [sys.executable, str(srv)], in_stream=io.StringIO(payload), out_stream=io.StringIO())
        stdio_ms = (time.perf_counter() - t0) * 1000.0
        results["stdio_proxy"] = {
            "iters": stdio_iters,
            "total_ms": round(stdio_ms, 3),
            "us_per_op": round((stdio_ms * 1000.0) / stdio_iters, 2),
            "ops_per_sec": round(stdio_iters / (stdio_ms / 1000.0), 1),
        }

        if find_c23_toolchain() is None:
            results["c23_available"] = False
            return results
        results["c23_available"] = True

        # Tier 2 & 3: Lock-Free Shared-Memory Ring Buffer <-> Live C23 Reference Monitor
        with ShmPolicyMonitor(ir_bench, work_dir=tdp) as bridge:
            # Warmup Python -> C23 SHM path
            for _ in range(500):
                bridge.submit_fast_allow_check(tool_bytes)

            # Tier 2a: Python host <-> C23 monitor (tool capability check, zero-copy)
            py_samples: List[int] = []
            t0 = time.perf_counter()
            ok_cnt = 0
            for _ in range(py_iters):
                s0 = time.perf_counter_ns()
                if bridge.submit_fast_allow_check(tool_bytes) == DECISION_ALLOW:
                    ok_cnt += 1
                py_samples.append(time.perf_counter_ns() - s0)
            py_shm_ms = (time.perf_counter() - t0) * 1000.0
            py_samples.sort()
            results["py_to_c23_shm"] = {
                "iters": py_iters,
                "allowed": ok_cnt,
                "total_ms": round(py_shm_ms, 3),
                "us_per_op": round((py_shm_ms * 1000.0) / py_iters, 3),
                "ns_per_op": round((py_shm_ms * 1e6) / py_iters, 1),
                "p50_ns": int(py_samples[py_iters // 2]),
                "p95_ns": int(py_samples[(py_iters * 95) // 100]),
                "p99_ns": int(py_samples[(py_iters * 99) // 100]),
                "ops_per_sec": round(py_iters / (py_shm_ms / 1000.0), 1),
            }

            # Tier 2b: Python host <-> C23 monitor with root path confinement check
            sample_path = b"sample.txt"
            py_path_samples: List[int] = []
            t0 = time.perf_counter()
            ok_path = 0
            for _ in range(py_iters):
                s0 = time.perf_counter_ns()
                if bridge.submit_fast_allow_check(tool_bytes, sample_path) == DECISION_ALLOW:
                    ok_path += 1
                py_path_samples.append(time.perf_counter_ns() - s0)
            py_path_ms = (time.perf_counter() - t0) * 1000.0
            py_path_samples.sort()
            results["py_to_c23_shm_with_path"] = {
                "iters": py_iters,
                "allowed": ok_path,
                "total_ms": round(py_path_ms, 3),
                "us_per_op": round((py_path_ms * 1000.0) / py_iters, 3),
                "ns_per_op": round((py_path_ms * 1e6) / py_iters, 1),
                "p50_ns": int(py_path_samples[py_iters // 2]),
                "p95_ns": int(py_path_samples[(py_iters * 95) // 100]),
                "p99_ns": int(py_path_samples[(py_iters * 99) // 100]),
                "ops_per_sec": round(py_iters / (py_path_ms / 1000.0), 1),
            }

            # Tier 3a: Native C23 host <-> Native C23 monitor over SHM (tool check)
            client_exe = tdp / ("cqur_shm_bench.exe" if os.name == "nt" else "cqur_shm_bench")
            compile_c23_binary(emit_c23_shm_bench_client(), client_exe)
            r_c23 = subprocess.run(
                [str(client_exe), bridge.shm_name, tool_name, str(c23_iters)],
                capture_output=True,
                text=True,
                check=True,
            )
            for ln in r_c23.stdout.splitlines():
                if ln.startswith("SHM_C23_OK|"):
                    _, it_s, ms_s, mean_s, p50_s, p95_s, p99_s, ops_s, acc_s = ln.split("|")
                    results["c23_to_c23_shm"] = {
                        "iters": int(it_s),
                        "allowed": int(acc_s),
                        "total_ms": float(ms_s),
                        "mean_ns": float(mean_s),
                        "p50_ns": int(p50_s),
                        "p95_ns": int(p95_s),
                        "p99_ns": int(p99_s),
                        "ops_per_sec": float(ops_s),
                    }

            # Tier 3b: Native C23 host <-> Native C23 monitor over SHM (tool + root path check)
            r_c23_p = subprocess.run(
                [str(client_exe), bridge.shm_name, tool_name, str(c23_iters), "sample.txt"],
                capture_output=True,
                text=True,
                check=True,
            )
            for ln in r_c23_p.stdout.splitlines():
                if ln.startswith("SHM_C23_OK|"):
                    _, it_s, ms_s, mean_s, p50_s, p95_s, p99_s, ops_s, acc_s = ln.split("|")
                    results["c23_to_c23_shm_with_path"] = {
                        "iters": int(it_s),
                        "allowed": int(acc_s),
                        "total_ms": float(ms_s),
                        "mean_ns": float(mean_s),
                        "p50_ns": int(p50_s),
                        "p95_ns": int(p95_s),
                        "p99_ns": int(p99_s),
                        "ops_per_sec": float(ops_s),
                    }

    return results


def format_shm_benchmark(res: Dict[str, Any]) -> str:
    """Format Track B shared-memory benchmark results in strict 7-bit ASCII."""
    lines = [
        f"=== C-qUR TRACK B: LOCK-FREE SHM IPC BENCHMARK ({res['label']}) ===",
        f"Spec: {res['spec_id']} | IR-SHA256: {res['ir_sha256'][:16]} | SHM: {res['shm_region_bytes']}B ({res['ring_slots']} slots)",
    ]
    st = res["stdio_proxy"]
    lines.append(
        f"1. STDIO_PROXY_BASELINE:  {st['iters']:,} calls = {st['total_ms']:.2f} ms "
        f"({st['us_per_op']:.2f} us/op | {st['ops_per_sec']:,.0f} ops/sec)"
    )
    if not res.get("c23_available"):
        lines.append("2. SHM_C23_MONITOR:       No C23 compiler found on host")
        return "\n".join(lines)

    py = res["py_to_c23_shm"]
    spd_py = st["us_per_op"] / py["us_per_op"] if py["us_per_op"] > 0 else 0.0
    lines.append(
        f"2. PY_TO_C23_SHM_IPC:     {py['iters']:,} calls = {py['total_ms']:.2f} ms "
        f"(mean={py['ns_per_op']:.1f} ns | p50={py['p50_ns']} ns | p95={py['p95_ns']} ns | p99={py['p99_ns']} ns | "
        f"{py['ops_per_sec']:,.0f} ops/sec | {spd_py:.1f}x vs stdio)"
    )
    pyp = res["py_to_c23_shm_with_path"]
    spd_pyp = st["us_per_op"] / pyp["us_per_op"] if pyp["us_per_op"] > 0 else 0.0
    lines.append(
        f"3. PY_TO_C23_SHM_PATH:    {pyp['iters']:,} calls = {pyp['total_ms']:.2f} ms "
        f"(mean={pyp['ns_per_op']:.1f} ns | p50={pyp['p50_ns']} ns | p95={pyp['p95_ns']} ns | p99={pyp['p99_ns']} ns | "
        f"{pyp['ops_per_sec']:,.0f} ops/sec | {spd_pyp:.1f}x vs stdio)"
    )
    if "c23_to_c23_shm" in res:
        c23 = res["c23_to_c23_shm"]
        spd_c23 = (st["us_per_op"] * 1000.0) / c23["mean_ns"] if c23["mean_ns"] > 0 else 0.0
        lines.append(
            f"4. C23_TO_C23_SHM_IPC:    {c23['iters']:,} calls = {c23['total_ms']:.2f} ms "
            f"(mean={c23['mean_ns']:.2f} ns | p50={c23['p50_ns']} ns | p95={c23['p95_ns']} ns | p99={c23['p99_ns']} ns | "
            f"{c23['ops_per_sec']:,.0f} ops/sec | {spd_c23:.1f}x vs stdio)"
        )
    if "c23_to_c23_shm_with_path" in res:
        c23p = res["c23_to_c23_shm_with_path"]
        spd_c23p = (st["us_per_op"] * 1000.0) / c23p["mean_ns"] if c23p["mean_ns"] > 0 else 0.0
        lines.append(
            f"5. C23_TO_C23_SHM_PATH:   {c23p['iters']:,} calls = {c23p['total_ms']:.2f} ms "
            f"(mean={c23p['mean_ns']:.2f} ns | p50={c23p['p50_ns']} ns | p95={c23p['p95_ns']} ns | p99={c23p['p99_ns']} ns | "
            f"{c23p['ops_per_sec']:,.0f} ops/sec | {spd_c23p:.1f}x vs stdio)"
        )
    return "\n".join(lines)
