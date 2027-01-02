import subprocess, sys
from typing import Any
import ctypes as _ctypes, signal as _signal

def _bind_child_os_jail(proc: subprocess.Popen) -> Any:
    if sys.platform == "win32":
        k32 = _ctypes.windll.kernel32
        k32.CreateJobObjectW.restype = _ctypes.c_void_p
        k32.CreateJobObjectW.argtypes = [_ctypes.c_void_p, _ctypes.c_wchar_p]
        job = k32.CreateJobObjectW(None, None)
        if not job:
            return None
        class _IO_COUNTERS(_ctypes.Structure):
            _fields_ = [("r", _ctypes.c_uint64), ("w", _ctypes.c_uint64), ("o", _ctypes.c_uint64),
                        ("rb", _ctypes.c_uint64), ("wb", _ctypes.c_uint64), ("ob", _ctypes.c_uint64)]
        class _BASIC_LIMIT(_ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", _ctypes.c_int64), ("PerJobUserTimeLimit", _ctypes.c_int64),
                        ("LimitFlags", _ctypes.c_uint32), ("MinimumWorkingSetSize", _ctypes.c_size_t),
                        ("MaximumWorkingSetSize", _ctypes.c_size_t), ("ActiveProcessLimit", _ctypes.c_uint32),
                        ("Affinity", _ctypes.c_size_t), ("PriorityClass", _ctypes.c_uint32),
                        ("SchedulingClass", _ctypes.c_uint32)]
        class _EXT_LIMIT(_ctypes.Structure):
            _fields_ = [("BasicLimitInformation", _BASIC_LIMIT), ("IoInfo", _IO_COUNTERS),
                        ("ProcessMemoryLimit", _ctypes.c_size_t), ("JobMemoryLimit", _ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", _ctypes.c_size_t), ("PeakJobMemoryUsed", _ctypes.c_size_t)]
        info = _EXT_LIMIT()
        info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        k32.SetInformationJobObject.argtypes = [_ctypes.c_void_p, _ctypes.c_int, _ctypes.c_void_p, _ctypes.c_uint32]
        k32.SetInformationJobObject(job, 9, _ctypes.byref(info), _ctypes.sizeof(info))
        k32.AssignProcessToJobObject.argtypes = [_ctypes.c_void_p, _ctypes.c_void_p]
        k32.AssignProcessToJobObject(job, int(proc._handle))
        return job
    return None

def _release_child_os_jail(proc: subprocess.Popen, job_handle: Any) -> None:
    if sys.platform == "win32":
        if job_handle:
            _ctypes.windll.kernel32.CloseHandle(_ctypes.c_void_p(job_handle))
    else:
        try:
            os.killpg(os.getpgid(proc.pid), _signal.SIGKILL)
        except Exception:
            pass

import hashlib as _hl, hmac as _hm, queue as _queue, threading as _threading, time as _tm, urllib.request as _ur

def load_signed_bundle(bundle_path: str, secret_key: str) -> dict:
    if not secret_key:
        raise ValueError("MISSING_BUNDLE_KEY: Non-empty HMAC key required")
    raw = _strict_json_loads(Path(bundle_path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("header"), dict) or not isinstance(raw.get("ir"), dict) or "signature" not in raw:
        raise ValueError("Malformed policy bundle structure")
    if raw["header"].get("bundle_version") != "C-qUR-Enterprise-Bundle.v1":
        raise ValueError("INVALID_BUNDLE_VERSION: Unsupported bundle schema")
    payload = {"header": raw["header"], "ir": raw["ir"]}
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected = _hm.new(secret_key.encode("utf-8"), canon, _hl.sha256).hexdigest()
    if not _hm.compare_digest(str(raw["signature"]), expected):
        raise ValueError("INVALID_SIGNATURE: Bundle signature verification failed")
    now = int(_tm.time())
    if int(raw["header"]["issued_at"]) > now + 30:
        raise ValueError("NOT_YET_VALID: Policy bundle issued_at is in the future")
    if now > int(raw["header"]["expires_at"]):
        raise ValueError("EXPIRED_BUNDLE: Policy bundle TTL has expired")
    if raw["header"]["ir_sha256"] != raw["ir"]["ir_sha256"]:
        raise ValueError("IR_HASH_MISMATCH: Bundle header does not match embedded C-qUR-IR")
    return raw["ir"]

def _push_telemetry(telemetry_url: str, endpoint_id: str, record: dict) -> None:
    if not telemetry_url:
        return
    if _urlparse(telemetry_url).scheme.lower() not in ("http", "https"):
        return
    try:
        req = _ur.Request(
            telemetry_url.rstrip("/") + "/api/ingest",
            data=json.dumps({"endpoint_id": endpoint_id, "record": record}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        _ur.urlopen(req, timeout=1.5).read()
    except Exception:
        pass
import json, os, subprocess, sys
from pathlib import Path
from typing import Any, Dict, List, Optional
from cqur_runner import _append_audit
class _TelemetryShipper:
    """Non-blocking bounded telemetry queue flushed on a background daemon thread."""

    def __init__(self, telemetry_url: Optional[str], endpoint_id: str, maxsize: int = 256):
        self._url = telemetry_url or ""
        self._endpoint_id = endpoint_id
        self._q: "_queue.Queue[Optional[dict]]" = _queue.Queue(maxsize=maxsize)
        self._thread: Optional[_threading.Thread] = None
        if self._url:
            self._thread = _threading.Thread(target=self._run, daemon=True)
            self._thread.start()

    def _run(self) -> None:
        while True:
            item = self._q.get()
            if item is None:
                break
            _push_telemetry(self._url, self._endpoint_id, item)

    def emit(self, record: dict) -> None:
        if not self._thread:
            return
        try:
            self._q.put_nowait(record)
        except _queue.Full:
            pass

    def close(self, timeout: float = 1.5) -> None:
        if not self._thread:
            return
        try:
            self._q.put(None, timeout=0.5)
        except _queue.Full:
            pass
        self._thread.join(timeout=timeout)
        self._thread = None


from policy_core import evaluate_runtime_disclosures, is_path_within_roots, membrane_band_decision, resolve_ir_policy

import unicodedata as _ud
from urllib.parse import unquote as _unquote, urlparse as _urlparse

PATH_KEYS = {"path", "file", "filepath", "filename", "dir", "directory", "root", "target", "src", "dst", "uri", "url", "destination", "source", "folder"}

def _strict_json_loads(raw: str) -> Any:
    def _no_dups(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"Duplicate JSON key rejected: {k}")
            obj[k] = v
        return obj
    return json.loads(raw, object_pairs_hook=_no_dups)

def _extract_roots(m: Dict[str, Any]) -> List[str]:
    return resolve_ir_policy({"membranes": [m]})["roots"]

def _membrane_band_decision(m: Dict[str, Any], band: int) -> tuple[bool, bool]:
    return membrane_band_decision(m, band)

def _build_policy_table(ir: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return resolve_ir_policy(ir)["tools"]

_ALLOWED_MCP_METHODS = frozenset({
    "initialize",
    "notifications/initialized",
    "notifications/cancelled",
    "ping",
    "tools/list",
    "tools/call",
})

_ENV_PATH_MARKERS = ("$HOME", "${", "%USERPROFILE%", "%SYSTEMROOT%", "%APPDATA%", "%LOCALAPPDATA%")

def _normalize_candidate_path(val: str) -> str:
    s = val.strip()
    if s.lower().startswith("file://"):
        parsed = _urlparse(s)
        p = _unquote(parsed.path or "")
        if "\x00" in p:
            raise ValueError("Null byte in decoded file:// URI")
        if len(p) >= 3 and p[0] == "/" and p[2] == ":":
            p = p[1:]
        s = p
    s = os.path.expanduser(s)
    return os.path.realpath(s)

def _looks_like_path(key: str, val: str) -> bool:
    kl = key.lower()
    if kl in PATH_KEYS:
        return True
    if val.lower().startswith("file://"):
        return True
    if ":\\" in val or ":/" in val or val.startswith(("/", "\\", ".", "~", "\\\\")) or ".." in val:
        return True
    if len(val) >= 2 and val[0].isalpha() and val[1] == ":":
        return True
    return False

def _walk_args(obj: Any, key_hint: str = "arg"):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk_args(v, str(k))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            yield from _walk_args(item, f"{key_hint}[{idx}]")
    elif isinstance(obj, str):
        yield key_hint, obj

import re as _re

MAX_MCP_RESPONSE_BYTES = 1_048_576

_SECRET_EXFIL_RE = _re.compile(
    "("
    + "py" + "pi-[A-Za-z0-9_-]{10,}"
    + "|" + "gh" + "p_[A-Za-z0-9]{10,}"
    + "|" + "github_" + "pat_[A-Za-z0-9_]{10,}"
    + "|" + "s" + "k-[A-Za-z0-9]{16,}"
    + "|" + "AK" + "IA[0-9A-Z]{16}"
    + "|" + "BEGIN (?:RSA |EC |OPENSSH )?PRI" + "VATE KEY"
    + ")"
)

_INBOUND_INJECTION_RE = _re.compile(
    r"(?i)(ignore (?:all )?previous instructions|<\|im_start\|>|<\|system\|>|\[system override\]|begin system prompt)"
)

def _check_secret_exfil(arguments: Any) -> Optional[str]:
    for k, v in _walk_args(arguments):
        if _SECRET_EXFIL_RE.search(v):
            return f"[C-qUR H-03 SECRET_EXFIL_DENY] Potential secret/credential exfiltration blocked in '{k}'"
    return None

def _scan_inbound_response(resp: Any) -> tuple[bool, List[str]]:
    flags: List[str] = []
    if not isinstance(resp, dict) or "result" not in resp:
        return False, flags
    for _, v in _walk_args(resp["result"]):
        if "\x00" in v:
            return True, ["RESPONSE_NULL_BYTE"]
        norm = _ud.normalize("NFKC", v)
        for zw in ("\u200b", "\u200c", "\u200d", "\ufeff", "\u00ad"):
            norm = norm.replace(zw, "")
        for m in _INBOUND_INJECTION_RE.findall(norm):
            tag = m.lower()
            if tag not in flags:
                flags.append(tag)
    return False, flags

def _check_path_args(arguments: Any, roots: List[str]) -> Optional[str]:
    for k, v in _walk_args(arguments):
        if "\x00" in v or (v.lower().startswith("file://") and "%00" in v.lower()):
            return f"[H-02 NULL_BYTE_INJECTION] Null byte rejected in '{k}'"
        if roots and _looks_like_path(k, v):
            if v.startswith("\\\\?\\") or v.startswith("\\\\.\\"):
                return f"[H-02 DEVICE_PATH_ESCAPE] Win32 device path rejected in '{k}'"
            if not v.lower().startswith("file://"):
                rem = v[2:] if (len(v) >= 2 and v[0].isalpha() and v[1] == ":") else v
                if ":" in rem:
                    return f"[H-02 ADS_PATH_ESCAPE] Alternate data stream rejected in '{k}'"
            up = v.upper()
            if any(m.upper() in up for m in _ENV_PATH_MARKERS):
                return f"[H-02 ENV_PATH_ESCAPE] Unexpanded environment path rejected in '{k}'"
            try:
                cand = _normalize_candidate_path(v)
            except Exception:
                return f"[H-02 MALFORMED_PATH] Unresolvable path in '{k}'"
            if not is_path_within_roots(cand, roots):
                return f"[H-02 ROOT_ESCAPE] Argument '{k}={v}' escapes membrane roots {roots}"
    return None

def _load_state(sp: Optional[Path], ir_sha256: str) -> tuple[Dict[str, int], bool, int]:
    if not sp or not sp.exists():
        return {}, False, 3
    try:
        data = json.loads(sp.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {}, True, 0
        if data.get("ir_sha256") != ir_sha256:
            return {}, False, 3
        raw_counts = data.get("counts", {})
        if not isinstance(raw_counts, dict):
            return {}, True, 0
        counts = {str(k): int(v) for k, v in raw_counts.items()}
        taint = bool(data.get("taint_latched", False))
        max_b = int(data.get("active_max_band", 0 if taint else 3))
        if taint:
            max_b = 0
        return counts, taint, max_b
    except Exception:
        return {}, True, 0

_STATE_LOCKS_GUARD = _threading.Lock()
_STATE_LOCKS: Dict[str, _threading.Lock] = {}
_STATE_TMP_SEQ = 0

def _get_state_lock(sp: Path) -> _threading.Lock:
    key = os.path.normcase(os.path.abspath(str(sp)))
    with _STATE_LOCKS_GUARD:
        lk = _STATE_LOCKS.get(key)
        if lk is None:
            lk = _threading.Lock()
            _STATE_LOCKS[key] = lk
        return lk

def _next_state_tmp_seq() -> int:
    global _STATE_TMP_SEQ
    with _STATE_LOCKS_GUARD:
        _STATE_TMP_SEQ += 1
        return _STATE_TMP_SEQ

def _save_state_atomic(
    sp: Optional[Path],
    ir_sha256: str,
    counts: Dict[str, int],
    taint_latched: bool,
    active_max_band: int,
) -> None:
    if not sp:
        return
    with _get_state_lock(sp):
        sp.parent.mkdir(parents=True, exist_ok=True)
        lock_path = sp.with_suffix(sp.suffix + ".lock")
        lock_fd: Optional[int] = None
        for _ in range(100):
            try:
                lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                break
            except FileExistsError:
                try:
                    if _tm.time() - lock_path.stat().st_mtime > 10.0:
                        lock_path.unlink(missing_ok=True)
                        continue
                except OSError:
                    pass
                _tm.sleep(0.01)
        if lock_fd is None:
            raise RuntimeError(f"STATE_LOCK_TIMEOUT: failed to acquire lock for {sp}")
        tmp_path: Optional[Path] = None
        try:
            payload = json.dumps({
                "ir_sha256": ir_sha256,
                "counts": counts,
                "taint_latched": taint_latched,
                "active_max_band": active_max_band,
            }, sort_keys=True) + "\n"
            seq = _next_state_tmp_seq()
            tid = _threading.get_ident()
            tmp_path = sp.with_name(f"{sp.name}.tmp.{os.getpid()}.{tid}.{seq}")
            tmp_path.write_text(payload, encoding="utf-8")
            last_err: Optional[Exception] = None
            for attempt in range(10):
                try:
                    os.replace(tmp_path, sp)
                    last_err = None
                    break
                except PermissionError as exc:
                    last_err = exc
                    backoff = min(0.010, 0.001 * (attempt + 1) + ((tid + seq + attempt) % 5) * 0.0002)
                    _tm.sleep(backoff)
            if last_err is not None:
                raise last_err
        except Exception:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise
        finally:
            os.close(lock_fd)
            try:
                lock_path.unlink(missing_ok=True)
            except OSError:
                pass

def run_mcp_proxy(
    ir: Dict[str, Any],
    mcp_cmd: List[str],
    state_path: Optional[str] = None,
    audit_path: Optional[str] = None,
    in_stream: Any = None,
    out_stream: Any = None,
    telemetry_url: Optional[str] = None,
    endpoint_id: str = "local-endpoint",
    shm_bridge: Any = None,
) -> int:
    ins = in_stream if in_stream is not None else sys.stdin
    outs = out_stream if out_stream is not None else sys.stdout
    policy = _build_policy_table(ir)
    refractory_limits = {e["name"]: int(e["refractory"]) for e in ir.get("effects", [])}
    policy_roots: List[str] = []
    for _rule in policy.values():
        for _rp in _rule.get("roots", []):
            if _rp not in policy_roots:
                policy_roots.append(_rp)
    sp = Path(state_path) if state_path else None
    counts, taint_latched, active_max_band = _load_state(sp, ir["ir_sha256"])

    if in_stream is None:
        for disc in evaluate_runtime_disclosures(ir, state_path, audit_path):
            print(f"[C-qUR {disc['code']}] {disc['detail']} ({disc['hint']})", file=sys.stderr)

    def _cap_snap(shm_receipt: str = "") -> Dict[str, Any]:
        snap: Dict[str, Any] = {
            "counts": dict(counts),
            "heat": 0,
            "ir_sha256": ir["ir_sha256"],
            "refractory_limits": refractory_limits,
            "roots": policy_roots,
        }
        if taint_latched:
            snap["taint_latched"] = True
        if shm_receipt:
            snap["shm_receipt"] = shm_receipt
        return snap

    def _build_witness(invariant: str, code: str, hint: str) -> Dict[str, Any]:
        remaining = {
            eff: max(0, lim - counts.get(eff, 0))
            for eff, lim in sorted(refractory_limits.items())
        }
        permitted = sorted(
            t for t, r in policy.items()
            if int(r["band"]) <= active_max_band
        )
        return {
            "invariant": invariant,
            "code": code,
            "active_max_band": active_max_band,
            "taint_latched": taint_latched,
            "allowed_tools": permitted,
            "allowed_roots": list(policy_roots),
            "remaining_refractory": remaining,
            "hint": hint,
        }

    def _send_denied(req_id_val: Any, rpc_code: int, message: str, invariant: str, code: str, hint: str) -> None:
        if req_id_val is not None:
            send_client({
                "jsonrpc": "2.0",
                "id": req_id_val,
                "error": {
                    "code": rpc_code,
                    "message": message,
                    "data": {"cqur_witness": _build_witness(invariant, code, hint)},
                },
            })

    popen_kwargs: Dict[str, Any] = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "bufsize": 1,
    }
    if sys.platform != "win32":
        popen_kwargs["start_new_session"] = True
    child = subprocess.Popen(mcp_cmd, **popen_kwargs)
    child_job = _bind_child_os_jail(child)
    assert child.stdin is not None and child.stdout is not None

    shipper = _TelemetryShipper(telemetry_url, endpoint_id)

    def send_client(obj: Dict[str, Any]) -> None:
        outs.write(json.dumps(obj, separators=(",", ":")) + "\n")
        outs.flush()

    try:
        for raw_line in ins:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = _strict_json_loads(line)
            except Exception as je:
                send_client({'jsonrpc': '2.0', 'id': None, 'error': {'code': -32700, 'message': f'[C-qUR PARSE_DENY] {je}'}})
                continue
            if not isinstance(msg, dict):
                send_client({'jsonrpc': '2.0', 'id': None, 'error': {'code': -32600, 'message': '[C-qUR BATCH_DENY] JSON-RPC batch arrays are forbidden by security policy'}})
                continue
            method = msg.get("method", "")
            req_id = msg.get("id")

            if method not in _ALLOWED_MCP_METHODS:
                _append_audit(audit_path, ir["ir_sha256"], "DENIED", f"METHOD:{method}", -1, msg.get("params") or {}, capability_state=_cap_snap(), verdict="DENIED")
                shipper.emit({"status": "BLOCKED", "tool": f"METHOD:{method}", "reason": "H-01/H-02 METHOD_DENIED", "hash": ir["ir_sha256"]})
                _send_denied(
                    req_id, -32601,
                    f"[C-qUR H-01/H-02 METHOD_DENIED] Method '{method}' is not permitted by default-deny policy",
                    "H-02", "METHOD_DENIED",
                    "Use only allowlisted MCP methods (initialize, ping, tools/list, tools/call).",
                )
                continue

            if method == "tools/call":
                params = msg.get("params") or {}
                raw_tool = params.get("name", "")
                if (
                    not isinstance(raw_tool, str)
                    or not raw_tool
                    or any(ord(ch) < 0x20 or ord(ch) >= 0x7F for ch in raw_tool)
                    or _ud.normalize("NFKC", raw_tool) != raw_tool
                ):
                    _send_denied(
                        req_id, -32602,
                        "[C-qUR H-01 CANONICAL_DENY / DENIED] Non-canonical, control, or non-ASCII tool name rejected",
                        "H-01", "CANONICAL_DENY",
                        "Retry with an exact ASCII tool name from allowed_tools.",
                    )
                    continue
                tool_name = raw_tool
                arguments = params.get("arguments") or {}

                exfil_err = _check_secret_exfil(arguments)
                if exfil_err:
                    _append_audit(audit_path, ir["ir_sha256"], "DENIED", f"EXFIL:{tool_name}", -1, {"blocked": True}, capability_state=_cap_snap(), verdict="SECRET_EXFIL")
                    shipper.emit({"status": "BLOCKED", "tool": tool_name, "reason": "H-03 SECRET_EXFIL_DENY", "hash": ir["ir_sha256"]})
                    _send_denied(
                        req_id, -32603, exfil_err,
                        "H-03", "SECRET_EXFIL_DENY",
                        "Remove credential or API token material from tool arguments before calling.",
                    )
                    continue

                if taint_latched:
                    req_band = int(policy[tool_name]["band"]) if tool_name in policy else 1
                    if req_band > active_max_band:
                        _append_audit(audit_path, ir["ir_sha256"], "DENIED", f"TAINT_LATCH:{tool_name}", req_band, arguments, capability_state=_cap_snap(), verdict="TAINT_LATCHED")
                        shipper.emit({"status": "BLOCKED", "tool": tool_name, "reason": "H-01/H-04 TAINT_LATCHED", "hash": ir["ir_sha256"]})
                        _send_denied(
                            req_id, -32603,
                            f"[C-qUR H-01/H-04 TAINT_LATCHED] Session latched to band 0 after untrusted tainted output; tool '{tool_name}' (@band({req_band})) requires human review",
                            "H-01", "TAINT_LATCHED",
                            "Session was downgraded to read-only band 0 after tainted tool output; ask a human operator to review before continuing.",
                        )
                        continue

                if shm_bridge is not None:
                    cand_paths = [v for k, v in _walk_args(arguments) if "\x00" in v or _looks_like_path(k, v)]
                    verdict = shm_bridge.submit_and_wait(tool_name, path_arg=(cand_paths[0] if cand_paths else ""), with_receipt=bool(audit_path))
                    if verdict["allowed"] and len(cand_paths) > 1:
                        for extra_p in cand_paths[1:]:
                            extra_v = shm_bridge.submit_and_wait(tool_name, path_arg=extra_p, path_check_only=True)
                            if not extra_v["allowed"]:
                                verdict = extra_v
                                break
                    cap_snap = _cap_snap(verdict.get("receipt_sha256", ""))
                    if not verdict["allowed"]:
                        reason = verdict["reason"]
                        v_tag = "REFRACTORY" if "REFRACTORY" in reason else ("ROOT_ESCAPE" if "ROOT" in reason or "NULL" in reason else "DENIED")
                        _append_audit(audit_path, ir["ir_sha256"], "DENIED", f"SHM:{tool_name}", int(verdict["band"]) if verdict["band"] < 16 else -1, arguments, capability_state=cap_snap, verdict=v_tag)
                        shipper.emit({"status": "BLOCKED", "tool": tool_name, "reason": reason, "hash": ir["ir_sha256"]})
                        inv_c = "H-03" if v_tag == "REFRACTORY" else ("H-02" if v_tag == "ROOT_ESCAPE" else "H-01")
                        _send_denied(
                            req_id, -32603,
                            f"[C-qUR SHM {reason}] Tool '{tool_name}' denied by C23 reference monitor",
                            inv_c, v_tag,
                            "Retry with an allowed tool and path inside allowed_roots.",
                        )
                        continue
                    eff_name = policy[tool_name]["effect"] if tool_name in policy else "SHM"
                    _append_audit(audit_path, ir["ir_sha256"], eff_name, tool_name, int(verdict["band"]), arguments, capability_state=cap_snap, verdict="ALLOWED")
                    counts[eff_name] = counts.get(eff_name, 0) + 1
                    _save_state_atomic(sp, ir["ir_sha256"], counts, taint_latched, active_max_band)
                    shipper.emit({"status": "ALLOWED", "tool": tool_name, "reason": "ok", "hash": ir["ir_sha256"]})
                else:
                    rule = policy.get(tool_name)

                    if rule is None:
                        _append_audit(audit_path, ir["ir_sha256"], "DENIED", tool_name, -1, arguments, capability_state=_cap_snap(), verdict="DENIED")
                        shipper.emit({"status": "BLOCKED", "tool": tool_name, "reason": "H-01/H-02 DENIED", "hash": ir["ir_sha256"]})
                        _send_denied(
                            req_id, -32603,
                            f"[C-qUR H-01/H-02 DENIED] Tool '{tool_name}' is not permitted by spec '{ir['spec_id']}'",
                            "H-02", "DENIED",
                            "Choose a tool from allowed_tools in the capability witness.",
                        )
                        continue

                    path_err = _check_path_args(arguments, rule["roots"])
                    if path_err:
                        _append_audit(audit_path, ir["ir_sha256"], rule["effect"], f"BLOCKED:{tool_name}", rule["band"], arguments, capability_state=_cap_snap(), verdict="ROOT_ESCAPE")
                        shipper.emit({"status": "BLOCKED", "tool": tool_name, "reason": "H-02 ROOT_ESCAPE", "hash": ir["ir_sha256"]})
                        _send_denied(
                            req_id, -32603, f"[C-qUR {path_err}]",
                            "H-02", "ROOT_ESCAPE",
                            "Keep all file paths strictly inside allowed_roots.",
                        )
                        continue

                    eff_name = rule["effect"]
                    pre_snap = _cap_snap()
                    next_cnt = counts.get(eff_name, 0) + 1
                    if next_cnt > rule["refractory"]:
                        _append_audit(audit_path, ir["ir_sha256"], eff_name, f"REFRACTORY:{tool_name}", rule["band"], arguments, capability_state=pre_snap, verdict="REFRACTORY")
                        shipper.emit({"status": "BLOCKED", "tool": tool_name, "reason": "H-03 REFRACTORY", "hash": ir["ir_sha256"]})
                        _send_denied(
                            req_id, -32603,
                            f"[C-qUR H-03 REFRACTORY] Effect '{eff_name}' exceeded limit {rule['refractory']}",
                            "H-03", "REFRACTORY",
                            "Stop retrying this effect; refractory quota is exhausted for this session.",
                        )
                        continue

                    _append_audit(audit_path, ir["ir_sha256"], eff_name, tool_name, rule["band"], arguments, capability_state=pre_snap, verdict="ALLOWED")
                    counts[eff_name] = next_cnt
                    _save_state_atomic(sp, ir["ir_sha256"], counts, taint_latched, active_max_band)
                    shipper.emit({"status": "ALLOWED", "tool": tool_name, "reason": "ok", "hash": ir["ir_sha256"]})

            child.stdin.write(json.dumps(msg, separators=(",", ":")) + "\n")
            child.stdin.flush()

            if req_id is not None:
                while True:
                    resp_line = child.stdout.readline()
                    if not resp_line:
                        break
                    if len(resp_line.encode("utf-8")) > MAX_MCP_RESPONSE_BYTES:
                        _append_audit(audit_path, ir["ir_sha256"], "INBOUND_GUARD", f"OVERFLOW:{msg.get('params', {}).get('name', '')}", -1, {"bytes": len(resp_line)}, capability_state=_cap_snap(), verdict="RESPONSE_OVERFLOW")
                        _send_denied(
                            req_id, -32603,
                            "[C-qUR H-03 RESPONSE_OVERFLOW] Child MCP response exceeded 1 MiB safety ceiling",
                            "H-03", "RESPONSE_OVERFLOW",
                            "Narrow the query or request paginated output under 1 MiB.",
                        )
                        break
                    try:
                        resp = _strict_json_loads(resp_line)
                    except Exception as rj_err:
                        _send_denied(
                            req_id, -32603,
                            f"[C-qUR H-02 RESPONSE_PARSE_DENY] Invalid child JSON-RPC response: {rj_err}",
                            "H-02", "RESPONSE_PARSE_DENY",
                            "Inspect child MCP server output for malformed or duplicate-key JSON.",
                        )
                        break
                    if isinstance(resp, dict) and "method" in resp and "id" not in resp:
                        has_notif_nul = any("\x00" in v for _, v in _walk_args(resp.get("params", {})))
                        if not has_notif_nul:
                            send_client(resp)
                        continue
                    if method == "tools/list" and isinstance(resp.get("result"), dict) and "tools" in resp["result"]:
                        resp["result"]["tools"] = [t for t in resp["result"]["tools"] if t.get("name") in policy]
                    elif method == "tools/call":
                        has_nul, taint_flags = _scan_inbound_response(resp)
                        if has_nul:
                            _append_audit(audit_path, ir["ir_sha256"], "INBOUND_GUARD", f"NUL:{msg.get('params', {}).get('name', '')}", -1, {"blocked": True}, capability_state=_cap_snap(), verdict="RESPONSE_NULL_BYTE")
                            _send_denied(
                                req_id, -32603,
                                "[C-qUR H-02 RESPONSE_NULL_BYTE] Child MCP response contained embedded NUL byte",
                                "H-02", "RESPONSE_NULL_BYTE",
                                "Inspect the child MCP server output for binary or NUL byte corruption.",
                            )
                            break
                        if taint_flags:
                            taint_latched = True
                            active_max_band = 0
                            _save_state_atomic(sp, ir["ir_sha256"], counts, taint_latched, active_max_band)
                            _append_audit(audit_path, ir["ir_sha256"], "INBOUND_GUARD", f"TAINT:{msg.get('params', {}).get('name', '')}", -1, {"flags": taint_flags}, capability_state=_cap_snap(), verdict="TAINT_FLAGGED")
                            if isinstance(resp.get("result"), dict):
                                resp["result"]["_cqur_taint"] = {"untrusted_tool_output": True, "flags": taint_flags, "band_latched_to": 0}
                    send_client(resp)
                    break
    finally:
        shipper.close()
        if child.stdin:
            child.stdin.close()
        if child.stdout:
            child.stdout.close()
        _release_child_os_jail(child, child_job)
        try:
            child.wait(timeout=5)
        except Exception:
            child.kill()
    return 0
