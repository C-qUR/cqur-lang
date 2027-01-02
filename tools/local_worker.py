"""Zero-dependency local LLM worker helper under H-01..H-05 constraints.

Routes bounded prompt and file chunks strictly to loopback local LLM endpoints
(Ollama, LM Studio, or AnythingLLM) using Python stdlib urllib.request so bulk
document audits consume zero cloud tokens. Non-loopback URLs and paths outside
the repository root fail closed.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_MAX_CHUNK_BYTES = 8192
HARD_MAX_CHUNK_BYTES = 65536
DEFAULT_MAX_CHUNKS = 32
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

DEFAULT_ENDPOINTS: Tuple[Tuple[str, str, str], ...] = (
    ("ollama", "http://127.0.0.1:11434", "/api/tags"),
    ("lmstudio", "http://127.0.0.1:1234", "/v1/models"),
    ("anythingllm", "http://127.0.0.1:3001", "/api/ping"),
)

SYSTEM_ENVELOPE = (
    "Follow H-01..H-05 invariants strictly: "
    "(H-01) cite only observed facts, zero guessing; "
    "(H-02) distinguish implemented code from Future Work; "
    "(H-03) emit strict 7-bit ASCII only, concise output; "
    "(H-04) use systems/PL terms (object-capability membranes, linear types, "
    "information-flow non-interference, lock-free SPSC ring buffers); "
    "(H-05) process the entire chunk completely."
)


class LocalWorkerError(ValueError):
    """Raised when a local worker request violates H-01..H-05 invariants."""

    def __init__(self, code: str, message: str):
        super().__init__(f"[{code}] {message}")
        self.code = code


def validate_loopback_url(url: str) -> str:
    """Enforce H-02 loopback-only egress containment on LLM endpoint URLs."""
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme.lower() not in ("http", "https"):
        raise LocalWorkerError("H-02_INVALID_SCHEME", f"Unsupported scheme: {parsed.scheme}")
    host = (parsed.hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        raise LocalWorkerError(
            "H-02_NON_LOOPBACK_DENY",
            f"Endpoint host '{host}' is not loopback; cloud egress blocked",
        )
    return url.rstrip("/")


def enforce_ascii_7bit(text: str) -> Tuple[str, int]:
    """Normalize CRLF to LF and strip non-ASCII bytes under H-03."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    dropped = 0
    out_chars: List[str] = []
    for ch in normalized:
        if ord(ch) <= 127:
            out_chars.append(ch)
        else:
            dropped += 1
    return "".join(out_chars), dropped


def resolve_confined_file(path_str: str, repo_root: Path) -> Path:
    """Enforce H-02 root containment for local worker file reads."""
    root = repo_root.resolve()
    raw = Path(path_str)
    candidate = raw.resolve() if raw.is_absolute() else (root / raw).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise LocalWorkerError(
            "H-02_ROOT_ESCAPE",
            f"Target path '{path_str}' escapes repository root '{root}'",
        ) from exc
    if not candidate.is_file():
        raise LocalWorkerError("H-01_FILE_MISSING", f"File not found: {candidate}")
    return candidate


def chunk_text(
    text: str,
    max_chunk_bytes: int = DEFAULT_MAX_CHUNK_BYTES,
    max_chunks: int = DEFAULT_MAX_CHUNKS,
) -> List[str]:
    """Split text into bounded UTF-8/ASCII chunks under H-03 ceilings."""
    if max_chunk_bytes < 1 or max_chunk_bytes > HARD_MAX_CHUNK_BYTES:
        raise LocalWorkerError(
            "H-03_CHUNK_BOUND",
            f"max_chunk_bytes must be in 1..{HARD_MAX_CHUNK_BYTES}",
        )
    if max_chunks < 1:
        raise LocalWorkerError("H-03_CHUNK_BOUND", "max_chunks must be >= 1")
    clean, _ = enforce_ascii_7bit(text)
    if not clean:
        return [""]
    chunks: List[str] = []
    for start in range(0, len(clean), max_chunk_bytes):
        chunks.append(clean[start : start + max_chunk_bytes])
        if len(chunks) > max_chunks:
            raise LocalWorkerError(
                "H-03_CHUNK_LIMIT",
                f"Input exceeds max_chunks={max_chunks} ceiling",
            )
    return chunks


def _pick_preferred_model(models: List[str]) -> Optional[str]:
    if not models:
        return None
    for pref in ("qwen", "gemma"):
        for m in models:
            if pref in m.lower():
                return m
    return models[0]


def _http_get_json(url: str, timeout_s: float = 1.5, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def _http_post_json(
    url: str,
    payload: Dict[str, Any],
    timeout_s: float = 30.0,
    headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=hdrs, method="POST")
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def detect_local_endpoint(
    timeout_s: float = 1.5,
    api_key: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Probe loopback local LLM servers and select a preferred Qwen/Gemma model."""
    env_key = api_key if api_key is not None else os.environ.get("LOCAL_LLM_API_KEY", "")
    auth_hdr = {"Authorization": f"Bearer {env_key}"} if env_key else {}

    for kind, base_url, probe_path in DEFAULT_ENDPOINTS:
        validate_loopback_url(base_url)
        try:
            data = _http_get_json(base_url + probe_path, timeout_s=timeout_s, headers=auth_hdr)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            continue

        models: List[str] = []
        if kind == "ollama" and isinstance(data.get("models"), list):
            models = [str(m.get("name", "")) for m in data["models"] if isinstance(m, dict) and m.get("name")]
        elif kind == "lmstudio" and isinstance(data.get("data"), list):
            models = [str(m.get("id", "")) for m in data["data"] if isinstance(m, dict) and m.get("id")]
        elif kind == "anythingllm":
            if data.get("online") is True:
                return {
                    "kind": kind,
                    "base_url": base_url,
                    "model": "default",
                    "models": [],
                    "api_ready": bool(env_key),
                }
            continue

        return {
            "kind": kind,
            "base_url": base_url,
            "model": _pick_preferred_model(models) or "default",
            "models": models,
            "api_ready": True,
        }
    return None


def query_local_worker(
    prompt: str,
    endpoint: Optional[Dict[str, Any]] = None,
    model: Optional[str] = None,
    timeout_s: float = 30.0,
    api_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Send a single bounded prompt to a loopback local LLM endpoint."""
    clean_prompt, _ = enforce_ascii_7bit(prompt)
    if len(clean_prompt.encode("ascii")) > HARD_MAX_CHUNK_BYTES:
        raise LocalWorkerError(
            "H-03_PROMPT_TOO_LARGE",
            f"Prompt exceeds {HARD_MAX_CHUNK_BYTES} bytes",
        )

    ep = endpoint if endpoint is not None else detect_local_endpoint()
    if ep is None:
        return {
            "status": "LOCAL_ENDPOINT_UNAVAILABLE",
            "kind": None,
            "model": None,
            "response": "",
            "dropped_non_ascii": 0,
        }

    base_url = validate_loopback_url(str(ep["base_url"]))
    kind = str(ep.get("kind", "ollama"))
    chosen_model = model or str(ep.get("model") or "default")
    env_key = api_key if api_key is not None else os.environ.get("LOCAL_LLM_API_KEY", "")
    hdrs = {"Authorization": f"Bearer {env_key}"} if env_key else {}

    if kind == "ollama":
        raw = _http_post_json(
            base_url + "/api/generate",
            {
                "model": chosen_model,
                "system": SYSTEM_ENVELOPE,
                "prompt": clean_prompt,
                "stream": False,
            },
            timeout_s=timeout_s,
            headers=hdrs,
        )
        raw_text = str(raw.get("response", ""))
    else:
        raw = _http_post_json(
            base_url + "/v1/chat/completions",
            {
                "model": chosen_model,
                "messages": [
                    {"role": "system", "content": SYSTEM_ENVELOPE},
                    {"role": "user", "content": clean_prompt},
                ],
                "stream": False,
            },
            timeout_s=timeout_s,
            headers=hdrs,
        )
        choices = raw.get("choices") or []
        msg = choices[0].get("message", {}) if choices and isinstance(choices[0], dict) else {}
        raw_text = str(msg.get("content", ""))

    clean_resp, dropped = enforce_ascii_7bit(raw_text)
    return {
        "status": "OK",
        "kind": kind,
        "model": chosen_model,
        "response": clean_resp,
        "dropped_non_ascii": dropped,
    }


def audit_file_chunks(
    path_str: str,
    instruction: str,
    repo_root: Optional[Path] = None,
    max_chunk_bytes: int = DEFAULT_MAX_CHUNK_BYTES,
    endpoint: Optional[Dict[str, Any]] = None,
    model: Optional[str] = None,
) -> Dict[str, Any]:
    """Read a root-confined file, chunk it, and linearly consume all chunks (H-05)."""
    root = (repo_root or Path.cwd()).resolve()
    target = resolve_confined_file(path_str, root)
    raw_text = target.read_text(encoding="utf-8", errors="replace")
    chunks = chunk_text(raw_text, max_chunk_bytes=max_chunk_bytes)

    ep = endpoint if endpoint is not None else detect_local_endpoint()
    results: List[Dict[str, Any]] = []
    consumed = 0
    for idx, ch in enumerate(chunks, 1):
        prompt = f"{instruction}\n\n[CHUNK {idx}/{len(chunks)} FILE={target.name}]\n{ch}"
        res = query_local_worker(prompt, endpoint=ep, model=model)
        res["chunk"] = idx
        results.append(res)
        consumed += 1

    return {
        "file": str(target.relative_to(root)).replace("\\", "/"),
        "total_chunks": len(chunks),
        "consumed_chunks": consumed,
        "status": "OK" if (results and results[0]["status"] == "OK") else "LOCAL_ENDPOINT_UNAVAILABLE",
        "results": results,
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="HopperGate local-first LLM worker helper")
    ap.add_argument("--probe", action="store_true", help="Detect active loopback local LLM endpoint")
    ap.add_argument("--file", dest="file_path", default=None, help="Root-confined file path to chunk and audit")
    ap.add_argument("--prompt", default="Audit strictly under H-01..H-05.", help="Instruction or direct prompt")
    ap.add_argument("--max-chunk-bytes", type=int, default=DEFAULT_MAX_CHUNK_BYTES)
    ap.add_argument("--endpoint", default=None, help="Explicit loopback endpoint URL")
    ap.add_argument("--model", default=None, help="Model override")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args(argv)

    ep: Optional[Dict[str, Any]] = None
    if args.endpoint:
        base = validate_loopback_url(args.endpoint)
        kind = "ollama" if ":11434" in base else "lmstudio"
        ep = {"kind": kind, "base_url": base, "model": args.model or "default", "models": [], "api_ready": True}
    else:
        ep = detect_local_endpoint()

    if args.probe:
        out = {"status": "ONLINE" if ep else "LOCAL_ENDPOINT_UNAVAILABLE", "endpoint": ep}
        print(json.dumps(out, sort_keys=True) if args.as_json else str(out))
        return 0 if ep else 1

    if args.file_path:
        rep = audit_file_chunks(
            args.file_path,
            args.prompt,
            max_chunk_bytes=args.max_chunk_bytes,
            endpoint=ep,
            model=args.model,
        )
        print(json.dumps(rep, sort_keys=True) if args.as_json else rep["status"])
        return 0

    res = query_local_worker(args.prompt, endpoint=ep, model=args.model)
    print(json.dumps(res, sort_keys=True) if args.as_json else (res["response"] or res["status"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
