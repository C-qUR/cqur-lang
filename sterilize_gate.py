"""Native C-qUR Clean-Room Repository Sanitization Gate (H-00..H-05, E_down/E_up).

Enforces repository sanitization natively under C-qUR's own invariants:
  - H-00: Strict 7-bit ASCII (<= 0x7F) and LF-only line endings.
  - H-01: Bandpass separation (no proprietary enterprise code markers in OSS).
  - H-02: Membrane root containment (no hardcoded local user paths).
  - H-03: Bounded/secret ceiling (no tokens/keys; SHA256SUMS.txt integrity).
  - H-04: Seal boundary crossing (fail-closed unless heat <= 10 for all files).
  - H-05: Linear consumption (every enumerated git ls-files artifact is scanned).

Folds verified artifact digests upward (E_up) into an ascending binary Merkle
root using `merkle_ledger.compute_merkle_root`.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from bandpass_checker import verify_and_lower
from lexer import tokenize
from merkle_ledger import append_merkle_receipt, compute_merkle_root
from parser import Parser

DEFAULT_SANITIZE_POLICY = (
    'spec "C-qUR.RepoSanitize.v1"\n'
    'membrane CleanRoomJail { allow band 0..1; deny band 2..3; root "."; }\n'
    "atom RepoArtifact { payload: Slice<u8, 1..1048576>, band: Band<0>, }\n"
    'extern "mcp:git" effect GitPublish @band(1) @refractory(1) {\n'
    "    op push_verified(merkle_root: Str) -> u32;\n"
    "}\n"
    "intake artifact_in(arg0: Arg<1>) -> RepoArtifact @uses(CleanRoomJail)\n"
    "verb sanitize_artifact(a: linear RepoArtifact) -> Sealed @band(0) @uses(CleanRoomJail) {\n"
    "    a |> observe(clean_room_scan) |> seal(heat <= 10 && bytes > 0)\n"
    "}\n"
    "verb gate_publish(a: linear RepoArtifact) -> Sealed @band(1) @uses(CleanRoomJail, GitPublish) {\n"
    '    a |> sanitize_artifact |> perform GitPublish.push_verified("HEAD") |> seal(heat <= 35 && bytes > 0)\n'
    "}\n"
)

# Split ASCII literals prevent this module from triggering false positives on itself.
_COMMERCIAL_MARKERS: Tuple[str, ...] = (
    "break_" + "glass.py",
    "collector_" + "dashboard.py",
    "policy_" + "signer.py",
    "cqur_" + "ent.py",
    "cqur_" + "telemetry.db",
)

_GENERIC_SYSTEM_USERS = frozenset({
    "runner", "root", "admin", "administrator", "user",
    "ubuntu", "debian", "vscode", "codespace", "default",
})

_LOCAL_PATH_RE = re.compile(
    r"(?i)(?:[a-z]:[\\/]+u" + r"sers[\\/]+[^\\/\s\"'`]+"
    + r"|/(?:U" + r"sers|ho" + r"me)/[A-Za-z0-9._-]+)"
)

_SECRET_RE = re.compile(
    "("
    + "py" + "pi-[A-Za-z0-9_-]{10,}"
    + "|" + "gh" + "p_[A-Za-z0-9]{10,}"
    + "|" + "github_" + "pat_[A-Za-z0-9_]{10,}"
    + "|" + "s" + "k-[A-Za-z0-9]{16,}"
    + "|" + "AK" + "IA[0-9A-Z]{16}"
    + "|" + "BEGIN (?:RSA |EC |OPENSSH )?PRI" + "VATE KEY"
    + ")"
)


def _load_sanitize_ir(repo_dir: Path) -> Dict[str, Any]:
    pol_path = repo_dir / "examples" / "repo_sanitize.cqur"
    src = pol_path.read_text(encoding="ascii") if pol_path.exists() else DEFAULT_SANITIZE_POLICY
    return verify_and_lower(Parser(tokenize(src)).parse_program())


def _enumerate_tracked_files(repo_dir: Path) -> List[str]:
    out = subprocess.check_output(
        ["git", "-C", str(repo_dir), "ls-files"],
        text=True,
        encoding="utf-8",
    )
    return [ln.strip() for ln in out.splitlines() if ln.strip()]


def scan_artifact_bytes(
    rel_path: str,
    raw: bytes,
    active_user: str = "",
) -> Tuple[int, List[Dict[str, Any]]]:
    """Scan a single artifact under H-00..H-03 and return (heat, violations)."""
    heat = 10
    violations: List[Dict[str, Any]] = []

    # H-00: Strict 7-bit ASCII and LF line endings
    if any(b > 127 for b in raw):
        heat += 100
        violations.append({"code": "H-00_NON_ASCII", "file": rel_path, "detail": "Byte > 0x7F detected"})
    if b"\r\n" in raw:
        heat += 100
        violations.append({"code": "H-00_CRLF_DRIFT", "file": rel_path, "detail": "CRLF line ending detected"})

    text = raw.decode("utf-8", "replace")
    user_low = active_user.strip().lower()
    user_re = (
        re.compile(r"(?<![a-z0-9_-])" + re.escape(user_low) + r"(?![a-z0-9_-])")
        if (len(user_low) >= 4 and user_low not in _GENERIC_SYSTEM_USERS)
        else None
    )

    for line_no, line in enumerate(text.splitlines(), 1):
        low = line.lower()

        # H-01: Commercial separation (enterprise implementation markers)
        for marker in _COMMERCIAL_MARKERS:
            if marker in low:
                heat += 100
                violations.append({
                    "code": "H-01_COMMERCIAL_LEAK",
                    "file": rel_path,
                    "line": line_no,
                    "detail": f"Marker '{marker}' forbidden in public OSS tree",
                })

        # H-02: Local user path containment
        if _LOCAL_PATH_RE.search(line) or (user_re is not None and user_re.search(low)):
            heat += 100
            violations.append({
                "code": "H-02_LOCAL_PATH_LEAK",
                "file": rel_path,
                "line": line_no,
                "detail": "Hardcoded local user path or username detected",
            })

        # H-03: Secret / credential ceiling
        if _SECRET_RE.search(line):
            heat += 100
            violations.append({
                "code": "H-03_SECRET_LEAK",
                "file": rel_path,
                "line": line_no,
                "detail": "Potential credential/key material detected",
            })

    return heat, violations


def run_sterilize_gate(
    repo_dir: Path,
    files: Optional[List[str]] = None,
    check_manifest: bool = True,
    audit_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute E_down -> H-00..H-05 clean-room gate -> E_up Merkle root fold."""
    root = Path(repo_dir).resolve()
    ir = _load_sanitize_ir(root)
    ir_sha = ir["ir_sha256"]
    target_files = list(files) if files is not None else _enumerate_tracked_files(root)
    active_user = Path.home().name

    consumed = 0
    max_heat = 10
    violations: List[Dict[str, Any]] = []
    merkle_leaves: List[str] = []

    for rel in target_files:
        fp = root / rel
        if not fp.is_file():
            continue
        raw = fp.read_bytes()
        file_sha = hashlib.sha256(raw).hexdigest()
        heat, file_viols = scan_artifact_bytes(rel, raw, active_user=active_user)
        consumed += 1
        if heat > max_heat:
            max_heat = heat
        violations.extend(file_viols)
        leaf = hashlib.sha256(f"{ir_sha}|{rel}|{file_sha}|{heat}".encode("ascii")).hexdigest()
        merkle_leaves.append(leaf)

    # H-03: Verify SHA256SUMS.txt manifest integrity if present
    manifest_path = root / "SHA256SUMS.txt"
    if check_manifest and manifest_path.exists():
        for line_no, ln in enumerate(manifest_path.read_text(encoding="ascii").splitlines(), 1):
            s = ln.strip()
            if not s:
                continue
            parts = s.split("  ", 1)
            if len(parts) != 2:
                max_heat += 100
                violations.append({
                    "code": "H-03_MANIFEST_DRIFT",
                    "file": "SHA256SUMS.txt",
                    "line": line_no,
                    "detail": "Malformed manifest entry",
                })
                continue
            expected, fname = parts
            target = root / fname
            if not target.is_file():
                max_heat += 100
                violations.append({
                    "code": "H-03_MANIFEST_DRIFT",
                    "file": fname,
                    "detail": "Manifest target file missing",
                })
                continue
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            if actual != expected:
                max_heat += 100
                violations.append({
                    "code": "H-03_MANIFEST_DRIFT",
                    "file": fname,
                    "detail": f"SHA-256 mismatch ({actual[:12]} != {expected[:12]})",
                })

    sealed = (max_heat <= 10) and (len(violations) == 0)
    status = "STERILIZE_SEALED" if sealed else "STERILIZE_REJECTED"
    merkle_root = compute_merkle_root(merkle_leaves)

    if audit_path:
        append_merkle_receipt(
            audit_path,
            ir_sha,
            "CleanRoomGate",
            "sanitize_artifact",
            0,
            {"files_scanned": len(target_files), "violations": len(violations)},
            capability_state={
                "counts": {},
                "heat": max_heat,
                "ir_sha256": ir_sha,
                "refractory_limits": {"GitPublish": 1},
                "roots": ["."],
            },
            verdict="SEALED" if sealed else "DENIED",
        )

    return {
        "status": status,
        "sealed": sealed,
        "spec_id": ir["spec_id"],
        "ir_sha256": ir_sha,
        "files_scanned": len(target_files),
        "files_consumed": consumed,
        "max_heat": max_heat,
        "merkle_root": merkle_root,
        "violations": violations,
    }


def format_sterilize_report(report: Dict[str, Any]) -> str:
    """Format clean-room sanitization gate output in strict 7-bit ASCII."""
    lines = [
        f"=== C-qUR CLEAN-ROOM SANITIZATION GATE ({report['spec_id']}) ===",
        f"Status:       {report['status']}",
        f"IR-SHA256:    {report['ir_sha256'][:16]}",
        f"Files:        {report['files_consumed']}/{report['files_scanned']} linearly consumed (H-05)",
        f"Max Heat:     {report['max_heat']} (threshold <= 10, H-04)",
        f"Merkle Root:  {report['merkle_root']}",
        f"Violations:   {len(report['violations'])}",
    ]
    for v in report["violations"][:20]:
        loc = f"{v['file']}:{v['line']}" if "line" in v else v["file"]
        lines.append(f"  [BLOCKED] {v['code']} @ {loc} -- {v['detail']}")
    return "\n".join(lines)


def install_git_hooks(repo_dir: Path) -> Path:
    """Install local .git/hooks/pre-push enforcing cqurc --sterilize before push."""
    hooks_dir = Path(repo_dir).resolve() / ".git" / "hooks"
    if not hooks_dir.exists():
        raise RuntimeError(f"Git hooks directory not found: {hooks_dir}")
    hook_path = hooks_dir / "pre-push"
    script = (
        "#!/bin/sh\n"
        "set -e\n"
        'ROOT="$(git rev-parse --show-toplevel)"\n'
        "if command -v python >/dev/null 2>&1; then\n"
        '    python "$ROOT/cqurc.py" --sterilize\n'
        "else\n"
        '    python3 "$ROOT/cqurc.py" --sterilize\n'
        "fi\n"
    )
    hook_path.write_bytes(script.encode("ascii"))
    try:
        os.chmod(hook_path, os.stat(hook_path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass
    return hook_path
