"""Canonical C-qUR Policy Resolver and Zero-Omission Disclosure Engine.

Single source of truth for resolving C-qUR-IR policies across mcp_proxy,
shm_ipc, merkle_ledger, and attenuate, plus structured D-01..D-04 disclosures:
  - D-01: Policy completeness (missing roots, unused membranes/effects, huge caps)
  - D-02: Runtime completeness (missing --audit ledger or --state persistence)
  - D-03: Environment exposure (unprotected sibling AI client MCP configs)
  - D-04: Release synchronicity (version parity, manifest completeness, hygiene)
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


def is_path_within_roots(candidate: str, roots: List[str]) -> bool:
    """Return True iff candidate resolves strictly within at least one root jail."""
    if not roots:
        return False
    try:
        cand_nc = os.path.normcase(os.path.realpath(candidate))
    except Exception:
        return False
    for r in roots:
        try:
            r_nc = os.path.normcase(os.path.realpath(r))
            if os.path.commonpath([cand_nc, r_nc]) == r_nc:
                return True
        except ValueError:
            continue
    return False


def membrane_band_decision(m: Dict[str, Any], band: int) -> Tuple[bool, bool]:
    """Return (allowed, denied) for band under a single membrane declaration."""
    denied = band in m.get("denied_bands", [])
    allowed = (not m.get("allowed_bands")) or (band in m["allowed_bands"])
    rules = m.get("rules", [])
    if rules:
        rule_allowed = False
        has_allow_deny = False
        for r in rules:
            if not isinstance(r, dict):
                continue
            act = r.get("action")
            if act in ("allow", "deny"):
                has_allow_deny = True
                lo = int(r.get("band_min", 0))
                hi = int(r.get("band_max", 0))
                if lo <= band <= hi:
                    if act == "deny":
                        denied = True
                    elif act == "allow":
                        rule_allowed = True
        if has_allow_deny:
            allowed = rule_allowed
    return allowed, denied


def _extract_raw_roots(m: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for k in ("root", "root_path", "roots", "root_paths"):
        val = m.get(k)
        if isinstance(val, str) and val:
            out.append(val)
        elif isinstance(val, list):
            out.extend(x for x in val if isinstance(x, str) and x)
    for r in m.get("rules", []):
        if isinstance(r, dict) and r.get("action") == "root" and r.get("root_path"):
            out.append(str(r["root_path"]))
    return out


def resolve_ir_policy(ir: Dict[str, Any]) -> Dict[str, Any]:
    """Resolve canonical effective bands, roots, tools, and refractory limits."""
    membranes = ir.get("membranes", [])
    if not membranes:
        allowed_bands = [0, 1, 2, 3]
    else:
        allowed_bands = []
        for b in range(4):
            decs = [membrane_band_decision(m, b) for m in membranes]
            if any(a and not d for a, d in decs) and not any(d for _, d in decs):
                allowed_bands.append(b)
    allowed_set = set(allowed_bands)

    raw_roots: List[str] = []
    for m in membranes:
        for rp in _extract_raw_roots(m):
            if rp and rp not in raw_roots:
                raw_roots.append(rp)
    for inc in ir.get("intakes", []):
        for rp in inc.get("root_paths", []):
            if rp and rp not in raw_roots:
                raw_roots.append(rp)

    roots: List[str] = []
    for rp in raw_roots:
        real_rp = os.path.realpath(rp)
        if real_rp not in roots:
            roots.append(real_rp)

    refractory_limits: Dict[str, int] = {
        e["name"]: int(e["refractory"]) for e in ir.get("effects", [])
    }

    tools: Dict[str, Dict[str, Any]] = {}
    for eff_idx, eff in enumerate(ir.get("effects", [])):
        band = int(eff["band"])
        if band not in allowed_set:
            continue
        ref = int(eff["refractory"])
        for op in eff.get("ops", []):
            tname = op["name"]
            tools[tname] = {
                "tool": tname,
                "effect": eff["name"],
                "effect_idx": eff_idx,
                "band": band,
                "refractory": ref,
                "roots": list(roots),
            }

    return {
        "allowed_bands": allowed_bands,
        "raw_roots": raw_roots,
        "roots": roots,
        "tools": tools,
        "refractory_limits": refractory_limits,
    }


def evaluate_policy_disclosures(ir: Dict[str, Any]) -> List[Dict[str, Any]]:
    """D-01: Audit policy IR for silent omissions or dead/unreferenced guards."""
    res = resolve_ir_policy(ir)
    out: List[Dict[str, Any]] = []

    if res["tools"] and not res["roots"]:
        out.append({
            "code": "D-01_NO_ROOT_JAIL",
            "severity": "WARN",
            "detail": "Policy permits tools but declares no filesystem root jail.",
            "hint": "Add `root \".\";` to your membrane to confine path arguments.",
        })

    used_caps: Set[str] = set()
    for v in ir.get("verbs", []):
        used_caps.update(str(u) for u in v.get("uses", []))
    for inc in ir.get("intakes", []):
        used_caps.update(str(u) for u in inc.get("uses", []))

    if ir.get("verbs") or ir.get("intakes"):
        for m in ir.get("membranes", []):
            mname = str(m.get("name", ""))
            if mname and mname not in used_caps:
                out.append({
                    "code": "D-01_UNUSED_MEMBRANE",
                    "severity": "WARN",
                    "detail": f"Membrane '{mname}' is declared but not referenced by any @uses(...).",
                    "hint": f"Attach @uses({mname}) or remove the unused declaration.",
                })

    if ir.get("verbs"):
        for e in ir.get("effects", []):
            ename = str(e.get("name", ""))
            if ename and ename not in used_caps:
                out.append({
                    "code": "D-01_UNUSED_EFFECT",
                    "severity": "WARN",
                    "detail": f"Effect '{ename}' is declared but not referenced by any verb @uses(...).",
                    "hint": f"Attach @uses({ename}) or remove the unused effect.",
                })

    for e in ir.get("effects", []):
        lim = int(e.get("refractory", 0))
        if lim > 1000:
            out.append({
                "code": "D-01_HIGH_REFRACTORY",
                "severity": "WARN",
                "detail": f"Effect '{e.get('name', '')}' has a high refractory ceiling ({lim} > 1000).",
                "hint": "Lower @refractory(N) to limit runaway agent blast radius.",
            })

    return out


def evaluate_runtime_disclosures(
    ir: Dict[str, Any],
    state_path: Optional[str],
    audit_path: Optional[str],
) -> List[Dict[str, Any]]:
    """D-02: Audit live proxy runtime options for omitted persistence or audit."""
    out = evaluate_policy_disclosures(ir)
    if not audit_path:
        out.append({
            "code": "D-02_NO_AUDIT_LEDGER",
            "severity": "WARN",
            "detail": "Running without --audit; actions will not be recorded in a Merkle ledger.",
            "hint": "Pass --audit <path.jsonl> to enable offline cqur-replay verification.",
        })
    if not state_path:
        out.append({
            "code": "D-02_EPHEMERAL_STATE",
            "severity": "WARN",
            "detail": "Running without --state; refractory counts and taint-latch reset on restart.",
            "hint": "Pass --state <path.json> to persist session safety state across restarts.",
        })
    return out


def evaluate_env_disclosures(configs: Optional[List[Path]] = None) -> List[Dict[str, Any]]:
    """D-03: Surface unprotected sibling AI client MCP configs on this machine."""
    from auto_guard import inspect_mcp_status

    status = inspect_mcp_status(configs)
    out: List[Dict[str, Any]] = []
    for client in status.get("clients", []):
        unprot = client.get("unprotected", [])
        if unprot:
            out.append({
                "code": "D-03_UNPROTECTED_MCP_SERVER",
                "severity": "WARN",
                "detail": f"Config {client['config']} has unprotected MCP server(s): {unprot}",
                "hint": "Run `cqurc --auto-guard` to wrap detected MCP servers (reversible with --restore-mcp).",
            })
    return out


def _read_version_markers(root: Path) -> Dict[str, Optional[str]]:
    checks = {
        "pyproject.toml": (r'version\s*=\s*"([^"]+)"',),
        "cqurc.py": (r'VERSION\s*=\s*"([^"]+)"',),
        "verify.py": (r'VERSION\s*=\s*"([^"]+)"',),
        "CITATION.cff": (r'version:\s*"([^"]+)"',),
        "README.md": (r"cqur-lang` v([0-9]+\.[0-9]+\.[0-9]+)",),
        "WHITEPAPER.md": (r"cqur-lang` v([0-9]+\.[0-9]+\.[0-9]+)",),
        "c23_emitter.py": (r"cqurc v([0-9]+\.[0-9]+\.[0-9]+)",),
        "mcp_bridge.py": (r"cqurc v([0-9]+\.[0-9]+\.[0-9]+)",),
        "blood_emitter.py": (r"cqurc v([0-9]+\.[0-9]+\.[0-9]+)",),
    }
    found: Dict[str, Optional[str]] = {}
    for fname, patterns in checks.items():
        fp = root / fname
        if not fp.is_file():
            found[fname] = None
            continue
        text = fp.read_text(encoding="utf-8", errors="replace")
        ver = None
        for pat in patterns:
            m = re.search(pat, text)
            if m:
                ver = m.group(1)
                break
        found[fname] = ver
    return found


def evaluate_release_preflight(repo_dir: Path, expected_version: str) -> Dict[str, Any]:
    """D-04 + H-00..H-05: Single release due-diligence gate."""
    from sterilize_gate import run_sterilize_gate

    root = Path(repo_dir).resolve()
    ster = run_sterilize_gate(root)
    disclosures: List[Dict[str, Any]] = []

    # Version parity across code, metadata, emitters, and docs
    versions = _read_version_markers(root)
    for fname, ver in sorted(versions.items()):
        if ver != expected_version:
            disclosures.append({
                "code": "D-04_VERSION_DRIFT",
                "severity": "FAIL",
                "detail": f"{fname} declares version '{ver}' (expected '{expected_version}')",
                "hint": f"Update {fname} to version {expected_version}.",
            })

    # Packaging completeness: LICENSE and all py-modules exist
    if not (root / "LICENSE").is_file():
        disclosures.append({
            "code": "D-04_PACKAGING_GAP",
            "severity": "FAIL",
            "detail": "Missing LICENSE file at repository root.",
            "hint": "Add LICENSE before building release artifacts.",
        })
    pyproj = root / "pyproject.toml"
    if pyproj.is_file():
        ptext = pyproj.read_text(encoding="utf-8", errors="replace")
        m_mod = re.search(r"py-modules\s*=\s*\[(.*?)\]", ptext, re.DOTALL)
        if m_mod:
            for mod in re.findall(r'"([^"]+)"', m_mod.group(1)):
                if not (root / f"{mod}.py").is_file():
                    disclosures.append({
                        "code": "D-04_PACKAGING_GAP",
                        "severity": "FAIL",
                        "detail": f"pyproject.toml lists py-module '{mod}' but {mod}.py is missing.",
                        "hint": f"Create {mod}.py or remove '{mod}' from pyproject.toml.",
                    })

    # Manifest completeness: every git-tracked file except SHA256SUMS.txt is hashed
    manifest = root / "SHA256SUMS.txt"
    if manifest.is_file():
        manifest_files = set()
        for ln in manifest.read_text(encoding="ascii").splitlines():
            s = ln.strip()
            if s and "  " in s:
                manifest_files.add(s.split("  ", 1)[1])
        try:
            tracked = [
                ln.strip()
                for ln in subprocess.check_output(["git", "-C", str(root), "ls-files"], text=True).splitlines()
                if ln.strip()
            ]
        except Exception:
            tracked = []
        for tf in tracked:
            if tf != "SHA256SUMS.txt" and tf not in manifest_files:
                disclosures.append({
                    "code": "D-04_UNMANIFESTED_FILE",
                    "severity": "FAIL",
                    "detail": f"Tracked file '{tf}' is missing from SHA256SUMS.txt.",
                    "hint": "Regenerate SHA256SUMS.txt to cover all tracked files.",
                })
            if tf.endswith(".bak"):
                disclosures.append({
                    "code": "D-04_HYGIENE_ISSUE",
                    "severity": "FAIL",
                    "detail": f"Backup file '{tf}' should not be tracked in git.",
                    "hint": f"Remove '{tf}' from git.",
                })

    # README placeholder badge check
    readme = root / "README.md"
    if readme.is_file():
        rtext = readme.read_text(encoding="utf-8", errors="replace")
        if "https://shields.io)" in rtext:
            disclosures.append({
                "code": "D-04_HYGIENE_ISSUE",
                "severity": "FAIL",
                "detail": "README.md contains placeholder badge URL 'https://shields.io)'.",
                "hint": "Replace with a valid img.shields.io badge URL.",
            })

    sealed = bool(ster["sealed"]) and len(disclosures) == 0
    return {
        "status": "PREFLIGHT_SEALED" if sealed else "PREFLIGHT_REJECTED",
        "sealed": sealed,
        "version": expected_version,
        "sterilize": ster,
        "disclosures": disclosures,
    }


def format_preflight_report(rep: Dict[str, Any]) -> str:
    """Format D-04 release preflight report in strict 7-bit ASCII."""
    ster = rep["sterilize"]
    lines = [
        f"=== C-qUR RELEASE PREFLIGHT GATE (v{rep['version']}) ===",
        f"Status:       {rep['status']}",
        f"Sterilize:    {ster['status']} ({ster['files_consumed']}/{ster['files_scanned']} files, violations={len(ster['violations'])})",
        f"Merkle Root:  {ster['merkle_root']}",
        f"Disclosures:  {len(rep['disclosures'])}",
    ]
    for d in rep["disclosures"][:20]:
        lines.append(f"  [{d['severity']}] {d['code']}: {d['detail']}")
    return "\n".join(lines)
