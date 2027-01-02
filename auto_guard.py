import json, os, re, shlex, shutil, subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_POLICY = """spec "C-qUR.AutoGuard.Default.v1"
membrane DefaultJail { allow band 0..1; deny band 2..3; }
atom Req { data: Slice<u8, 1..65536>, band: Band<0>, }
intake req_in(arg0: Arg<1>) -> Req @uses(DefaultJail)
verb pass_req(r: linear Req) -> Sealed @band(0) @uses(DefaultJail) {
    r |> observe(check_bounds) |> seal(bytes > 0 && heat <= 60)
}
"""

def default_client_configs() -> List[Path]:
    appdata = os.environ.get("APPDATA", "")
    home = Path.home()
    candidates = [
        Path(appdata) / "Claude" / "claude_desktop_config.json" if appdata else None,
        home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        home / ".config" / "Claude" / "claude_desktop_config.json",
        home / ".cursor" / "mcp.json",
        Path(appdata) / "Code" / "User" / "mcp.json" if appdata else None,
        home / "Library" / "Application Support" / "Code" / "User" / "mcp.json",
        home / ".config" / "Code" / "User" / "mcp.json",
        Path(appdata) / "anythingllm-desktop" / "storage" / "plugins" / "anythingllm_mcp_servers.json" if appdata else None,
    ]
    return [p for p in candidates if p is not None and p.exists()]

def match_preset_for_server(server_name: str, repo_dir: Path) -> Tuple[str, str]:
    low = server_name.lower()
    mapping = [
        ("blender", "blender_guard.cqur"),
        ("git", "git_audit.cqur"),
        ("file", "fs_guard.cqur"),
        ("fs", "fs_guard.cqur"),
    ]
    for key, fname in mapping:
        cand = repo_dir / "examples" / fname
        if key in low and cand.exists():
            return key, str(cand.resolve())
    auto_file = repo_dir / ".cqur_auto_default.cqur"
    if not auto_file.exists():
        auto_file.write_text(DEFAULT_POLICY, encoding="utf-8")
    return "safe-default", str(auto_file.resolve())

def wrap_mcp_config(config_path: Path, repo_dir: Path, audit_dir: Optional[Path] = None) -> Dict[str, Any]:
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    servers = raw.get("mcpServers")
    if not isinstance(servers, dict):
        return {"config": str(config_path), "wrapped": 0, "servers": []}

    backup = config_path.with_suffix(config_path.suffix + ".bak")
    if not backup.exists():
        shutil.copy2(config_path, backup)

    ad = audit_dir or (Path.home() / ".cqur")
    ad.mkdir(parents=True, exist_ok=True)
    cqurc_bin = str((repo_dir / "cqurc.cmd").resolve()) if os.name == "nt" else "cqurc"
    wrapped_names: List[str] = []

    for name, cfg in list(servers.items()):
        if not isinstance(cfg, dict) or "command" not in cfg:
            continue
        cmd_str = str(cfg["command"])
        if "cqurc" in cmd_str.lower() or "hopperc" in cmd_str.lower():
            continue
        orig_args = [str(a) for a in cfg.get("args", [])]
        full_child = (
            subprocess.list2cmdline([cmd_str] + orig_args)
            if os.name == "nt"
            else shlex.join([cmd_str] + orig_args)
        )
        safe_name = re.sub(r"[^A-Za-z0-9_-]", "_", name).strip("_") or "server"
        preset_name, policy_path = match_preset_for_server(name, repo_dir)
        state_file = str((ad / f"{safe_name}_state.json").resolve())
        audit_file = str((ad / f"{safe_name}_audit.jsonl").resolve())
        new_cfg = dict(cfg)
        new_cfg["command"] = cqurc_bin
        new_cfg["args"] = [policy_path, "--guard-mcp", full_child, "--state", state_file, "--audit", audit_file]
        servers[name] = new_cfg
        wrapped_names.append(f"{name}({preset_name})")

    config_path.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
    return {"config": str(config_path), "backup": str(backup), "wrapped": len(wrapped_names), "servers": wrapped_names}

def restore_mcp_config(config_path: Path) -> bool:
    backup = config_path.with_suffix(config_path.suffix + ".bak")
    if not backup.exists():
        return False
    shutil.copy2(backup, config_path)
    return True

def inspect_mcp_status(configs: Optional[List[Path]] = None) -> Dict[str, Any]:
    targets = configs if configs is not None else default_client_configs()
    report: List[Dict[str, Any]] = []
    for cfg_path in targets:
        if not cfg_path.exists():
            continue
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        servers = raw.get("mcpServers") if isinstance(raw.get("mcpServers"), dict) else {}
        protected, unprotected = [], []
        for name, cfg in servers.items():
            cmd_str = str(cfg.get("command", "")) if isinstance(cfg, dict) else ""
            if "cqurc" in cmd_str.lower() or "hopperc" in cmd_str.lower():
                protected.append(name)
            else:
                unprotected.append(name)
        report.append({"config": str(cfg_path), "protected": protected, "unprotected": unprotected})
    return {"configs_found": len(report), "clients": report}
