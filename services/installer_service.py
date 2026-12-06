"""Idempotent multi-harness installer/uninstaller service for Context-Guard."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePath
import re
import shutil
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import quote

from core.concise_rules import concise_mode
from core.platform_io import atomic_write_bytes, resolve_plugin_root, warn
from hooks.config import clear_config_cache, load_runtime_config
from hooks.drift_probe import probe_claude_cli_version
from hooks.policy_engine import PolicyPackLoadError, load_verified_policy_pack
from policies.api import InstallerHookSpec
from services.codex_toml import sync_codex_config_toml
from services.harness_status import (
    CLAUDE_MATCHER, CODEX_MATCHER, CODEX_POST_MATCHER, CURSOR_MATCHER, CURSOR_POST_MATCHER,
    DEFAULT_CLAUDE_SETTINGS, DEFAULT_CODEX_HOOKS, DEFAULT_CURSOR_HOOKS,
    check_status as check_harness_status, claude_post_hook_groups, cursor_post_matcher, cursor_pre_matcher,
    is_cursor_post_failure_configured, merge_harness_matcher, native_fail_closed_hook_extras,
    verify_harness_hooks, without_cg_handlers,
)
from services.instruction_block import (
    BUDGET_SHIM_MARKER, BUDGET_SHIM_NAME, CG_SHIM_MARKER, CG_SHIM_NAME,
    DEFAULT_INSTRUCTION_FILES, DEFAULT_SHIM_BIN_DIR, EVAL_SHIM_MARKER, EVAL_SHIM_NAME,
    SPOOL_SHIM_MARKER, SPOOL_SHIM_NAME, install_concise_rules, install_outline_pull, shim_installed,
    uninstall_concise_rules, uninstall_outline_pull,
)
from services.migration_guard import RollbackJournal, StagedPackTransaction, resolve_effective_config_path
from spool.mcp_server import is_cursor_spool_mcp_configured, sync_cursor_spool_mcp

_INITIAL_PLUGIN_ROOT = resolve_plugin_root()
DEFAULT_PLUGIN_ROOT = _INITIAL_PLUGIN_ROOT
DEFAULT_CODEX_CONFIG = Path.home() / ".codex" / "config.toml"
DEFAULT_CURSOR_MCP_PATH = Path.home() / ".cursor" / "mcp.json"
DEFAULT_CURSOR_EXTENSIONS = Path.home() / ".cursor" / "extensions"
DEFAULT_ANTIGRAVITY_EXTENSIONS = Path.home() / ".antigravity" / "extensions"
DEFAULT_ANTIGRAVITY_IDE_EXTENSIONS = Path.home() / ".antigravity-ide" / "extensions"
EXTENSION_ID = "advox.context-guard-statusbar"

_SAFE_HOOK_PATH_RE = re.compile(r"[A-Za-z0-9_./:-]+")


def has_install_errors(results: Mapping[str, str]) -> bool:
    """Return True when any installation status value or comma-delimited segment reports an error."""
    return any(
        part.strip().startswith("error")
        for val in results.values()
        for part in str(val).split(",")
    )


def active_plugin_root(plugin_root: Path | None = None) -> Path:
    """Resolve explicit `plugin_root`, monkeypatched `DEFAULT_PLUGIN_ROOT`, or `resolve_plugin_root()`."""
    if plugin_root is not None:
        return Path(plugin_root)
    if DEFAULT_PLUGIN_ROOT != _INITIAL_PLUGIN_ROOT:
        return Path(DEFAULT_PLUGIN_ROOT)
    return resolve_plugin_root()


def _resolve_cursor_mcp_path(cursor_hooks_path: Path, cursor_mcp_path: Path | None) -> Path:
    if cursor_mcp_path is not None:
        return cursor_mcp_path
    return DEFAULT_CURSOR_MCP_PATH if cursor_hooks_path == DEFAULT_CURSOR_HOOKS else cursor_hooks_path.parent / "mcp.json"


def _sync_cursor_mcp(
    cursor_hooks_path: Path, cursor_mcp_path: Path | None, plugin_root: Path,
    *, enabled: bool, dry_run: bool, journal: RollbackJournal | None,
) -> str:
    try:
        return sync_cursor_spool_mcp(
            _resolve_cursor_mcp_path(cursor_hooks_path, cursor_mcp_path), plugin_root,
            enabled=enabled, dry_run=dry_run, journal=journal,
        )
    except (OSError, ValueError) as exc:
        warn(f"cursor spool mcp sync failed: {type(exc).__name__}: {exc}")
        return f"error ({type(exc).__name__})"


def resolve_python_command(os_name: str = os.name, which_fn: Callable[[str], str | None] = shutil.which) -> str:
    """Resolve the portable Python launcher command across POSIX (`python3`/`python`) and Windows (`python`/`py -3`)."""
    if os_name == "nt":
        return "python" if which_fn("python") else ("py -3" if which_fn("py") else "python3")
    return "python3" if which_fn("python3") else ("python" if which_fn("python") else "python3")


def format_hook_script_path(path: Path) -> str:
    """Format a hook script path with forward slashes, double-quoting when special characters appear."""
    posix_str = str(path).replace("\\", "/")
    return posix_str if _SAFE_HOOK_PATH_RE.fullmatch(posix_str) else '"' + posix_str.replace('"', '\\"') + '"'


def _expand_pack_command(template: str, py_cmd: str, raw_ws: str | None) -> str | None:
    cmd = template.replace("{python}", py_cmd)
    if "{workspace_root}" in cmd:
        if not raw_ws or not raw_ws.strip():
            return None
        ws_path = Path(raw_ws.strip()).expanduser()
        cmd = re.sub(r"\{workspace_root\}/([^\s]+)", lambda m: format_hook_script_path(ws_path / m.group(1)), cmd)
        cmd = cmd.replace("{workspace_root}", format_hook_script_path(ws_path))
    return cmd


def _pack_command_fragments(template: str) -> tuple[str, ...]:
    return tuple(p.strip() for p in re.split(r"\{python\}|\{workspace_root\}", template) if p.strip())


def _collect_pack_contributions(
    py_cmd: str, workspace_root: Path | None = None
) -> tuple[dict[str, list[str]], dict[str, list[InstallerHookSpec]], frozenset[str], tuple[tuple[str, ...], ...], frozenset[str]]:
    runtime_cfg = load_runtime_config()
    cfg_raw = runtime_cfg.get("config_path")
    cfg_path = Path(str(cfg_raw)) if isinstance(cfg_raw, str) and cfg_raw else resolve_effective_config_path()
    matchers: dict[str, list[str]] = {}
    hooks_by_harness: dict[str, list[InstallerHookSpec]] = {}
    managed_cmds: set[str] = set()
    managed_frags: list[tuple[str, ...]] = []
    managed_events: set[str] = set()
    for entry in runtime_cfg.get("policy_packs") or ():
        if not isinstance(entry, dict) or not entry.get("enabled", True):
            continue
        try:
            manifest = load_verified_policy_pack(entry, config_path=cfg_path)
        except PolicyPackLoadError:
            continue
        for harness, pat in manifest.harness_matchers.items():
            if isinstance(pat, str) and pat.strip():
                matchers.setdefault(harness, []).append(pat.strip())
        raw_settings = entry.get("settings")
        settings: dict[str, Any] = raw_settings if isinstance(raw_settings, dict) else {}
        ws_val = workspace_root if workspace_root is not None else (settings.get("workspace_root") or runtime_cfg.get("workspace_root"))
        raw_ws = str(ws_val) if ws_val is not None else None
        for spec in manifest.installer_hooks:
            managed_events.add(spec.event_name)
            if (frags := _pack_command_fragments(spec.command)):
                managed_frags.append(frags)
            if (expanded := _expand_pack_command(spec.command, py_cmd, raw_ws)) is None:
                continue
            managed_cmds.add(expanded)
            hooks_by_harness.setdefault(spec.harness, []).append(
                InstallerHookSpec(harness=spec.harness, event_name=spec.event_name, command=expanded, timeout=spec.timeout, matcher=spec.matcher)
            )
    return matchers, hooks_by_harness, frozenset(managed_cmds), tuple(managed_frags), frozenset(managed_events)


def _atomic_write_text(
    path: Path, content: str, create_backup: bool = True, journal: RollbackJournal | None = None,
) -> None:
    real_path = Path(os.path.realpath(str(path)))
    if journal is not None:
        journal.record_file_backup(real_path)
    real_path.parent.mkdir(parents=True, exist_ok=True)
    eff_mode = 0o644
    if real_path.exists():
        if real_path.read_text(encoding="utf-8") == content:
            return
        eff_mode = (real_path.stat().st_mode & 0o777) if os.name != "nt" else 0o644
        if create_backup:
            bak_path = path.with_suffix(path.suffix + ".bak")
            if not bak_path.exists():
                if journal is not None:
                    journal.record_file_backup(bak_path)
                bak_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(real_path, bak_path)
    atomic_write_bytes(real_path, content.encode("utf-8"), mode=eff_mode, prefix=f".{real_path.name}.")


def _update_nested_hooks_json(
    cfg_path: Path, pre_cmd: str | None, pre_matcher: str | None, compact_cmd: str | None,
    dry_run: bool = False, statusline_cmd: str | None = None, manage_statusline: bool = False,
    post_cmd: str | None = None, post_events: tuple[str, ...] = (), post_matcher: str | None = None,
    post_handler_extra: dict[str, Any] | None = None, pre_handler_extra: dict[str, Any] | None = None,
    post_groups: Sequence[dict[str, Any]] | Mapping[str, Sequence[dict[str, Any]]] | None = None,
    unmatchered_events: Sequence[tuple[str, str]] = (), extra_hooks: Sequence[InstallerHookSpec] = (),
    managed_cmds: frozenset[str] = frozenset(), managed_frags: tuple[tuple[str, ...], ...] = (),
    managed_events: frozenset[str] = frozenset(), journal: RollbackJournal | None = None,
) -> tuple[str, dict[str, Any]]:
    if not cfg_path.exists():
        return ("skipped (not found)", {})
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        warn(f"hooks config unreadable ({cfg_path}): {type(exc).__name__}: {exc}")
        return ("error (invalid json)", {})
    if not isinstance(data, dict):
        return ("skipped (invalid root)", {})
    hooks_root = data.setdefault("hooks", {})
    if not isinstance(hooks_root, dict):
        hooks_root = {}
        data["hooks"] = hooks_root

    events_to_clean = (
        "PreToolUse", "PreCompact", "PostToolUse", "PostToolUseFailure", "PostToolBatch",
        "SessionStart", "SessionEnd", "Stop", "UserPromptSubmit", *sorted(managed_events | {s.event_name for s in extra_hooks}),
    )
    for evt_key in dict.fromkeys(events_to_clean):
        if isinstance((existing := hooks_root.get(evt_key)), list):
            filtered = without_cg_handlers(existing, managed_cmds, managed_frags)
            if filtered:
                hooks_root[evt_key] = filtered
            else:
                hooks_root.pop(evt_key, None)

    if pre_cmd is not None:
        hooks_root.setdefault("PreToolUse", []).append({"matcher": pre_matcher, "hooks": [{"type": "command", "command": pre_cmd, **(pre_handler_extra or {})}]})
    if compact_cmd is not None:
        hooks_root.setdefault("PreCompact", []).append({"hooks": [{"type": "command", "command": compact_cmd}]})
    if post_groups is not None:
        for evt_key in post_events:
            groups = post_groups.get(evt_key, ()) if isinstance(post_groups, Mapping) else post_groups
            hooks_root.setdefault(evt_key, []).extend({"matcher": g["matcher"], "hooks": [dict(h) for h in g["hooks"]]} for g in groups)
    elif post_cmd is not None:
        for evt_key in post_events:
            hooks_root.setdefault(evt_key, []).append({"matcher": post_matcher, "hooks": [{"type": "command", "command": post_cmd, **(post_handler_extra or {})}]})
    for evt_key, cmd in unmatchered_events:
        hooks_root.setdefault(evt_key, []).append({"hooks": [{"type": "command", "command": cmd}]})
    for spec in extra_hooks:
        handler: dict[str, Any] = {"type": "command", "command": spec.command}
        if spec.timeout is not None:
            handler["timeout"] = spec.timeout
        group: dict[str, Any] = {"hooks": [handler]}
        if spec.matcher is not None:
            group["matcher"] = spec.matcher
        hooks_root.setdefault(spec.event_name, []).append(group)

    if manage_statusline:
        if statusline_cmd is not None:
            cur_sl = data.get("statusLine")
            is_already_cg = isinstance(cur_sl, dict) and "cg_status.py" in str(cur_sl.get("command", ""))
            if cur_sl is not None and not is_already_cg and "_context_guard_backup_statusLine" not in data:
                data["_context_guard_backup_statusLine"] = cur_sl
            data["statusLine"] = {"type": "command", "command": statusline_cmd, "padding": 1}
        elif "_context_guard_backup_statusLine" in data:
            data["statusLine"] = data.pop("_context_guard_backup_statusLine")
        elif isinstance(data.get("statusLine"), dict) and "cg_status.py" in str(data["statusLine"].get("command", "")):
            data.pop("statusLine", None)

    rendered = json.dumps(data, indent=2) + "\n"
    if not dry_run:
        _atomic_write_text(cfg_path, rendered, journal=journal)
    return ("updated", data)


@dataclass(frozen=True)
class _CursorHookSpecs:
    """Managed hook commands and matchers written into Cursor hooks.json."""

    pre_cmd: str | None = None
    compact_cmd: str | None = None
    post_cmd: str | None = None
    pre_matcher: str = CURSOR_MATCHER
    post_matcher: str = CURSOR_POST_MATCHER
    post_failure_cmd: str | None = None
    post_failure_matcher: str | None = None
    pre_entry_extra: dict[str, Any] | None = None


def _update_cursor_hooks_json(
    cfg_path: Path,
    cursor_hooks: _CursorHookSpecs,
    *,
    dry_run: bool = False,
    extra_hooks: Sequence[InstallerHookSpec] = (),
    managed_cmds: frozenset[str] = frozenset(),
    managed_frags: tuple[tuple[str, ...], ...] = (),
    managed_events: frozenset[str] = frozenset(),
    journal: RollbackJournal | None = None,
) -> str:
    if not cfg_path.exists():
        return "skipped (not found)"
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        warn(f"cursor hooks config unreadable ({cfg_path}): {type(exc).__name__}: {exc}")
        return "error (invalid json)"
    if not isinstance(data, dict):
        return "skipped (invalid root)"
    hooks_root = data.setdefault("hooks", {})
    if not isinstance(hooks_root, dict):
        hooks_root = {}
        data["hooks"] = hooks_root

    events_to_clean = ("preToolUse", "preCompact", "postToolUse", "postToolUseFailure", "sessionStart", "stop", *sorted(managed_events | {s.event_name for s in extra_hooks}))
    for evt_key in dict.fromkeys(events_to_clean):
        if isinstance((existing := hooks_root.get(evt_key)), list):
            filtered = without_cg_handlers(existing, managed_cmds, managed_frags)
            if filtered:
                hooks_root[evt_key] = filtered
            else:
                hooks_root.pop(evt_key, None)

    if cursor_hooks.pre_cmd is not None:
        hooks_root.setdefault("preToolUse", []).append(
            {"command": cursor_hooks.pre_cmd, "matcher": cursor_hooks.pre_matcher, **(cursor_hooks.pre_entry_extra or {})}
        )
    if cursor_hooks.compact_cmd is not None:
        hooks_root.setdefault("preCompact", []).append({"command": cursor_hooks.compact_cmd})
    if cursor_hooks.post_cmd is not None:
        hooks_root.setdefault("postToolUse", []).append(
            {"command": cursor_hooks.post_cmd, "matcher": cursor_hooks.post_matcher}
        )
    eff_post_failure_cmd = (
        cursor_hooks.post_failure_cmd
        if cursor_hooks.post_failure_cmd is not None
        else (f"{cursor_hooks.post_cmd} --event PostToolUseFailure" if cursor_hooks.post_cmd is not None else None)
    )
    if eff_post_failure_cmd is not None:
        hooks_root.setdefault("postToolUseFailure", []).append(
            {"command": eff_post_failure_cmd, "matcher": cursor_hooks.post_failure_matcher or cursor_hooks.post_matcher}
        )
    for spec in extra_hooks:
        entry: dict[str, Any] = {"command": spec.command}
        if spec.matcher is not None:
            entry["matcher"] = spec.matcher
        if spec.timeout is not None:
            entry["timeout"] = spec.timeout
        hooks_root.setdefault(spec.event_name, []).append(entry)

    rendered = json.dumps(data, indent=2) + "\n"
    if not dry_run:
        _atomic_write_text(cfg_path, rendered, journal=journal)
    return "updated"


def build_vscode_file_uri_location(target_dir: Path | PurePath) -> dict[str, Any]:
    """Build a VS Code `extensions.json` location entry using RFC 8089 `file:///` URIs."""
    resolved = target_dir.resolve() if isinstance(target_dir, Path) else target_dir
    if isinstance(resolved, Path):
        external = resolved.as_uri()
    else:
        posix = resolved.as_posix()
        external = "file:" + quote(posix, safe="/:") if posix.startswith("//") else "file:///" + quote(posix.lstrip("/"), safe="/:")
    return {"$mid": 1, "fsPath": str(resolved), "external": external, "path": "/" + resolved.as_posix().lstrip("/"), "scheme": "file"}


def _update_extensions_json(
    extensions_dir: Path, new_entry: dict[str, Any] | None, dry_run: bool = False, journal: RollbackJournal | None = None
) -> str:
    ext_json = extensions_dir / "extensions.json"
    if not ext_json.exists():
        return "updated"
    try:
        raw_list = json.loads(ext_json.read_text(encoding="utf-8"))
        if isinstance(raw_list, list):
            filtered = [
                item for item in raw_list
                if not (isinstance(item, dict) and isinstance(item.get("identifier"), dict) and item["identifier"].get("id") == EXTENSION_ID)
            ]
            if new_entry is not None:
                filtered.append(new_entry)
            if not dry_run:
                _atomic_write_text(ext_json, json.dumps(filtered, indent=2) + "\n", journal=journal)
    except Exception:
        return "error (extensions.json)"
    return "updated"


def install_ide_extension(
    plugin_root: Path, extensions_dir: Path, dry_run: bool = False, journal: RollbackJournal | None = None
) -> str:
    """Install the bundled VS Code/Cursor/Antigravity status-bar extension into `extensions_dir`."""
    if not extensions_dir.exists():
        return "skipped (not found)"
    fallback_ext_dir = Path(__file__).resolve().parent.parent / "vscode-extension"
    src_dir = plugin_root / "vscode-extension"
    if not (src_dir / "extension.js").is_file():
        src_dir = fallback_ext_dir
    if not (src_dir / "extension.js").is_file():
        return "skipped (missing template)"

    pkg_data = json.loads((src_dir / "package.json").read_text(encoding="utf-8"))
    version, now_ms = str(pkg_data["version"]), int(time.time() * 1000)
    target_dir = extensions_dir / f"{EXTENSION_ID}-{version}"
    if not dry_run:
        staging_dir = (extensions_dir / f".staging-{EXTENSION_ID}-{os.getpid()}") if journal is not None else None
        dest_dir = staging_dir if staging_dir is not None else target_dir
        try:
            if staging_dir is not None and staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)
            dest_dir.mkdir(parents=True, exist_ok=True)
            pkg_meta = pkg_data.get("__metadata")
            if not isinstance(pkg_meta, dict):
                pkg_meta = {}
            pkg_meta["installedTimestamp"] = now_ms
            pkg_meta.setdefault("targetPlatform", "universal")
            pkg_data["__metadata"] = pkg_meta
            _atomic_write_text(dest_dir / "package.json", json.dumps(pkg_data, indent=2) + "\n", create_backup=False)
            shutil.copy2(src_dir / "extension.js", dest_dir / "extension.js")
            js_names = sorted({p.name for d in (src_dir, fallback_ext_dir) if d.is_dir() for p in d.glob("*.js") if p.name != "extension.js"})
            for asset_name in (*js_names, "icon.svg", "icon.png"):
                for candidate in (src_dir / asset_name, fallback_ext_dir / asset_name):
                    if candidate.is_file():
                        shutil.copy2(candidate, dest_dir / asset_name)
                        break
            _atomic_write_text(dest_dir / "plugin_root.json", json.dumps({"plugin_root": str(Path(plugin_root).resolve())}, indent=2) + "\n", create_backup=False)
            for doc_name in ("README.md", "CHANGELOG.md"):
                for candidate in (src_dir / doc_name, plugin_root / doc_name, src_dir.parent / doc_name):
                    if candidate.is_file():
                        shutil.copy2(candidate, dest_dir / doc_name)
                        break
            if journal is not None and staging_dir is not None:
                journal.swap_directory(staging_dir, target_dir)
            for old_dir in extensions_dir.glob(f"{EXTENSION_ID}-*"):
                if old_dir.is_dir() and old_dir != target_dir:
                    if journal is not None:
                        journal.stage_directory_removal(old_dir)
                    else:
                        shutil.rmtree(old_dir, ignore_errors=True)
        finally:
            if staging_dir is not None and staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)

    entry = {
        "identifier": {"id": EXTENSION_ID}, "version": version, "location": build_vscode_file_uri_location(target_dir),
        "relativeLocation": target_dir.name,
        "metadata": {
            "isApplicationScoped": False, "isMachineScoped": False, "isBuiltin": False,
            "installedTimestamp": now_ms, "pinned": False, "source": "vsix", "targetPlatform": "universal",
            "updated": True, "private": False, "isPreReleaseVersion": False, "hasPreReleaseVersion": False, "preRelease": False,
        },
    }
    return _update_extensions_json(extensions_dir, entry, dry_run=dry_run, journal=journal)


def _uninstall_ide_extension(extensions_dir: Path, dry_run: bool = False) -> str:
    if not extensions_dir.exists():
        return "skipped (not found)"
    if not dry_run:
        for old_dir in extensions_dir.glob(f"{EXTENSION_ID}-*"):
            if old_dir.is_dir():
                shutil.rmtree(old_dir, ignore_errors=True)
    return _update_extensions_json(extensions_dir, None, dry_run=dry_run)


def install_all(
    plugin_root: Path | None = None, claude_settings_path: Path = DEFAULT_CLAUDE_SETTINGS,
    cursor_hooks_path: Path = DEFAULT_CURSOR_HOOKS, codex_hooks_path: Path = DEFAULT_CODEX_HOOKS,
    codex_config_path: Path = DEFAULT_CODEX_CONFIG, cursor_extensions_dir: Path | None = None,
    antigravity_extensions_dir: Path | None = None, antigravity_ide_extensions_dir: Path | None = None,
    dry_run: bool = False, shim_bin_dir: Path | None = None, instruction_files: Sequence[Path] | None = None,
    workspace_root: Path | None = None, pack_source: Path | None = None,
    claude_version: tuple[int, int, int] | None = None, cursor_mcp_path: Path | None = None,
) -> dict[str, str]:
    """Idempotently install Context-Guard hooks & status bars across Claude Code, Cursor, Antigravity, and Codex."""
    plugin_root = active_plugin_root(plugin_root)
    use_defaults = claude_settings_path == DEFAULT_CLAUDE_SETTINGS
    if cursor_extensions_dir is None and use_defaults:
        cursor_extensions_dir = DEFAULT_CURSOR_EXTENSIONS
    if antigravity_extensions_dir is None and use_defaults:
        antigravity_extensions_dir = DEFAULT_ANTIGRAVITY_EXTENSIONS
    if antigravity_ide_extensions_dir is None and use_defaults:
        antigravity_ide_extensions_dir = DEFAULT_ANTIGRAVITY_IDE_EXTENSIONS

    journal = RollbackJournal()
    txn: StagedPackTransaction | None = (
        StagedPackTransaction(Path(pack_source), config_path=resolve_effective_config_path(), journal=journal)
        if pack_source is not None else None
    )
    if txn is not None:
        txn.prepare()
        txn.validate()
        if dry_run:
            txn.rollback()
        else:
            txn.activate()
            clear_config_cache()

    try:
        j_arg = journal if not dry_run else None
        py_cmd = resolve_python_command()
        pre_script = format_hook_script_path(Path(plugin_root) / "hooks" / "pre_tool_use.py")
        compact_script = format_hook_script_path(Path(plugin_root) / "hooks" / "pre_compact.py")
        status_script = format_hook_script_path(Path(plugin_root) / "bin" / "cg_status.py")
        post_script = format_hook_script_path(Path(plugin_root) / "hooks" / "post_tool_use.py")
        session_end_script = format_hook_script_path(Path(plugin_root) / "hooks" / "session_end.py")
        pre_invocation_script = format_hook_script_path(Path(plugin_root) / "hooks" / "pre_invocation.py")

        pack_matchers, pack_hooks, managed_cmds, managed_frags, managed_events = _collect_pack_contributions(py_cmd, workspace_root=workspace_root)
        runtime_cfg = load_runtime_config()
        opt_mode = str(runtime_cfg.get("optimizers", {}).get("output_spool", "off"))
        mcp_mode = str(runtime_cfg.get("integrations", {}).get("cursor_spool_mcp", "off"))
        concise = concise_mode(runtime_cfg.get("concise_rules"))
        claude_matcher = merge_harness_matcher(CLAUDE_MATCHER, pack_matchers.get("claude", ()))
        cursor_matcher = merge_harness_matcher(cursor_pre_matcher(opt_mode), pack_matchers.get("cursor", ()))
        codex_matcher = merge_harness_matcher(CODEX_MATCHER, pack_matchers.get("codex", ()), regex_anchored=True)
        claude_post_cmd = f"{py_cmd} {post_script} --harness claude"
        cursor_post_cmd = f"{py_cmd} {post_script} --harness cursor"
        claude_pre_extra, cursor_pre_extra = native_fail_closed_hook_extras(
            runtime_cfg, claude_version=claude_version,
            probe_claude_fn=(probe_claude_cli_version if claude_settings_path.exists() else None),
        )
        claude_post_groups = {evt: claude_post_hook_groups(claude_post_cmd, output_spool_mode=opt_mode, event_name=evt) for evt in ("PostToolUse", "PostToolUseFailure")}
        claude_status, _ = _update_nested_hooks_json(
            claude_settings_path, pre_cmd=f"{py_cmd} {pre_script} --harness claude", pre_matcher=claude_matcher,
            compact_cmd=f"{py_cmd} {compact_script} --harness claude", dry_run=dry_run,
            statusline_cmd=f"{py_cmd} {status_script} --claude-hud", manage_statusline=True,
            post_events=("PostToolUse", "PostToolUseFailure"), post_groups=claude_post_groups,
            unmatchered_events=(("PostToolBatch", f"{claude_post_cmd} --event PostToolBatch"), ("SessionEnd", f"{py_cmd} {session_end_script} --harness claude")),
            extra_hooks=(*pack_hooks.get("claude", ()), InstallerHookSpec(
                harness="claude", event_name="UserPromptSubmit", command=f"{py_cmd} {pre_invocation_script} --harness claude", timeout=5,
            ), *((InstallerHookSpec(
                harness="claude", event_name="SessionStart", command=f"{py_cmd} {pre_invocation_script} --harness claude --event SessionStart", timeout=5,
            ),) if concise == "ab" else ())),
            managed_cmds=managed_cmds, managed_frags=managed_frags,
            managed_events=managed_events, pre_handler_extra=claude_pre_extra, journal=j_arg,
        )
        cursor_post_matcher_val = cursor_post_matcher(opt_mode)
        cursor_status = _update_cursor_hooks_json(
            cursor_hooks_path,
            _CursorHookSpecs(
                pre_cmd=f"{py_cmd} {pre_script} --harness cursor",
                compact_cmd=f"{py_cmd} {compact_script} --harness cursor",
                post_cmd=cursor_post_cmd,
                pre_matcher=cursor_matcher,
                post_matcher=cursor_post_matcher_val,
                post_failure_cmd=f"{cursor_post_cmd} --event PostToolUseFailure",
                post_failure_matcher=cursor_post_matcher_val,
                pre_entry_extra=cursor_pre_extra,
            ),
            dry_run=dry_run,
            extra_hooks=pack_hooks.get("cursor", ()),
            managed_cmds=managed_cmds,
            managed_frags=managed_frags,
            managed_events=managed_events,
            journal=j_arg,
        )
        codex_status, codex_data = _update_nested_hooks_json(
            codex_hooks_path, pre_cmd=f"{py_cmd} {pre_script} --harness codex", pre_matcher=codex_matcher,
            compact_cmd=f"{py_cmd} {compact_script} --harness codex", dry_run=dry_run,
            post_cmd=f"{py_cmd} {post_script} --harness codex", post_events=("PostToolUse",),
            post_matcher=CODEX_POST_MATCHER, post_handler_extra={"timeout": 5},
            extra_hooks=pack_hooks.get("codex", ()), managed_cmds=managed_cmds,
            managed_frags=managed_frags, managed_events=managed_events, journal=j_arg,
        )

        def _toml_write(p: Path, c: str) -> None:
            _atomic_write_text(p, c, journal=j_arg)

        toml_status = sync_codex_config_toml(
            codex_hooks_path=codex_hooks_path, codex_config_path=codex_config_path,
            hooks_data=codex_data, ensure_compact_limit=True, dry_run=dry_run, atomic_writer=_toml_write,
        )
        _skip = "skipped (not requested)"
        cursor_ext_status = install_ide_extension(plugin_root, cursor_extensions_dir, dry_run=dry_run, journal=j_arg) if cursor_extensions_dir is not None else _skip
        agy_ext_status = install_ide_extension(plugin_root, antigravity_extensions_dir, dry_run=dry_run, journal=j_arg) if antigravity_extensions_dir is not None else _skip
        agy_ide_ext_status = install_ide_extension(plugin_root, antigravity_ide_extensions_dir, dry_run=dry_run, journal=j_arg) if antigravity_ide_extensions_dir is not None else _skip
        if j_arg is not None:
            eff_bin = shim_bin_dir or (DEFAULT_SHIM_BIN_DIR if use_defaults else None)
            if eff_bin is not None and (not eff_bin.exists() or eff_bin.is_dir()):
                for name in ("cg-outline", SPOOL_SHIM_NAME, CG_SHIM_NAME, BUDGET_SHIM_NAME, EVAL_SHIM_NAME):
                    j_arg.record_file_backup(eff_bin / name)
            eff_inst = instruction_files if instruction_files is not None else (DEFAULT_INSTRUCTION_FILES if use_defaults else ())
            for inst_path in eff_inst:
                if not inst_path.is_dir():
                    j_arg.record_file_backup(inst_path)
        cursor_mcp_status = _sync_cursor_mcp(
            cursor_hooks_path, cursor_mcp_path, plugin_root,
            enabled=(opt_mode == "active" and mcp_mode == "active"), dry_run=dry_run, journal=j_arg,
        )
        res = {
            "claude": claude_status, "cursor": cursor_status, "codex_hooks": codex_status, "codex_config": toml_status,
            "cursor_extension": cursor_ext_status, "antigravity_extension": agy_ext_status,
            "antigravity_ide_extension": agy_ide_ext_status, "cursor_spool_mcp": cursor_mcp_status,
            **install_outline_pull(plugin_root, use_defaults, shim_bin_dir, instruction_files, dry_run),
            **install_concise_rules(concise, use_defaults, instruction_files, dry_run),
        }
    except Exception:
        if not dry_run:
            if txn is not None:
                txn.rollback()
            else:
                journal.rollback()
        raise
    if not dry_run:
        if has_install_errors(res):
            if txn is not None:
                txn.rollback()
                raise RuntimeError(f"harness installation error: {res}")
            journal.rollback()
        elif txn is not None:
            txn.commit()
        else:
            journal.commit()
    return res


def uninstall_all(
    claude_settings_path: Path = DEFAULT_CLAUDE_SETTINGS, cursor_hooks_path: Path = DEFAULT_CURSOR_HOOKS,
    codex_hooks_path: Path = DEFAULT_CODEX_HOOKS, codex_config_path: Path = DEFAULT_CODEX_CONFIG,
    cursor_extensions_dir: Path | None = None, antigravity_extensions_dir: Path | None = None,
    antigravity_ide_extensions_dir: Path | None = None, dry_run: bool = False,
    shim_bin_dir: Path | None = None, instruction_files: Sequence[Path] | None = None, cursor_mcp_path: Path | None = None,
) -> dict[str, str]:
    """Remove Context-Guard hooks & status bars from Claude Code, Cursor, Antigravity, and OpenAI Codex."""
    if cursor_extensions_dir is None and claude_settings_path == DEFAULT_CLAUDE_SETTINGS:
        cursor_extensions_dir = DEFAULT_CURSOR_EXTENSIONS
    if antigravity_extensions_dir is None and claude_settings_path == DEFAULT_CLAUDE_SETTINGS:
        antigravity_extensions_dir = DEFAULT_ANTIGRAVITY_EXTENSIONS
    if antigravity_ide_extensions_dir is None and claude_settings_path == DEFAULT_CLAUDE_SETTINGS:
        antigravity_ide_extensions_dir = DEFAULT_ANTIGRAVITY_IDE_EXTENSIONS

    _, _, managed_cmds, managed_frags, managed_events = _collect_pack_contributions(resolve_python_command())
    claude_status, _ = _update_nested_hooks_json(
        claude_settings_path, None, None, None, dry_run=dry_run, statusline_cmd=None, manage_statusline=True,
        managed_cmds=managed_cmds, managed_frags=managed_frags, managed_events=managed_events,
    )
    cursor_status = _update_cursor_hooks_json(
        cursor_hooks_path, _CursorHookSpecs(), dry_run=dry_run, managed_cmds=managed_cmds, managed_frags=managed_frags, managed_events=managed_events,
    )
    codex_status, codex_data = _update_nested_hooks_json(
        codex_hooks_path, None, None, None, dry_run=dry_run, managed_cmds=managed_cmds, managed_frags=managed_frags, managed_events=managed_events,
    )
    toml_status = sync_codex_config_toml(
        codex_hooks_path=codex_hooks_path, codex_config_path=codex_config_path, hooks_data=codex_data,
        ensure_compact_limit=False, dry_run=dry_run, atomic_writer=_atomic_write_text,
    )
    _skip = "skipped (not requested)"
    cursor_ext_status = _uninstall_ide_extension(cursor_extensions_dir, dry_run=dry_run) if cursor_extensions_dir is not None else _skip
    agy_ext_status = _uninstall_ide_extension(antigravity_extensions_dir, dry_run=dry_run) if antigravity_extensions_dir is not None else _skip
    agy_ide_ext_status = _uninstall_ide_extension(antigravity_ide_extensions_dir, dry_run=dry_run) if antigravity_ide_extensions_dir is not None else _skip
    cursor_mcp_status = _sync_cursor_mcp(cursor_hooks_path, cursor_mcp_path, active_plugin_root(), enabled=False, dry_run=dry_run, journal=None)
    return {
        "claude": claude_status, "cursor": cursor_status, "codex_hooks": codex_status, "codex_config": toml_status,
        "cursor_extension": cursor_ext_status, "antigravity_extension": agy_ext_status,
        "antigravity_ide_extension": agy_ide_ext_status, "cursor_spool_mcp": cursor_mcp_status,
        **uninstall_outline_pull(claude_settings_path == DEFAULT_CLAUDE_SETTINGS, shim_bin_dir, instruction_files, dry_run),
        **uninstall_concise_rules(claude_settings_path == DEFAULT_CLAUDE_SETTINGS, instruction_files, dry_run),
    }


def check_status(
    claude_settings_path: Path | None = None, cursor_hooks_path: Path | None = None,
    codex_hooks_path: Path | None = None, shim_bin_dir: Path | None = None, cursor_mcp_path: Path | None = None,
) -> dict[str, bool]:
    """Return whether Context-Guard is installed in each harness config, shims, and Cursor spool MCP."""
    eff_cl = claude_settings_path if claude_settings_path is not None else DEFAULT_CLAUDE_SETTINGS
    eff_cu = cursor_hooks_path if cursor_hooks_path is not None else DEFAULT_CURSOR_HOOKS
    eff_cx = codex_hooks_path if codex_hooks_path is not None else DEFAULT_CODEX_HOOKS
    eff_bin = shim_bin_dir or DEFAULT_SHIM_BIN_DIR
    status = check_harness_status(claude_settings_path=eff_cl, cursor_hooks_path=eff_cu, codex_hooks_path=eff_cx)
    opt_mode = str(load_runtime_config().get("optimizers", {}).get("output_spool", "off"))
    if opt_mode in ("active", "shadow"):
        details = verify_harness_hooks(eff_cl, eff_cu, eff_cx, output_spool_mode=opt_mode)
        status["claude"] = status["claude"] and bool(details["claude"].get("spool_hook_ok"))
        status["cursor"] = status["cursor"] and bool(details["cursor"].get("spool_hook_ok"))
    status["outline_pull"] = shim_installed(eff_bin)
    status["cg_spool_shim"] = shim_installed(eff_bin, shim_name=SPOOL_SHIM_NAME, marker=SPOOL_SHIM_MARKER)
    status["cg_shim"] = shim_installed(eff_bin, shim_name=CG_SHIM_NAME, marker=CG_SHIM_MARKER)
    status["cg_budget_shim"] = shim_installed(eff_bin, shim_name=BUDGET_SHIM_NAME, marker=BUDGET_SHIM_MARKER)
    status["cg_eval_shim"] = shim_installed(eff_bin, shim_name=EVAL_SHIM_NAME, marker=EVAL_SHIM_MARKER)
    status["cursor_spool_mcp"] = is_cursor_spool_mcp_configured(_resolve_cursor_mcp_path(eff_cu, cursor_mcp_path))
    status["cursor_post_tool_use_failure"] = is_cursor_post_failure_configured(eff_cu)
    return status
