"""Opt-in Claude prompt-cache keep-alive runner invoked by the shared sidecar daemon."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import time
from typing import Any
import uuid

from core.platform_io import check_unsafe_link, coerce_float, coerce_int, resolve_plugin_root, warn
from hooks.config import load_runtime_config
from integrations.claude_keepalive import (
    CLAUDE_HEARTBEAT_PROMPT_TEMPLATE,
    CLAUDE_KEEPALIVE_AUTH_MODES,
    CLAUDE_KEEPALIVE_INFLIGHT_RESERVE_SECONDS,
    DEFAULT_CLAUDE_KEEPALIVE_CONFIG,
    DEFAULT_CLAUDE_KEEPALIVE_REGISTRY_PATH,
    DEFAULT_CLAUDE_PROJECTS_DIR,
    ClaudeCandidate,
    ClaudePingResult,
    build_claude_ping_env,
    evaluate_claude_eligibility,
    has_commercial_claude_auth,
    inspect_claude_transcript,
    is_valid_claude_effort,
    is_valid_claude_model,
    is_valid_claude_permission_mode,
    is_valid_claude_session_id,
    prune_stale_claude_entries,
    record_claude_ping_attempt,
    sync_entry_with_candidate,
    update_claude_registry_locked,
    verify_claude_ping_response,
)

DEFAULT_CLAUDE_KEEPALIVE_SHADOW_LOG = resolve_plugin_root() / "telemetry" / "claude_keepalive_shadow.jsonl"
_MAX_SHADOW_LOG_BYTES = 262_144
_MAX_SEEN_SHADOW_KEYS = 2_048

ClaudeSendFn = Callable[[ClaudeCandidate, str, str], ClaudePingResult]


if sys.platform == "win32":
    _OPEN_APPEND_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_APPEND
else:
    _OPEN_APPEND_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW


@dataclass(frozen=True)
class ClaudePingOptions:
    """Invocation parameters for a single Claude keep-alive ping subprocess."""

    cfg: Mapping[str, Any]
    nonce: str
    now_fn: Callable[[], float]
    cli_path: str | None = None
    env: Mapping[str, str] | None = None


@dataclass(frozen=True)
class ClaudeTickOptions:
    """Parameters controlling one `run_claude_keepalive_tick` evaluation cycle."""

    projects_dir: Path | None = None
    registry_path: Path | None = None
    shadow_path: Path | None = None
    cfg: Mapping[str, Any] | None = None
    config_path: Path | None = None
    now: float | None = None
    send_fn: ClaudeSendFn | None = None
    seen_shadow: set[tuple[str, float]] | None = None
    cli_path: str | None = None
    env: Mapping[str, str] | None = None


def resolve_claude_keepalive_cfg(cfg: Mapping[str, Any] | None, config_path: Path | None = None) -> dict[str, Any]:
    """Return normalized `keepalive.claude` settings merged over safe defaults."""
    runtime = cfg if cfg is not None else load_runtime_config(config_path)
    raw_ka = runtime.get("keepalive") if isinstance(runtime, Mapping) else None
    raw_cl = raw_ka.get("claude") if isinstance(raw_ka, Mapping) else None
    merged = dict(DEFAULT_CLAUDE_KEEPALIVE_CONFIG)
    if isinstance(raw_cl, Mapping):
        merged.update(raw_cl)
    return merged


def resolve_claude_cli(explicit_path: str | None = None) -> str | None:
    """Locate an executable `claude` CLI binary without hardcoding user-specific paths."""
    if explicit_path is not None:
        return explicit_path if (os.path.isfile(explicit_path) and os.access(explicit_path, os.X_OK)) else None
    found = shutil.which("claude")
    if found:
        if os.name == "nt" and found.lower().endswith((".cmd", ".bat")):
            exe_sibling = Path(found).with_suffix(".exe")
            if exe_sibling.is_file():
                return str(exe_sibling)
            exe_found = shutil.which("claude.exe")
            if exe_found:
                return exe_found
        return found
    fallback = Path.home() / ".local" / "bin" / "claude"
    if fallback.is_file() and os.access(str(fallback), os.X_OK):
        return str(fallback)
    return None


def build_claude_ping_command(cli_bin: str, cand: ClaudeCandidate, prompt: str) -> list[str]:
    """Build a non-persistent, hook-disabled `claude -p --resume` command list."""
    cmd = [cli_bin, "-p", prompt, "--resume", cand.session_id, "--model", cand.model]
    if cand.effort:
        cmd.extend(["--effort", cand.effort])
    if cand.permission_mode:
        cmd.extend(["--permission-mode", cand.permission_mode])
    cmd.extend(["--no-session-persistence", "--settings", '{"disableAllHooks": true}', "--output-format", "json"])
    return cmd


def _inc_skip(skipped: dict[str, int], reason: str) -> None:
    skipped[reason] = skipped.get(reason, 0) + 1


def _append_shadow_event(shadow_path: Path, event: Mapping[str, Any]) -> None:
    try:
        shadow_path.parent.mkdir(parents=True, exist_ok=True)
        if check_unsafe_link(shadow_path):
            warn("claude keepalive shadow log skipped: unsafe_link")
            return
        try:
            if shadow_path.stat().st_size >= _MAX_SHADOW_LOG_BYTES:
                os.replace(shadow_path, shadow_path.with_name(shadow_path.name + ".1"))
        except FileNotFoundError:
            pass
        fd = os.open(str(shadow_path), _OPEN_APPEND_FLAGS, 0o600)
        try:
            if sys.platform != "win32":
                os.fchmod(fd, 0o600)
            else:
                os.chmod(shadow_path, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(dict(event)) + "\n")
    except OSError as exc:
        warn(f"claude keepalive shadow log write failed: {type(exc).__name__}: {exc}")


def _terminate_process_group(proc: subprocess.Popen[str]) -> None:
    if sys.platform == "win32":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            try:
                proc.kill()
            except OSError:
                pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
    try:
        proc.communicate(timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _run_cli_subprocess(
    cmd: list[str], cwd: str, timeout_s: int, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    popen_kwargs: dict[str, Any] = {
        "cwd": cwd,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if env is not None:
        popen_kwargs["env"] = env
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_kwargs["start_new_session"] = True
    proc = subprocess.Popen(cmd, **popen_kwargs)
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        _terminate_process_group(proc)
        raise
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)


def _extract_cli_error(returncode: int, stderr: str, stdout: str) -> str:
    err_text = (stderr or "").strip()
    if err_text:
        return err_text[:240]
    out_text = (stdout or "").strip()
    if out_text:
        try:
            parsed = json.loads(out_text)
        except (ValueError, RecursionError):
            return out_text[:240]
        if isinstance(parsed, Mapping):
            for key in ("error", "result", "message"):
                val = parsed.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()[:240]
    return f"exit_{returncode}"


def send_claude_keepalive_ping(
    cand: ClaudeCandidate,
    prompt: str,
    options: ClaudePingOptions,
) -> ClaudePingResult:
    """Invoke `claude -p --resume`, verify zero transcript mutation, and gate cache ratios."""
    cfg = options.cfg
    nonce = options.nonce
    now_fn = options.now_fn
    cli_path = options.cli_path
    if not is_valid_claude_session_id(cand.session_id):
        return ClaudePingResult(False, nonce, now_fn(), error="invalid_session_id", abort_session=True)
    if not is_valid_claude_model(cand.model):
        return ClaudePingResult(False, nonce, now_fn(), error="invalid_model", abort_session=True)
    if cand.effort and not is_valid_claude_effort(cand.effort):
        return ClaudePingResult(False, nonce, now_fn(), error="invalid_effort", abort_session=True)
    if cand.permission_mode and not is_valid_claude_permission_mode(cand.permission_mode):
        return ClaudePingResult(False, nonce, now_fn(), error="invalid_permission_mode", abort_session=True)
    if not cand.cwd or not os.path.isabs(cand.cwd) or not os.path.isdir(cand.cwd):
        return ClaudePingResult(False, nonce, now_fn(), error="invalid_cwd", abort_session=True)
    raw_auth_mode = cfg.get("auth_mode")
    auth_mode = DEFAULT_CLAUDE_KEEPALIVE_CONFIG["auth_mode"] if raw_auth_mode is None else raw_auth_mode
    if not isinstance(auth_mode, str) or auth_mode not in CLAUDE_KEEPALIVE_AUTH_MODES:
        return ClaudePingResult(False, nonce, now_fn(), error="invalid_auth_mode", abort_session=True)
    if auth_mode == "api_key" and not has_commercial_claude_auth(options.env):
        return ClaudePingResult(False, nonce, now_fn(), error="api_key_required", abort_session=False)
    cli_bin = resolve_claude_cli(cli_path)
    if cli_bin is None:
        return ClaudePingResult(False, nonce, now_fn(), error="cli_not_found", abort_session=False)
    transcript = Path(cand.transcript_path)
    if check_unsafe_link(transcript):
        return ClaudePingResult(False, nonce, now_fn(), error="unsafe_link", abort_session=True)
    try:
        st_before = transcript.stat()
    except OSError:
        return ClaudePingResult(False, nonce, now_fn(), error="unreadable_transcript", abort_session=False)
    if not stat.S_ISREG(st_before.st_mode):
        return ClaudePingResult(False, nonce, now_fn(), error="not_regular_file", abort_session=True)
    size_before = st_before.st_size

    timeout_s = max(10, coerce_int(cfg.get("timeout_seconds"), DEFAULT_CLAUDE_KEEPALIVE_CONFIG["timeout_seconds"]))
    max_bytes = coerce_int(cfg.get("max_transcript_bytes"), DEFAULT_CLAUDE_KEEPALIVE_CONFIG["max_transcript_bytes"])
    cmd = build_claude_ping_command(cli_bin, cand, prompt)
    child_env = build_claude_ping_env(auth_mode, options.env)
    try:
        proc = _run_cli_subprocess(cmd, cand.cwd, timeout_s, env=child_env)
    except subprocess.TimeoutExpired:
        return ClaudePingResult(False, nonce, now_fn(), error="cli_timeout", abort_session=False)
    except OSError as exc:
        return ClaudePingResult(False, nonce, now_fn(), error=f"cli_os_error:{type(exc).__name__}", abort_session=False)

    finish_now = now_fn()
    try:
        st_after = transcript.stat()
        size_after = st_after.st_size if stat.S_ISREG(st_after.st_mode) else -1
    except OSError:
        size_after = -1
    if size_after != size_before:
        after_info = inspect_claude_transcript(transcript, max_transcript_bytes=max_bytes)
        if (
            (after_info.candidate is not None and after_info.candidate.last_call_ts > cand.last_call_ts)
            or after_info.skip_reason in ("mid_turn", "compact_boundary")
        ):
            return ClaudePingResult(False, nonce, finish_now, error="concurrent_user_turn", abort_session=False)
        return ClaudePingResult(False, nonce, finish_now, error="session_mutated", abort_session=True)

    if proc.returncode != 0:
        detail = _extract_cli_error(proc.returncode, proc.stderr, proc.stdout)
        return ClaudePingResult(False, nonce, finish_now, error=detail, abort_session=False)
    try:
        payload = json.loads(proc.stdout)
    except (ValueError, RecursionError):
        return ClaudePingResult(False, nonce, finish_now, error="invalid_json", abort_session=True)

    ok, cache_read, cache_write, e5m_only, err, abort = verify_claude_ping_response(
        payload,
        expected_prev_ctx=cand.context_tokens,
        cfg=cfg,
    )
    raw_dur = payload.get("duration_ms") if isinstance(payload, Mapping) else 0
    return ClaudePingResult(
        ok=ok,
        nonce=nonce,
        now=finish_now,
        cache_read_tokens=cache_read,
        cache_write_tokens=cache_write,
        ephemeral_5m_only=e5m_only,
        error=err,
        abort_session=abort,
        duration_ms=max(0, coerce_int(raw_dur, 0)),
    )


def discover_claude_transcripts(
    projects_dir: Path,
    *,
    now: float,
    max_idle_seconds: int,
    max_transcript_bytes: int,
) -> tuple[list[Path], dict[str, int]]:
    """Discover top-level candidate JSONL transcripts using `stat()` only."""
    skipped: dict[str, int] = {}
    if not projects_dir.is_dir():
        return [], skipped
    found: list[tuple[int, Path]] = []
    min_mtime = now - max(1, max_idle_seconds)
    parent_unsafe_cache: dict[Path, bool] = {}
    for path in projects_dir.glob("*/*.jsonl"):
        parent = path.parent
        parent_unsafe = parent_unsafe_cache.get(parent)
        if parent_unsafe is None:
            parent_unsafe = check_unsafe_link(parent)
            parent_unsafe_cache[parent] = parent_unsafe
        if parent_unsafe or check_unsafe_link(path):
            _inc_skip(skipped, "unsafe_link")
            continue
        try:
            st = path.stat()
        except OSError:
            _inc_skip(skipped, "unreadable")
            continue
        if not stat.S_ISREG(st.st_mode):
            _inc_skip(skipped, "not_regular_file")
            continue
        if st.st_size == 0:
            _inc_skip(skipped, "empty")
            continue
        if st.st_size > max_transcript_bytes:
            _inc_skip(skipped, "transcript_too_large")
            continue
        if st.st_mtime < min_mtime:
            _inc_skip(skipped, "stale_gap")
            continue
        found.append((st.st_mtime_ns, path))
    found.sort(key=lambda item: item[0], reverse=True)
    return [path for _, path in found], skipped


@dataclass(frozen=True)
class _ClaudeReserveReq:
    reg_path: Path
    cand: ClaudeCandidate
    cl_cfg: Mapping[str, Any]
    now_fn: Callable[[], float]
    sender: ClaudeSendFn
    skipped: dict[str, int]


def _reserve_and_send(req: _ClaudeReserveReq) -> str:
    reserved: dict[str, Any] = {}

    def _reserve(reg: dict[str, Any]) -> bool:
        row = reg["sessions"].get(req.cand.session_id)
        if not isinstance(row, dict):
            reserved["skip"] = "missing"
            return False
        reserve_now = req.now_fn()
        ok, reason = evaluate_claude_eligibility(row, req.cand, cfg=req.cl_cfg, now=reserve_now)
        if not ok:
            reserved["skip"] = reason
            return False
        reserved["nonce"] = uuid.uuid4().hex[:8]
        reserved["seq"] = max(0, coerce_int(row.get("pings_sent"), 0)) + 1
        reserved["call_ts"] = req.cand.last_call_ts
        row["cooldown_until_ts"] = reserve_now + CLAUDE_KEEPALIVE_INFLIGHT_RESERVE_SECONDS
        row["last_ping_nonce"] = reserved["nonce"]
        return True

    update_claude_registry_locked(req.reg_path, _reserve)
    if "skip" in reserved:
        _inc_skip(req.skipped, str(reserved["skip"]))
        return "skipped"

    nonce = str(reserved["nonce"])
    prompt = CLAUDE_HEARTBEAT_PROMPT_TEMPLATE.format(
        nonce=nonce,
        seq=int(reserved["seq"]),
        max_pings=coerce_int(req.cl_cfg.get("max_pings"), DEFAULT_CLAUDE_KEEPALIVE_CONFIG["max_pings"]),
    )
    result = req.sender(req.cand, prompt, nonce)
    if not result.ok and result.error != "concurrent_user_turn":
        warn(f"claude keepalive failed for {req.cand.session_id}: {result.error}")

    def _finalize(reg: dict[str, Any]) -> bool:
        row = reg["sessions"].get(req.cand.session_id)
        if not isinstance(row, dict):
            return False
        if coerce_float(row.get("last_call_ts"), 0.0) > float(reserved["call_ts"]):
            return False
        if row.get("last_ping_nonce") != nonce:
            return False
        if result.error == "concurrent_user_turn":
            row["cooldown_until_ts"] = 0.0
            row["last_ping_nonce"] = None
            return True
        reg["sessions"][req.cand.session_id] = record_claude_ping_attempt(row, result)
        return True

    update_claude_registry_locked(req.reg_path, _finalize)
    if result.error == "concurrent_user_turn":
        _inc_skip(req.skipped, "concurrent_user_turn")
        return "skipped"
    if result.ok:
        return "sent"
    return "aborted" if result.abort_session else "failed"


def run_claude_keepalive_tick(options: ClaudeTickOptions | None = None) -> dict[str, Any]:
    """Execute one Claude keep-alive evaluation tick without holding locks during CLI I/O."""
    opts = options if options is not None else ClaudeTickOptions()
    runtime = opts.cfg if opts.cfg is not None else load_runtime_config(opts.config_path)
    if isinstance(runtime, Mapping) and runtime.get("claude_keepalive_config_error"):
        warn(f"{runtime['claude_keepalive_config_error']}; claude keepalive forced off")
    cl_cfg = resolve_claude_keepalive_cfg(runtime, opts.config_path)
    mode = str(cl_cfg.get("mode") or "off")
    if mode == "off":
        return {"mode": "off", "checked": 0, "sent": 0, "shadow": 0, "failed": 0, "aborted": 0, "skipped": {}}

    if opts.now is None:
        now_fn: Callable[[], float] = time.time
    else:
        fixed_now = float(opts.now)

        def now_fn() -> float:
            return fixed_now
    eff_now = now_fn()
    projects_dir = opts.projects_dir if opts.projects_dir is not None else DEFAULT_CLAUDE_PROJECTS_DIR
    reg_path = opts.registry_path if opts.registry_path is not None else DEFAULT_CLAUDE_KEEPALIVE_REGISTRY_PATH
    sh_path = opts.shadow_path if opts.shadow_path is not None else DEFAULT_CLAUDE_KEEPALIVE_SHADOW_LOG
    max_gap = coerce_int(cl_cfg.get("max_gap_seconds"), DEFAULT_CLAUDE_KEEPALIVE_CONFIG["max_gap_seconds"])
    max_bytes = coerce_int(cl_cfg.get("max_transcript_bytes"), DEFAULT_CLAUDE_KEEPALIVE_CONFIG["max_transcript_bytes"])
    max_sessions = max(1, coerce_int(cl_cfg.get("max_sessions"), DEFAULT_CLAUDE_KEEPALIVE_CONFIG["max_sessions"]))

    paths, skipped = discover_claude_transcripts(
        projects_dir, now=eff_now, max_idle_seconds=max_gap, max_transcript_bytes=max_bytes
    )
    if not paths:
        if reg_path.is_file():
            update_claude_registry_locked(reg_path, lambda reg: prune_stale_claude_entries(reg, now=eff_now) > 0)
        return {"mode": mode, "checked": 0, "sent": 0, "shadow": 0, "failed": 0, "aborted": 0, "skipped": skipped}

    raw_auth_mode = cl_cfg.get("auth_mode")
    auth_mode = str(DEFAULT_CLAUDE_KEEPALIVE_CONFIG["auth_mode"]) if raw_auth_mode is None else raw_auth_mode
    if mode == "active" and opts.send_fn is None:
        if not isinstance(auth_mode, str) or auth_mode not in CLAUDE_KEEPALIVE_AUTH_MODES:
            warn("claude keepalive skipped: invalid_auth_mode")
            skipped["invalid_auth_mode"] = len(paths)
            return {"mode": mode, "checked": len(paths), "sent": 0, "shadow": 0, "failed": 0, "aborted": 0, "skipped": skipped}
        if auth_mode == "api_key" and not has_commercial_claude_auth(opts.env):
            warn("claude keepalive skipped: api_key_required")
            skipped["api_key_required"] = len(paths)
            return {"mode": mode, "checked": len(paths), "sent": 0, "shadow": 0, "failed": 0, "aborted": 0, "skipped": skipped}
        if resolve_claude_cli(opts.cli_path) is None:
            warn("claude keepalive skipped: cli_not_found")
            skipped["cli_not_found"] = len(paths)
            return {"mode": mode, "checked": len(paths), "sent": 0, "shadow": 0, "failed": 0, "aborted": 0, "skipped": skipped}

    candidates: list[ClaudeCandidate] = []
    for path in paths:
        info = inspect_claude_transcript(path, max_transcript_bytes=max_bytes)
        if info.candidate is None:
            _inc_skip(skipped, info.skip_reason or "invalid_candidate")
            continue
        candidates.append(info.candidate)

    def _sync(reg: dict[str, Any]) -> bool:
        changed = prune_stale_claude_entries(reg, now=eff_now) > 0
        sessions = reg["sessions"]
        for cand in candidates:
            existing = sessions.get(cand.session_id)
            updated = sync_entry_with_candidate(existing if isinstance(existing, dict) else None, cand)
            if updated != existing:
                sessions[cand.session_id] = updated
                changed = True
        return changed

    synced = update_claude_registry_locked(reg_path, _sync)
    eligible: list[ClaudeCandidate] = []
    for cand in candidates:
        row = synced["sessions"].get(cand.session_id, {})
        ok, reason = evaluate_claude_eligibility(row, cand, cfg=cl_cfg, now=now_fn())
        if not ok:
            _inc_skip(skipped, reason)
            continue
        eligible.append(cand)
    eligible.sort(key=lambda c: c.last_call_ts, reverse=True)
    if len(eligible) > max_sessions:
        skipped["max_sessions_cap"] = skipped.get("max_sessions_cap", 0) + (len(eligible) - max_sessions)
        eligible = eligible[:max_sessions]

    seen_shadow = opts.seen_shadow
    if seen_shadow is not None and len(seen_shadow) > _MAX_SEEN_SHADOW_KEYS:
        seen_shadow.clear()

    sender: ClaudeSendFn = (
        opts.send_fn
        if opts.send_fn is not None
        else (
            lambda cand, prompt, nonce: send_claude_keepalive_ping(
                cand, prompt, ClaudePingOptions(cfg=cl_cfg, nonce=nonce, now_fn=now_fn, cli_path=opts.cli_path, env=opts.env)
            )
        )
    )
    sent = shadow = failed = aborted = 0
    for cand in eligible:
        try:
            row = synced["sessions"].get(cand.session_id, {})
            if mode == "shadow":
                anchor_ts = max(cand.last_call_ts, coerce_float(row.get("last_ping_ts"), 0.0))
                sh_key = (cand.session_id, anchor_ts)
                if seen_shadow is not None and sh_key in seen_shadow:
                    _inc_skip(skipped, "shadow_dedup")
                    continue
                if seen_shadow is not None:
                    seen_shadow.add(sh_key)
                _append_shadow_event(
                    sh_path,
                    {
                        "ts": now_fn(),
                        "session_id": cand.session_id,
                        "cwd": cand.cwd,
                        "model": cand.model,
                        "effort": cand.effort,
                        "permission_mode": cand.permission_mode,
                        "context_tokens": cand.context_tokens,
                        "pings_sent": coerce_int(row.get("pings_sent"), 0),
                        "auth_mode": auth_mode,
                        "commercial_auth_ready": has_commercial_claude_auth(opts.env),
                    },
                )
                shadow += 1
                continue
            outcome = _reserve_and_send(
                _ClaudeReserveReq(reg_path=reg_path, cand=cand, cl_cfg=cl_cfg, now_fn=now_fn, sender=sender, skipped=skipped)
            )
            if outcome == "sent":
                sent += 1
            elif outcome == "aborted":
                aborted += 1
            elif outcome == "failed":
                failed += 1
        except Exception as exc:  # noqa: BLE001 -- isolate candidate errors within tick
            warn(f"claude keepalive candidate error for {cand.session_id}: {type(exc).__name__}: {exc}")
            failed += 1

    return {
        "mode": mode,
        "checked": len(paths),
        "sent": sent,
        "shadow": shadow,
        "failed": failed,
        "aborted": aborted,
        "skipped": skipped,
    }
