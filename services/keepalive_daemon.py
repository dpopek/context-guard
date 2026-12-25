"""Background sidecar daemon maintaining Antigravity prompt cache via bounded pings."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import threading
import time
from typing import Any, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request
import uuid

from core.platform_io import coerce_float, coerce_int, resolve_plugin_root, warn
from hooks.config import load_runtime_config
from integrations.antigravity_keepalive import (
    DEFAULT_KEEPALIVE_CONFIG,
    DEFAULT_KEEPALIVE_REGISTRY_PATH,
    HEARTBEAT_PROMPT_TEMPLATE,
    KEEPALIVE_INFLIGHT_RESERVE_SECONDS,
    PingOutcome,
    evaluate_ping_eligibility,
    is_valid_conversation_id,
    prune_stale_entries,
    record_ping_attempt,
    update_registry_locked,
)

from integrations.claude_keepalive import DEFAULT_CLAUDE_KEEPALIVE_CONFIG
from services.claude_keepalive_daemon import (
    ClaudeTickOptions,
    resolve_claude_keepalive_cfg,
    run_claude_keepalive_tick,
)

DEFAULT_KEEPALIVE_SHADOW_LOG = resolve_plugin_root() / "telemetry" / "keepalive_shadow.jsonl"
_DISABLED_SLEEP_SECONDS = 60
_MAX_SHADOW_LOG_BYTES = 262_144
_MAX_SEEN_SHADOW_KEYS = 2_048
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

FetchStateFn = Callable[[str], Tuple[Optional[str], bool, Optional[str]]]
SendMessageFn = Callable[[str, str], Tuple[bool, Optional[str]]]


def _resolve_keepalive_cfg(cfg: Mapping[str, Any] | None, config_path: Path | None = None) -> dict[str, Any]:
    runtime = cfg if cfg is not None else load_runtime_config(config_path)
    raw_ka = runtime.get("keepalive") if isinstance(runtime, Mapping) else None
    raw_ag = raw_ka.get("antigravity") if isinstance(raw_ka, Mapping) else None
    merged = dict(DEFAULT_KEEPALIVE_CONFIG)
    if isinstance(raw_ag, Mapping):
        merged.update(raw_ag)
    return merged


def _parse_loopback_ls_addr(addr: str) -> str | None:
    """Validate `host:port` is strictly loopback without scheme, userinfo, path, or query."""
    if not addr or any(ch in addr for ch in "/\\?#@ \t\r\n"):
        return None
    try:
        parsed = urllib.parse.urlsplit(f"//{addr}")
        port = parsed.port
    except ValueError:
        return None
    host = parsed.hostname
    if not host or host.lower() not in _LOOPBACK_HOSTS or port is None or not (1 <= port <= 65535):
        return None
    if parsed.username is not None or parsed.password is not None or parsed.path or parsed.query or parsed.fragment:
        return None
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def fetch_conversation_state(
    conversation_id: str,
    *,
    env: Mapping[str, str] | None = None,
    timeout: float = 3.0,
) -> tuple[str | None, bool, str | None]:
    """Query loopback `ConversationService/GetConversation` without proxy."""
    if not is_valid_conversation_id(conversation_id):
        return None, False, "invalid_conversation_id"
    eff_env = env if env is not None else os.environ
    addr = str(eff_env.get("ANTIGRAVITY_LS_ADDRESS") or "").strip()
    csrf = str(eff_env.get("ANTIGRAVITY_CSRF_TOKEN") or "").strip()
    if not addr or not csrf:
        return None, False, "missing_ls_env"
    clean_addr = _parse_loopback_ls_addr(addr)
    if clean_addr is None:
        return None, False, "invalid_ls_addr"
    url = f"http://{clean_addr}/product.v1.ConversationService/GetConversation"
    body = json.dumps({"conversationId": conversation_id}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Connect-Protocol-Version": "1",
            "x-antigravity-csrf-token": csrf,
        },
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return "NOT_FOUND", True, None
        return None, False, f"http_{exc.code}"
    except (OSError, TimeoutError, urllib.error.URLError) as exc:
        return None, False, f"network_error:{type(exc).__name__}"
    try:
        payload = json.loads(raw)
    except ValueError:
        return None, False, "invalid_json"
    if not isinstance(payload, dict):
        return None, False, "invalid_payload"
    state_obj = payload.get("state")
    ann_obj = payload.get("annotations")
    run_state = str(state_obj.get("runState") or "") if isinstance(state_obj, Mapping) else ""
    archived = bool(ann_obj.get("archived", False)) if isinstance(ann_obj, Mapping) else False
    return run_state, archived, None


def send_keepalive_message(
    conversation_id: str,
    prompt: str,
    *,
    timeout: float = 10.0,
) -> tuple[bool, str | None]:
    """Send a same-model user ping via `agentapi send-message --as-user` (never passes `--model`)."""
    if not is_valid_conversation_id(conversation_id):
        return False, "invalid_conversation_id"
    cmd = ["agentapi", "send-message", "--as-user", conversation_id, prompt]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except FileNotFoundError:
        return False, "agentapi_not_found"
    except subprocess.TimeoutExpired:
        return False, "agentapi_timeout"
    except OSError as exc:
        return False, f"agentapi_os_error:{type(exc).__name__}"
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or f"exit_{proc.returncode}").strip()
        return False, detail[:240]
    return True, None


def _append_shadow_event(shadow_path: Path, event: Mapping[str, Any]) -> None:
    try:
        shadow_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            if shadow_path.stat().st_size >= _MAX_SHADOW_LOG_BYTES:
                os.replace(shadow_path, shadow_path.with_name(shadow_path.name + ".1"))
        except FileNotFoundError:
            pass
        fd = os.open(str(shadow_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.chmod(shadow_path, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(dict(event)) + "\n")
    except OSError as exc:
        warn(f"keepalive shadow log write failed: {type(exc).__name__}: {exc}")


def _inc_skip(skipped: dict[str, int], reason: str) -> None:
    skipped[reason] = skipped.get(reason, 0) + 1


@dataclass(frozen=True)
class TickOptions:
    """Parameters controlling one `run_keepalive_tick` evaluation cycle."""

    registry_path: Path | None = None
    shadow_path: Path | None = None
    cfg: Mapping[str, Any] | None = None
    config_path: Path | None = None
    now: float | None = None
    env: Mapping[str, str] | None = None
    fetch_fn: FetchStateFn | None = None
    send_fn: SendMessageFn | None = None
    seen_shadow: set[tuple[str, float]] | None = None


@dataclass(frozen=True)
class _ReserveRequest:
    reg_path: Path
    cid: str
    ka_cfg: Mapping[str, Any]
    now_fn: Callable[[], float]
    run_state: str
    archived: bool
    sender: SendMessageFn
    skipped: dict[str, int]


def _reserve_and_send(req: _ReserveRequest) -> str:
    reserved: dict[str, Any] = {}

    def _reserve(reg: dict[str, Any]) -> bool:
        row = reg["conversations"].get(req.cid)
        if not isinstance(row, dict):
            reserved["skip"] = "missing"
            return False
        reserve_now = req.now_fn()
        ok, reason = evaluate_ping_eligibility(row, cfg=req.ka_cfg, now=reserve_now, run_state=req.run_state, archived=req.archived)
        if not ok:
            reserved["skip"] = reason
            return False
        reserved["nonce"] = uuid.uuid4().hex[:8]
        reserved["seq"] = max(0, coerce_int(row.get("pings_sent"), 0)) + 1
        reserved["user_ts"] = coerce_float(row.get("last_real_user_ts"), 0.0)
        row["cooldown_until_ts"] = reserve_now + KEEPALIVE_INFLIGHT_RESERVE_SECONDS
        row["last_ping_nonce"] = reserved["nonce"]
        return True

    update_registry_locked(req.reg_path, _reserve)
    if "skip" in reserved:
        _inc_skip(req.skipped, str(reserved["skip"]))
        return "skipped"

    nonce = str(reserved["nonce"])
    prompt = HEARTBEAT_PROMPT_TEMPLATE.format(
        nonce=nonce,
        seq=int(reserved["seq"]),
        max_pings=coerce_int(req.ka_cfg.get("max_pings"), DEFAULT_KEEPALIVE_CONFIG["max_pings"]),
    )
    ok, err = req.sender(req.cid, prompt)
    if not ok:
        warn(f"keepalive send failed for {req.cid}: {err}")
    finish_now = req.now_fn()

    def _finalize(reg: dict[str, Any]) -> bool:
        row = reg["conversations"].get(req.cid)
        if not isinstance(row, dict):
            return False
        # Preserve a real user reset that raced while `agentapi` was in flight.
        if coerce_float(row.get("last_real_user_ts"), 0.0) > float(reserved["user_ts"]):
            return False
        if row.get("last_ping_nonce") != nonce:
            return False
        reg["conversations"][req.cid] = record_ping_attempt(row, PingOutcome(nonce=nonce, ok=ok, now=finish_now, error=err))
        return True

    update_registry_locked(req.reg_path, _finalize)
    return "sent" if ok else "failed"


def run_keepalive_tick(options: TickOptions | None = None) -> dict[str, Any]:
    """Execute one keep-alive evaluation tick without holding file locks during I/O."""
    opts = options if options is not None else TickOptions()
    runtime = opts.cfg if opts.cfg is not None else load_runtime_config(opts.config_path)
    if isinstance(runtime, Mapping) and runtime.get("keepalive_config_error"):
        warn(f"{runtime['keepalive_config_error']}; keepalive forced off")
    ka_cfg = _resolve_keepalive_cfg(runtime, opts.config_path)
    mode = str(ka_cfg.get("mode") or "off")
    if mode == "off":
        return {"mode": "off", "checked": 0, "sent": 0, "shadow": 0, "failed": 0, "skipped": {}}

    if opts.now is None:
        now_fn: Callable[[], float] = time.time
    else:
        fixed_now = float(opts.now)

        def now_fn() -> float:
            return fixed_now
    eff_now = now_fn()
    reg_path = opts.registry_path if opts.registry_path is not None else DEFAULT_KEEPALIVE_REGISTRY_PATH
    sh_path = opts.shadow_path if opts.shadow_path is not None else DEFAULT_KEEPALIVE_SHADOW_LOG
    eff_env = opts.env if opts.env is not None else os.environ
    fetcher: FetchStateFn = opts.fetch_fn if opts.fetch_fn is not None else (lambda cid: fetch_conversation_state(cid, env=eff_env))
    sender: SendMessageFn = opts.send_fn if opts.send_fn is not None else (lambda cid, prompt: send_keepalive_message(cid, prompt))
    seen_shadow = opts.seen_shadow

    skipped: dict[str, int] = {}
    sent = shadow = failed = 0
    if not reg_path.is_file():
        return {"mode": mode, "checked": 0, "sent": 0, "shadow": 0, "failed": 0, "skipped": skipped}

    snapshot = update_registry_locked(reg_path, lambda reg: prune_stale_entries(reg, now=eff_now) > 0)
    candidates = dict(snapshot.get("conversations") or {})
    if candidates and opts.fetch_fn is None:
        raw_addr = str(eff_env.get("ANTIGRAVITY_LS_ADDRESS") or "").strip()
        raw_csrf = str(eff_env.get("ANTIGRAVITY_CSRF_TOKEN") or "").strip()
        if not raw_addr or not raw_csrf or _parse_loopback_ls_addr(raw_addr) is None:
            err_key = "missing_ls_env" if (not raw_addr or not raw_csrf) else "invalid_ls_addr"
            warn(f"keepalive tick skipped: {err_key}")
            skipped[err_key] = len(candidates)
            return {"mode": mode, "checked": len(candidates), "sent": 0, "shadow": 0, "failed": 0, "skipped": skipped}

    if seen_shadow is not None and len(seen_shadow) > _MAX_SEEN_SHADOW_KEYS:
        seen_shadow.clear()

    for cid, row in candidates.items():
        try:
            cand_now = now_fn()
            pre_ok, pre_reason = evaluate_ping_eligibility(
                row, cfg=ka_cfg, now=cand_now, run_state="RUN_STATE_IDLE", archived=bool(row.get("archived", False))
            )
            if not pre_ok:
                _inc_skip(skipped, pre_reason)
                continue

            run_state, archived, fetch_err = fetcher(cid)
            if fetch_err is not None or run_state is None:
                warn(f"keepalive GetConversation skipped for {cid}: {fetch_err or 'empty_state'}")
                _inc_skip(skipped, "fetch_error")
                continue
            if archived:
                def _mark_archived(reg: dict[str, Any], target_cid: str = cid) -> bool:
                    target = reg["conversations"].get(target_cid)
                    if isinstance(target, dict) and not target.get("archived"):
                        target["archived"] = True
                        return True
                    return False

                update_registry_locked(reg_path, _mark_archived)
                _inc_skip(skipped, "archived")
                continue

            eval_now = now_fn()
            ok, reason = evaluate_ping_eligibility(row, cfg=ka_cfg, now=eval_now, run_state=run_state, archived=False)
            if not ok:
                _inc_skip(skipped, reason)
                continue
            if mode == "shadow":
                anchor_ts = max(coerce_float(row.get("last_call_ts"), 0.0), coerce_float(row.get("last_ping_ts"), 0.0))
                sh_key = (cid, anchor_ts)
                if seen_shadow is not None and sh_key in seen_shadow:
                    _inc_skip(skipped, "shadow_dedup")
                    continue
                if seen_shadow is not None:
                    seen_shadow.add(sh_key)
                _append_shadow_event(
                    sh_path,
                    {
                        "ts": eval_now,
                        "conversation_id": cid,
                        "reason": reason,
                        "pings_sent": coerce_int(row.get("pings_sent"), 0),
                        "context_tokens": coerce_int(row.get("context_tokens"), 0),
                        "model": str(row.get("model") or ""),
                    },
                )
                shadow += 1
                continue

            outcome = _reserve_and_send(
                _ReserveRequest(
                    reg_path=reg_path,
                    cid=cid,
                    ka_cfg=ka_cfg,
                    now_fn=now_fn,
                    run_state=run_state,
                    archived=False,
                    sender=sender,
                    skipped=skipped,
                )
            )
            if outcome == "sent":
                sent += 1
            elif outcome == "failed":
                failed += 1
        except Exception as exc:  # noqa: BLE001 -- isolate candidate errors within tick
            warn(f"keepalive candidate error for {cid}: {type(exc).__name__}: {exc}")
            failed += 1

    return {"mode": mode, "checked": len(candidates), "sent": sent, "shadow": shadow, "failed": failed, "skipped": skipped}


class _ClaudeLoopRunner:
    """Runs Claude keep-alive ticks on a non-overlapping daemon thread."""

    def __init__(
        self,
        *,
        claude_options: ClaudeTickOptions | None,
        config_path: Path | None,
        seen_shadow: set[tuple[str, float]],
    ) -> None:
        self._base = claude_options if claude_options is not None else ClaudeTickOptions()
        self._config_path = config_path
        self._seen_shadow = seen_shadow
        self._lock = threading.Lock()
        self._next_mono = 0.0
        self._thread: threading.Thread | None = None

    def _run_job(self, cl_cfg_snap: dict[str, Any], cl_err_snap: Any, cl_poll_s: float) -> None:
        job_cfg: dict[str, Any] = {"keepalive": {"claude": cl_cfg_snap}}
        if cl_err_snap:
            job_cfg["claude_keepalive_config_error"] = cl_err_snap
        try:
            run_claude_keepalive_tick(
                ClaudeTickOptions(
                    projects_dir=self._base.projects_dir,
                    registry_path=self._base.registry_path,
                    shadow_path=self._base.shadow_path,
                    cfg=job_cfg,
                    config_path=self._config_path,
                    seen_shadow=self._seen_shadow,
                )
            )
        except Exception as exc:  # noqa: BLE001 -- sidecar loop must survive transient errors
            warn(f"claude keepalive tick error: {type(exc).__name__}: {exc}")
        finally:
            with self._lock:
                self._next_mono = time.monotonic() + cl_poll_s

    def reset(self) -> None:
        with self._lock:
            self._next_mono = 0.0

    def maybe_start(self, mono: float, cl_cfg: Mapping[str, Any], cl_err: Any) -> None:
        cl_poll = float(
            max(15, coerce_int(cl_cfg.get("poll_seconds"), DEFAULT_CLAUDE_KEEPALIVE_CONFIG["poll_seconds"]))
        )
        with self._lock:
            alive = self._thread is not None and self._thread.is_alive()
            if alive or mono < self._next_mono:
                return
            self._next_mono = mono + cl_poll
            thread = threading.Thread(
                target=self._run_job,
                args=(dict(cl_cfg), cl_err, cl_poll),
                name="cg-claude-keepalive",
                daemon=True,
            )
            self._thread = thread
            thread.start()

    def remaining_wait(self) -> float:
        with self._lock:
            alive = self._thread is not None and self._thread.is_alive()
            # Sample inside the lock so _run_job cannot move _next_mono past now_mono.
            rem = self._next_mono - time.monotonic()
        return max(1.0, rem) if alive else max(0.0, rem)

    def join(self, timeout: float = 1.0) -> None:
        with self._lock:
            thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)


def _run_antigravity_poll(
    *,
    registry_path: Path | None,
    shadow_path: Path | None,
    ag_cfg: Mapping[str, Any],
    config_path: Path | None,
    seen_shadow: set[tuple[str, float]],
) -> float:
    try:
        run_keepalive_tick(
            TickOptions(
                registry_path=registry_path,
                shadow_path=shadow_path,
                cfg={"keepalive": {"antigravity": ag_cfg}},
                config_path=config_path,
                seen_shadow=seen_shadow,
            )
        )
    except Exception as exc:  # noqa: BLE001 -- sidecar loop must survive transient errors
        warn(f"keepalive tick error: {type(exc).__name__}: {exc}")
    ag_poll = float(max(5, coerce_int(ag_cfg.get("poll_seconds"), DEFAULT_KEEPALIVE_CONFIG["poll_seconds"])))
    return time.monotonic() + ag_poll


def run_daemon_loop(
    *,
    stop_event: threading.Event | None = None,
    registry_path: Path | None = None,
    shadow_path: Path | None = None,
    config_path: Path | None = None,
    claude_options: ClaudeTickOptions | None = None,
) -> int:
    """Run continuously; sleeps 60s without I/O when both harnesses are disabled."""
    stopper = stop_event if stop_event is not None else threading.Event()
    seen_shadow: set[tuple[str, float]] = set()
    claude_runner = _ClaudeLoopRunner(
        claude_options=claude_options,
        config_path=config_path,
        seen_shadow=set(),
    )
    next_ag = 0.0
    try:
        while not stopper.is_set():
            runtime = load_runtime_config(config_path)
            ag_cfg = _resolve_keepalive_cfg(runtime, config_path)
            cl_cfg = resolve_claude_keepalive_cfg(runtime, config_path)
            cl_err = runtime.get("claude_keepalive_config_error") if isinstance(runtime, Mapping) else None
            ag_mode = str(ag_cfg.get("mode") or "off")
            cl_mode = str(cl_cfg.get("mode") or "off")
            if ag_mode == "off" and cl_mode == "off":
                next_ag = 0.0
                claude_runner.reset()
                if cl_err:
                    warn(f"{cl_err}; claude keepalive forced off")
                stopper.wait(_DISABLED_SLEEP_SECONDS)
                continue
            mono = time.monotonic()
            if cl_mode != "off":
                claude_runner.maybe_start(mono, cl_cfg, cl_err)
            else:
                claude_runner.reset()
            if ag_mode != "off" and mono >= next_ag:
                next_ag = _run_antigravity_poll(
                    registry_path=registry_path,
                    shadow_path=shadow_path,
                    ag_cfg=ag_cfg,
                    config_path=config_path,
                    seen_shadow=seen_shadow,
                )
            elif ag_mode == "off":
                next_ag = 0.0
            now_mono = time.monotonic()
            waits: list[float] = []
            if ag_mode != "off":
                waits.append(max(0.0, next_ag - now_mono))
            if cl_mode != "off":
                waits.append(claude_runner.remaining_wait())
            stopper.wait(min(waits) if waits else _DISABLED_SLEEP_SECONDS)
    finally:
        claude_runner.join(timeout=1.0)
    return 0
