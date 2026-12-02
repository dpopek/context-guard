"""Live pilot readiness checks, verified evidence-gate persistence, and CLI bundle helpers."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import shutil
import stat
import sys
from typing import Any, Mapping

from core.contracts import resolve_read_confirm_policy
from core.platform_io import (
    atomic_write_bytes, check_unsafe_link, read_plugin_version, resolve_plugin_root,
)
from evidence.ledger import DEFAULT_EVENT_LEDGER_FILENAME
from evidence.metrics import is_verified_live_campaign_artifact
from hooks import config as hooks_config
from hooks.drift_probe import inspect_native_security_drift
from policies.api import EVIDENCE_SCHEMA_VERSION, SUPPORTED_HARNESS_IDS
from policies.governor import (
    evaluate_governor, resolve_evidence_gate_path, resolve_governor_state_path,
)
from services.harness_status import verify_harness_hooks
from spool.receipts import parse_spool_config_map, read_spool_config, receipts_path_for
from spool.store import inspect_spool_health, resolve_spool_dir

if sys.platform == "win32":
    _O_FLAGS = os.O_BINARY
    _ELOOP_ERRNO = -1
else:
    _O_FLAGS = os.O_NOFOLLOW
    _ELOOP_ERRNO = errno.ELOOP
_HARNESS_CLI_BINS: dict[str, tuple[str, ...]] = {
    "claude": ("claude",),
    "cursor": ("cursor", "cursor-agent", "agent"),
    "codex": ("codex",),
    "antigravity": ("agy", "antigravity"),
}

__all__ = [
    "check_pilot_readiness",
    "default_evidence_gate_path",
    "load_runs_file_bundle",
    "render_ledger_markdown",
    "render_pilot_readiness_markdown",
    "render_plan_markdown",
    "resolve_ledger_paths",
    "save_verified_evidence_gate",
]


def _as_map(val: Any) -> Mapping[str, Any]:
    return val if isinstance(val, Mapping) else {}


def default_evidence_gate_path(state_dir: Path | str | None = None) -> Path:
    """Resolve canonical persisted `evidence_report.json` path."""
    return resolve_evidence_gate_path(state_dir)


def _is_unsafe_gate_target(path: Path) -> bool:
    if check_unsafe_link(path.parent) or check_unsafe_link(path):
        return True
    try:
        st = os.lstat(str(path))
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return (not stat.S_ISREG(st.st_mode)) or st.st_nlink > 1


def _gate_save_err(error: str, detail: str, gate_path: Path | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"ok": False, "saved": False, "error": error, "detail": detail}
    if gate_path is not None:
        out["gate_path"] = str(gate_path)
    return out


def save_verified_evidence_gate(
    report: Mapping[str, Any], target_path: Path | str | None = None
) -> dict[str, Any]:
    """Validate and atomically persist a verified live pilot or release EvidenceContractV1 gate."""
    if not isinstance(report, Mapping):
        return _gate_save_err("invalid_evidence_report", "report must be a JSON object")
    if report.get("tier") == "offline_replay":
        return _gate_save_err("offline_replay_rejected", "offline_replay artifacts cannot unlock the live evidence gate")
    if not is_verified_live_campaign_artifact(report):
        return _gate_save_err("unverified_evidence_report", "report failed verified live campaign artifact checks")

    eff_path = (
        Path(str(target_path).strip()).expanduser()
        if (target_path is not None and str(target_path).strip())
        else default_evidence_gate_path()
    )
    try:
        payload = (json.dumps(dict(report), indent=2, sort_keys=True) + "\n").encode("utf-8")
    except (TypeError, ValueError) as exc:
        return _gate_save_err("serialization_error", f"failed to serialize evidence report: {exc}", eff_path)

    if _is_unsafe_gate_target(eff_path):
        return _gate_save_err("unsafe_path", f"Refusing unsafe evidence gate path: {eff_path}", eff_path)
    try:
        eff_path.parent.mkdir(parents=True, exist_ok=True)
        if _is_unsafe_gate_target(eff_path):
            return _gate_save_err("unsafe_path", f"Refusing unsafe evidence gate path: {eff_path}", eff_path)
        atomic_write_bytes(eff_path, payload, mode=0o600)
    except OSError as exc:
        return _gate_save_err("io_error", f"failed to write evidence gate {eff_path}: {exc}", eff_path)

    env = _as_map(report.get("environment"))
    return {
        "ok": True,
        "saved": True,
        "gate_path": str(eff_path),
        "tier": str(report.get("tier") or ""),
        "campaign_id": str(report.get("campaign_id") or ""),
        "harness_id": str(env.get("harness_id") or ""),
        "context_guard_version": str(env.get("context_guard_version") or ""),
        "bytes_written": len(payload),
    }


def _read_safe_regular_json(target: Path) -> tuple[Any, str | None, str | None]:
    if check_unsafe_link(target.parent) or check_unsafe_link(target):
        try:
            os.lstat(str(target))
            return None, "unsafe", "unsafe link"
        except FileNotFoundError:
            return None, "unsafe_missing", "unsafe link"
        except OSError:
            return None, "unsafe", "unsafe link"
    try:
        l_st = os.lstat(str(target))
    except FileNotFoundError:
        return None, "missing", "missing"
    except OSError as exc:
        return None, "unsafe", str(exc)
    if not stat.S_ISREG(l_st.st_mode) or l_st.st_nlink > 1:
        return None, "unsafe", "unsafe link"
    try:
        fd = os.open(str(target), os.O_RDONLY | _O_FLAGS)
    except FileNotFoundError:
        return None, "missing", "missing"
    except OSError as exc:
        if exc.errno == _ELOOP_ERRNO:
            return None, "unsafe", str(exc)
        return None, "io_error", str(exc)
    try:
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    try:
        with fh:
            st = os.fstat(fh.fileno())
            same_file = (l_st.st_ino == 0 and st.st_ino == 0) or (st.st_dev, st.st_ino) == (l_st.st_dev, l_st.st_ino)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1 or not same_file:
                return None, "unsafe", "unsafe link"
            return json.loads(fh.read().decode("utf-8")), None, None
    except OSError as exc:
        return None, "io_error", str(exc)
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        return None, "parse_error", str(exc)


def _inspect_persisted_evidence_gate(
    gate_path: Path, clean_harness: str, *, required_by_config: bool
) -> dict[str, Any]:
    base: dict[str, Any] = {
        "path": str(gate_path), "exists": False, "valid": False, "status": "missing",
        "reason": "missing", "required_by_config": required_by_config, "unsafe_link": False,
        "tier": None, "campaign_id": None, "harness_id": None,
        "context_guard_version": None, "gate_verdict_ok": None, "artifact_verified": False,
    }
    parsed, err_kind, _err_detail = _read_safe_regular_json(gate_path)
    if err_kind == "missing":
        return base
    if err_kind in ("unsafe", "unsafe_missing"):
        return {**base, "exists": err_kind == "unsafe", "status": "unsafe_path", "reason": "unsafe_link", "unsafe_link": True}
    if err_kind == "io_error":
        return {**base, "exists": True, "status": "corrupt", "reason": "io_error"}
    if err_kind == "parse_error":
        return {**base, "exists": True, "status": "corrupt", "reason": "corrupt_json"}
    if not isinstance(parsed, Mapping):
        return {**base, "exists": True, "status": "corrupt", "reason": "invalid_root_type"}
    sv = parsed.get("schema_version")
    if not (isinstance(sv, int) and not isinstance(sv, bool) and sv == EVIDENCE_SCHEMA_VERSION):
        return {**base, "exists": True, "status": "corrupt", "reason": "unsupported_schema_version"}

    tier = str(parsed.get("tier") or "").strip() or None
    verdict = _as_map(parsed.get("gate_verdict"))
    verdict_ok = verdict.get("ok") if isinstance(verdict.get("ok"), bool) else None
    env = _as_map(parsed.get("environment"))
    rep_harness = str(env.get("harness_id") or "").strip().lower() or None
    raw_ver = env.get("context_guard_version")
    rep_ver = raw_ver.strip() if isinstance(raw_ver, str) and raw_ver.strip() else None
    campaign_id = str(parsed.get("campaign_id") or "").strip() or None
    artifact_ok = is_verified_live_campaign_artifact(parsed)
    cur_ver = str(read_plugin_version() or "").strip()

    if tier == "offline_replay":
        status, reason, valid = "offline_replay_rejected", "offline_replay_rejected", False
    elif verdict.get("ok") is not True:
        status, reason, valid = "failing_verdict", "gate_verdict_not_ok", False
    elif rep_harness != clean_harness:
        status, reason, valid = "harness_mismatch", f"harness_mismatch:{rep_harness or 'unknown'}!={clean_harness}", False
    elif raw_ver is not None and not isinstance(raw_ver, str):
        status, reason, valid = "corrupt", "invalid_context_guard_version", False
    elif rep_ver and cur_ver and cur_ver != "unavailable" and rep_ver != cur_ver:
        status, reason, valid = "version_mismatch", f"version_mismatch:{rep_ver}!={cur_ver}", False
    elif not artifact_ok:
        status, reason, valid = "unverified_artifact", "unverified_live_campaign_artifact", False
    else:
        status, reason, valid = "verified", None, True

    return {
        **base, "exists": True, "valid": valid, "status": status, "reason": reason,
        "tier": tier, "campaign_id": campaign_id, "harness_id": rep_harness,
        "context_guard_version": rep_ver, "gate_verdict_ok": verdict_ok, "artifact_verified": artifact_ok,
    }


def _inspect_hooks_state(clean_harness: str, eff_cfg: Mapping[str, Any], out_spool_mode: str) -> dict[str, Any]:
    if clean_harness == "antigravity":
        root = resolve_plugin_root()
        hooks_p = (root / "hooks.json") if (root / "hooks.json").is_file() else (root / "hooks" / "hooks.json")
        manifest_ok = (root / "plugin.json").is_file()
        ok = hooks_p.is_file() and manifest_ok
        return {
            "harness": "antigravity", "config_path": str(hooks_p), "registered": ok,
            "ok": ok, "plugin_root": str(root), "manifest_present": manifest_ok,
        }
    if clean_harness not in ("claude", "cursor", "codex"):
        return {"harness": clean_harness, "registered": False, "ok": False}

    home_dir = Path.home()
    cl_p, cu_p, cx_p = home_dir / ".claude" / "settings.json", home_dir / ".cursor" / "hooks.json", home_dir / ".codex" / "hooks.json"
    cu_mcp_p, cx_toml_p = home_dir / ".cursor" / "mcp.json", home_dir / ".codex" / "config.toml"
    details = verify_harness_hooks(
        claude_settings_path=cl_p, cursor_hooks_path=cu_p, codex_hooks_path=cx_p,
        output_spool_mode=out_spool_mode, cursor_mcp_path=cu_mcp_p,
    )
    info = dict(details.get(clean_harness) or {"registered": False, "ok": False})
    drift = inspect_native_security_drift(
        runtime_cfg=eff_cfg, claude_settings_path=cl_p, cursor_hooks_path=cu_p,
        codex_hooks_path=cx_p, codex_config_path=cx_toml_p, probe_claude=False,
    )
    info["security_drift_ok"] = bool(drift.get("ok", True))
    info["drift_codes"] = list(drift.get("drift_codes") or ())
    if clean_harness == "codex" and isinstance(drift.get("codex"), Mapping):
        info["features_hooks_enabled"] = bool(drift["codex"].get("features_hooks_enabled"))
        info["has_trust_level"] = bool(drift["codex"].get("has_trust_level"))
    return info


def check_pilot_readiness(
    harness_id: str,
    *,
    runtime_cfg: Mapping[str, Any] | None = None,
    state_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Run an offline, non-mutating pilot readiness check across CLI, hooks, spool, config, governor, and gate."""
    clean_harness = str(harness_id or "").strip().lower() or "unknown"
    if runtime_cfg is None:
        hooks_config.clear_config_cache()
        eff_cfg: dict[str, Any] = hooks_config.load_runtime_config()
    else:
        eff_cfg = dict(runtime_cfg)

    raw_opts = eff_cfg.get("optimizers")
    opts: dict[str, str] = {str(k): str(v) for k, v in raw_opts.items()} if isinstance(raw_opts, Mapping) else {}
    gov_sec: Mapping[str, Any] = g if isinstance((g := eff_cfg.get("governor")), Mapping) else {}
    ev_gate_req = bool(gov_sec.get("evidence_gate_required", False))
    out_spool_mode = str(opts.get("output_spool") or "off").strip().lower()
    cfg_path_raw = eff_cfg.get("config_path")
    cfg_exists = bool(isinstance(cfg_path_raw, str) and cfg_path_raw.strip() and Path(cfg_path_raw).is_file())
    config_info: dict[str, Any] = {
        "ok": eff_cfg.get("config_error") is None,
        "config_path": str(cfg_path_raw) if isinstance(cfg_path_raw, str) else None,
        "config_file_exists": cfg_exists,
        "config_error": eff_cfg.get("config_error"),
        "read_confirm_policy": resolve_read_confirm_policy(eff_cfg.get("read_confirm_policy"), clean_harness),
        "optimizers": opts,
        "governor_configured": bool(gov_sec),
        "evidence_gate_required": ev_gate_req,
        "require_runtime_verified": bool(gov_sec.get("require_runtime_verified", False)),
    }

    candidates = _HARNESS_CLI_BINS.get(clean_harness, ())
    bin_name: str | None = None
    bin_path: str | None = None
    for cand in candidates:
        if (found := shutil.which(cand)):
            bin_name, bin_path = cand, found
            break
    cli_info: dict[str, Any] = {
        "candidates": list(candidates), "present": bin_path is not None,
        "binary_name": bin_name, "path": bin_path,
    }

    hooks_info = _inspect_hooks_state(clean_harness, eff_cfg, out_spool_mode)
    eff_spool_dir = resolve_spool_dir(state_dir)
    spool_unsafe = bool(check_unsafe_link(eff_spool_dir))
    if runtime_cfg is not None and "spool" in eff_cfg:
        spool_iso, spool_max_bytes, spool_cfg_err = parse_spool_config_map(eff_cfg)
    else:
        spool_iso, spool_max_bytes, spool_cfg_err = read_spool_config()
    try:
        spool_health = inspect_spool_health(eff_spool_dir)
    except OSError as exc:
        spool_health = {
            "spool_dir_exists": False, "entry_count": 0, "total_bytes": 0, "expired_count": 0,
            "orphan_count": 0, "delivery_verified": 0, "reliability_failures": 0,
            "summary_line": f"unavailable ({type(exc).__name__})",
        }
    spool_ok = (not spool_unsafe) and (spool_cfg_err is None) and (int(spool_health.get("reliability_failures", 0) or 0) == 0)
    spool_info: dict[str, Any] = {
        "ok": spool_ok, "spool_dir": str(eff_spool_dir), "exists": bool(spool_health.get("spool_dir_exists")),
        "unsafe_link": spool_unsafe, "isolation": spool_iso, "max_spool_entry_bytes": spool_max_bytes,
        "config_error": spool_cfg_err, "entry_count": int(spool_health.get("entry_count", 0) or 0),
        "total_bytes": int(spool_health.get("total_bytes", 0) or 0),
        "expired_count": int(spool_health.get("expired_count", 0) or 0),
        "orphan_count": int(spool_health.get("orphan_count", 0) or 0),
        "delivery_verified": int(spool_health.get("delivery_verified", 0) or 0),
        "reliability_failures": int(spool_health.get("reliability_failures", 0) or 0),
        "summary_line": str(spool_health.get("summary_line") or ""),
    }

    gov_state_path = resolve_governor_state_path(state_dir)
    gov_contract = evaluate_governor(clean_harness, runtime_cfg=eff_cfg, state_dir=state_dir)
    tripped = sorted(opt for opt, brk in gov_contract["circuit_breakers"].items() if brk.get("tripped") or brk.get("state") == "open")
    gov_ok = (not tripped) and (not gov_contract["security_enforcement_lowered"])
    gov_info: dict[str, Any] = {
        "ok": gov_ok, "state_path": str(gov_state_path), "state_exists": gov_state_path.is_file(),
        "harness_id": gov_contract["harness_id"], "evidence_gate_passed": bool(gov_contract["evidence_gate_passed"]),
        "security_enforcement_lowered": bool(gov_contract["security_enforcement_lowered"]),
        "effective_optimizers": dict(gov_contract["effective_optimizers"]),
        "decisions": dict(gov_contract["decisions"]), "tripped_optimizers": tripped,
        "hook_config_fingerprint": gov_contract["hook_config_fingerprint"],
    }

    ev_gate_info = _inspect_persisted_evidence_gate(default_evidence_gate_path(state_dir), clean_harness, required_by_config=ev_gate_req)
    inline_rep = gov_sec.get("evidence_report") if isinstance(gov_sec.get("evidence_report"), Mapping) else None
    ev_satisfied = (not ev_gate_req) or (bool(gov_contract["evidence_gate_passed"]) if inline_rep is not None else bool(ev_gate_info["valid"]))

    hooks_ok = (
        bool(hooks_info.get("ok"))
        and bool(hooks_info.get("spool_hook_ok", True))
        and ("codex_hooks_feature_disabled" not in (hooks_info.get("drift_codes") or ()))
    )
    hooks_info["ok"] = hooks_ok

    checks = {
        "supported_harness": clean_harness in SUPPORTED_HARNESS_IDS,
        "cli_binary_present": bool(cli_info["present"]),
        "hooks_registered": hooks_ok,
        "config_valid": bool(config_info["ok"]),
        "spool_healthy": spool_ok,
        "governor_healthy": gov_ok,
        "evidence_gate_satisfied": ev_satisfied,
    }
    blocker_map = (
        ("supported_harness", f"unsupported_harness:{clean_harness}"),
        ("cli_binary_present", f"cli_binary_missing:{clean_harness}"),
        ("hooks_registered", f"hooks_not_registered:{clean_harness}"),
        ("config_valid", f"config_error:{config_info.get('config_error')}"),
        ("spool_healthy", f"spool_unhealthy:{spool_cfg_err or ('unsafe_path' if spool_unsafe else 'reliability_failures')}"),
        ("governor_healthy", f"governor_tripped:{','.join(tripped) if tripped else 'security_lowered'}"),
        ("evidence_gate_satisfied", f"evidence_gate_not_satisfied:{ev_gate_info['status']}"),
    )
    blockers = [msg for key, msg in blocker_map if not checks[key]]
    ready = all(checks.values())
    return {
        "schema_version": 1, "ok": ready, "ready": ready, "harness_id": clean_harness,
        "supported_harness": checks["supported_harness"], "offline_only": True,
        "network_executed": False, "subprocesses_spawned": 0, "checks": checks,
        "cli_binary": cli_info, "hooks": hooks_info, "config": config_info,
        "spool": spool_info, "governor": gov_info, "evidence_gate": ev_gate_info,
        "blockers": blockers,
    }


def load_runs_file_bundle(path: Path) -> tuple[list[Mapping[str, Any]], dict[str, Any], str | None]:
    """Safely load a `--runs-file` JSON list or bundle object without following unsafe links."""
    parsed, err_kind, err_detail = _read_safe_regular_json(Path(path))
    if err_kind in ("missing", "unsafe", "unsafe_missing"):
        return [], {}, "runs file does not exist or is an unsafe link"
    if err_kind is not None:
        return [], {}, f"failed to parse runs file JSON: {err_detail}"
    if isinstance(parsed, list):
        return ([], {}, "runs file list entries must be JSON objects") if any(not isinstance(item, Mapping) for item in parsed) else (parsed, {}, None)
    if isinstance(parsed, Mapping) and isinstance(parsed.get("runs"), list):
        raw_runs = parsed["runs"]
        return ([], {}, "runs file 'runs' entries must be JSON objects") if any(not isinstance(item, Mapping) for item in raw_runs) else (raw_runs, dict(parsed), None)
    return [], {}, "runs file must be a JSON array or an object with a 'runs' list"


def resolve_ledger_paths(ledger_path: Path | None, receipts_path: Path | None) -> tuple[Path, Path]:
    """Resolve `evidence_events.json` and `receipts.jsonl` paths for `--ledger-verify`."""
    receipts_p = Path(receipts_path) if receipts_path is not None else receipts_path_for()
    if ledger_path is not None:
        return Path(ledger_path), receipts_p
    if receipts_path is not None or str(os.environ.get("CONTEXT_GUARD_SPOOL_DIR") or "").strip():
        return receipts_p.parent / DEFAULT_EVENT_LEDGER_FILENAME, receipts_p
    if (env_state := str(os.environ.get("CONTEXT_GUARD_STATE_DIR") or "").strip()):
        return Path(env_state) / DEFAULT_EVENT_LEDGER_FILENAME, receipts_p
    return resolve_plugin_root() / "telemetry" / DEFAULT_EVENT_LEDGER_FILENAME, receipts_p


def render_plan_markdown(plan: Mapping[str, Any]) -> str:
    """Render an isolated campaign plan as Markdown."""
    matrix, env, budget = _as_map(plan.get("matrix")), _as_map(plan.get("environment")), _as_map(plan.get("budget_contract"))
    arms = ", ".join(f"`{a}`" for a in (plan.get("arms") or ())) or "_none_"
    return "\n".join([
        f"# Context-Guard Evaluation Plan (`{plan.get('tier', '')}`)",
        "",
        f"- Campaign ID: `{plan.get('campaign_id', '')}` | Gate role: `{plan.get('gate_role', '')}` | Statistical proof: `{bool(plan.get('statistical_proof'))}`",
        f"- Harness: `{env.get('harness_id', '')}` (`{env.get('harness_build_id', 'unavailable')}`) | Model: `{env.get('model_id', '')}` | CG: `v{env.get('context_guard_version', 'unavailable')}`",
        f"- Matrix: `{matrix.get('tasks', 0)}` tasks x `{matrix.get('arm_count', 0)}` arms ({arms}) x `{matrix.get('repeats', 0)}` repeats = `{plan.get('total_runs', 0)}` isolated runs",
        f"- Budget per run: `max_turns={budget.get('max_turns')}`, `timeout_s={budget.get('timeout_s')}`, `max_cost_usd={budget.get('max_cost_usd')}`",
        f"- Network executed: `{bool(plan.get('network_executed', False))}` | Subprocesses spawned: `{int(plan.get('subprocesses_spawned', 0) or 0)}`",
    ]) + "\n"


def render_ledger_markdown(res: Mapping[str, Any]) -> str:
    """Render durable event ledger verification summary as Markdown."""
    totals = _as_map(res.get("totals"))
    lines = [
        "# Context-Guard Durable Evidence Ledger Verification",
        "",
        (
            f"- OK: `{bool(res.get('ok'))}` | Completeness: `{res.get('completeness', 'unavailable')}` | "
            f"Events: `{int(res.get('event_count', 0) or 0)}` | Corrupt lines: `{int(res.get('corrupt_source_lines', 0) or 0)}`"
        ),
        (
            f"- Totals: `created={totals.get('created', 'unavailable')}`, "
            f"`delivery_verified={totals.get('delivery_verified', 'unavailable')}`, "
            f"`recoveries={totals.get('recoveries', 'unavailable')}`, "
            f"`reliability_failures={res.get('reliability_failures', 0)}`"
        ),
    ]
    by_group = res.get("by_group")
    if isinstance(by_group, Mapping) and by_group:
        lines.extend(["", "| Group | Created | Verified | Recoveries | Reliability Failures |", "|---|---:|---:|---:|---:|"])
        lines.extend(
            f"| `{gkey}` | {int(row.get('created', 0) or 0)} | {int(row.get('delivery_verified', 0) or 0)} | {int(row.get('recoveries', 0) or 0)} | {int(row.get('reliability_failures', 0) or 0)} |"
            for gkey, row in by_group.items()
            if isinstance(row, Mapping)
        )
    return "\n".join(lines) + "\n"


def render_pilot_readiness_markdown(report: Mapping[str, Any]) -> str:
    """Render pilot readiness diagnostics as concise Markdown."""
    cli, hooks_d, cfg_d = _as_map(report.get("cli_binary")), _as_map(report.get("hooks")), _as_map(report.get("config"))
    spool_d, gov_d, gate_d = _as_map(report.get("spool")), _as_map(report.get("governor")), _as_map(report.get("evidence_gate"))
    lines = [
        f"# Context-Guard Pilot Readiness (`{report.get('harness_id', 'unknown')}`)",
        "",
        f"- Ready: `{bool(report.get('ready'))}` | Offline only: `{bool(report.get('offline_only', True))}` | Subprocesses spawned: `{int(report.get('subprocesses_spawned', 0) or 0)}`",
        f"- CLI binary: `present={bool(cli.get('present'))}` (`{cli.get('binary_name') or 'none'}`)",
        f"- Hooks registered: `{bool(hooks_d.get('ok'))}` | Config valid: `{bool(cfg_d.get('ok'))}` (`read_confirm_policy={cfg_d.get('read_confirm_policy', 'strict')}`)",
        f"- Spool healthy: `{bool(spool_d.get('ok'))}` (`{spool_d.get('summary_line') or 'unavailable'}`)",
        f"- Governor healthy: `{bool(gov_d.get('ok'))}` (`evidence_gate_passed={bool(gov_d.get('evidence_gate_passed'))}`, `effective_optimizers={gov_d.get('effective_optimizers')}`)",
        f"- Persisted evidence gate (`{gate_d.get('path', '')}`): `status={gate_d.get('status', 'missing')}`, `valid={bool(gate_d.get('valid'))}`",
        "",
        "| Check | Passed |",
        "|---|---|",
    ]
    lines.extend(f"| `{name}` | `{bool(passed)}` |" for name, passed in _as_map(report.get("checks")).items())
    if (blockers := report.get("blockers") or ()):
        lines.extend(["", f"- Blockers: `{', '.join(str(b) for b in blockers)}`"])
    return "\n".join(lines) + "\n"
