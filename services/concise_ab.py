"""Concise-rules A/B: one row per Claude Code main transcript that ran our SessionStart hook.

A row starts at the `hook_success` attachment of `pre_invocation.py --event SessionStart` and records
whether the rules were injected (`hook_additional_context`) or already present in an instruction file
(`instructions`). Each new main-thread model call adds its output tokens, list-price cost and the
user prompts typed since the previous call, so the report can compare the arms per call. Rows are
keyed by transcript path; a rewound file pops its row and refolds it from the start.
"""

from __future__ import annotations

from datetime import date
import math
import statistics
from typing import Any, Iterable

from core.concise_rules import INTERACTIVE_ENTRYPOINTS, RULES_SENTINEL, arm_for
from hooks.model_identity import UNKNOWN_MODEL
from services.cache_gaps import Call
from services.tariffs import compute_turn_tariff_cost_usd
from services.transcript_parsers import nonneg_int, parse_utc_day

SECTION = "concise_ab"
RETENTION_DAYS = 90
CHECKPOINT_SESSIONS = 338
MIN_MODEL_SESSIONS = 10
MIN_MAIN_CALLS = 3
PROMPT_GUARD = 0.10
ARMS = ("rules", "control")
METRICS = ("output_per_call", "output_per_prompt", "cost_per_prompt", "prompts_per_session")
EXCLUSIONS = ("entrypoint", "file_block", "few_calls", "outside_window")
TEXT_FIELDS = ("session", "start", "day", "entrypoint")
FLAG_FIELDS = ("injected", "file_block")
COUNT_FIELDS = ("main_calls", "prompts", "pending", "output")
COST_FIELDS = ("cost", "out_cost")
SHELL_PREFIXES = ("<bash-", "<local-command-")
NOTICE_PREFIXES = ("<task-notification", "<system-reminder")


def _nonneg_float(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return 0.0
    return max(0.0, float(value))


def _clean_row(row: dict[str, Any]) -> dict[str, Any]:
    models = row.get("models")
    return {
        **{name: row[name] if isinstance(row.get(name), str) else "" for name in TEXT_FIELDS},
        **{name: row.get(name) is True for name in FLAG_FIELDS},
        **{name: nonneg_int(row.get(name)) for name in COUNT_FIELDS},
        **{name: _nonneg_float(row.get(name)) for name in COST_FIELDS},
        "models": {str(k): nonneg_int(v) for k, v in models.items()} if isinstance(models, dict) else {},
    }


def normalise(raw: Any) -> dict[str, dict[str, Any]]:
    """Valid rows of a stored section; rows more than RETENTION_DAYS before the newest row's day are dropped."""
    if not isinstance(raw, dict):
        return {}
    rows = {
        str(key): _clean_row(row)
        for key, row in raw.items()
        if isinstance(row, dict) and isinstance(row.get("session"), str) and parse_utc_day(row.get("day"))
    }
    ordinals = {key: date.fromisoformat(parse_utc_day(row["day"])).toordinal() for key, row in rows.items()}
    newest = max(ordinals.values(), default=0)
    return {key: row for key, row in rows.items() if newest - ordinals[key] <= RETENTION_DAYS}


def _is_our_hook(body: dict[str, Any]) -> bool:
    command = body.get("command")
    return (
        body.get("type") == "hook_success"
        and body.get("hookEvent") == "SessionStart"
        and isinstance(command, str)
        and "pre_invocation.py" in command
        and "--event SessionStart" in command
    )


def _has_sentinel(content: Any) -> bool:
    parts = content if isinstance(content, list) else [content]
    return any(isinstance(part, str) and RULES_SENTINEL in part for part in parts)


def _note_attachment(state: dict[str, Any], key: str, record: dict[str, Any], body: dict[str, Any]) -> None:
    rows = state.setdefault("concise_ab", {})
    row = rows.get(key)
    session, start = record.get("sessionId"), record.get("timestamp")
    if row is None and _is_our_hook(body) and isinstance(session, str) and parse_utc_day(start):
        entrypoint = record.get("entrypoint")
        rows[key] = _clean_row({
            "session": session, "start": start, "day": parse_utc_day(start),
            "entrypoint": entrypoint if isinstance(entrypoint, str) else "",
        })
        return
    if not isinstance(row, dict):
        return
    kind = body.get("type")
    if kind == "hook_additional_context" and body.get("hookEvent") == "SessionStart":
        row["injected"] = row.get("injected") is True or _has_sentinel(body.get("content"))
    files = body.get("files")
    if kind == "instructions" and isinstance(files, list):
        if any(isinstance(f, dict) and _has_sentinel(f.get("content")) for f in files):
            row["file_block"] = True


def note_record(state: dict[str, Any], key: str, record: dict[str, Any], main_thread: bool) -> None:
    """Start the transcript's row at our SessionStart hook; then note injection, file block and prompts."""
    if not main_thread or record.get("isSidechain") is True:
        return
    body = record.get("attachment")
    if record.get("type") == "attachment" and isinstance(body, dict):
        _note_attachment(state, key, record, body)
        return
    row = state.get("concise_ab", {}).get(key)
    if isinstance(row, dict) and _is_prompt(record):
        row["pending"] = nonneg_int(row.get("pending")) + 1


def _is_prompt(record: dict[str, Any]) -> bool:
    """A prompt the person typed: not meta, a compact summary, a task notification, shell input or a reminder."""
    message, origin = record.get("message"), record.get("origin")
    content = message.get("content") if isinstance(message, dict) else None
    kind = origin.get("kind") if isinstance(origin, dict) else None
    machine = SHELL_PREFIXES if kind == "human" else SHELL_PREFIXES + NOTICE_PREFIXES
    return (
        record.get("type") == "user"
        and record.get("isMeta") is not True
        and record.get("isCompactSummary") is not True
        and kind in (None, "human")
        and isinstance(content, str)
        and not content.lstrip().startswith(machine)
    )


def fold_call(state: dict[str, Any], key: str, call: Call) -> None:
    """Add a counted main-thread call to the row; every main call with a known model ends the pending prompts."""
    row = state.get("concise_ab", {}).get(key)
    event = call.event
    if not isinstance(row, dict) or not call.main_thread or event.is_sidechain:
        return
    if event.total_only or event.model == UNKNOWN_MODEL:
        return
    if call.counted:
        cost = compute_turn_tariff_cost_usd(
            event.model, input_tokens=event.input, cache_write_tokens=event.cache_write,
            cache_read_tokens=event.cache_read, output_tokens=event.output,
        )
        out_cost = compute_turn_tariff_cost_usd(event.model, output_tokens=event.output)
        row["main_calls"] = nonneg_int(row.get("main_calls")) + 1
        row["output"] = nonneg_int(row.get("output")) + event.output
        row["cost"] = _nonneg_float(row.get("cost")) + (cost or 0.0)
        row["out_cost"] = _nonneg_float(row.get("out_cost")) + (out_cost or 0.0)
        models = row.setdefault("models", {})
        models[event.model] = nonneg_int(models.get(event.model)) + 1
        row["prompts"] = nonneg_int(row.get("prompts")) + nonneg_int(row.get("pending"))
    row["pending"] = 0


def rollback(state: dict[str, Any], key: str) -> None:
    """Drop the transcript's row before its file is refolded from the start."""
    rows = state.get("concise_ab")
    if isinstance(rows, dict):
        rows.pop(key, None)


def noise_threshold(cv: float, n: int) -> float:
    """Relative median difference that noise alone exceeds 5% of the time (two-sided) at n sessions per arm."""
    return math.sqrt(7.7 * cv**2 / n)


def min_detectable_effect(cv: float, n: int) -> float:
    """Relative median difference detected with 80% power at n sessions per arm."""
    return math.sqrt(15.7 * cv**2 / n)


def _prompts_guard(prompts_cv: float, n_min: int) -> float:
    return max(PROMPT_GUARD, noise_threshold(prompts_cv, n_min))


def decide(
    n_min: int, output_diff: float | None, prompts_diff: float | None, cv: float, prompts_cv: float
) -> tuple[str | None, str]:
    """`keep`, `drop` or no verdict before the checkpoint; output per main call decides, prompts guard.

    The guard trips above +10% prompts/session or above the noise threshold of prompts/session, if higher.
    """
    if n_min < CHECKPOINT_SESSIONS:
        return None, f"checkpoint not reached ({n_min}/{CHECKPOINT_SESSIONS})"
    if output_diff is None or prompts_diff is None:
        return None, "no baseline"
    guard = _prompts_guard(prompts_cv, n_min)
    if prompts_diff > guard:
        return "drop", f"prompts/session {prompts_diff:+.1%}, above the {guard:+.1%} guard"
    threshold = noise_threshold(cv, n_min)
    if output_diff < -threshold:
        return "keep", f"output/call {output_diff:+.1%}, beyond the noise threshold -{threshold:.1%}"
    return "drop", f"output/call {output_diff:+.1%}, not beyond the noise threshold -{threshold:.1%}"


def _merged(rows: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    sessions: dict[str, dict[str, Any]] = {}
    for row in sorted(rows.values(), key=lambda r: r["start"]):
        acc = sessions.setdefault(row["session"], {**row, "models": {}, **dict.fromkeys(COUNT_FIELDS, 0),
                                                   **dict.fromkeys(COST_FIELDS, 0.0)})
        for name in (*COUNT_FIELDS, *COST_FIELDS):
            acc[name] += row[name]
        for name in FLAG_FIELDS:
            acc[name] = acc[name] or row[name]
        for model, calls in row["models"].items():
            acc["models"][model] = acc["models"].get(model, 0) + calls
    return list(sessions.values())


def _exclusion(session: dict[str, Any], window: list[str]) -> str | None:
    checks = (
        session["entrypoint"] not in INTERACTIVE_ENTRYPOINTS,
        session["file_block"],
        session["main_calls"] < MIN_MAIN_CALLS,
        not window[0] <= session["start"] <= window[1],
    )
    return next((reason for reason, failed in zip(EXCLUSIONS, checks) if failed), None)


def _metrics(session: dict[str, Any]) -> dict[str, Any]:
    prompts, models = session["prompts"], session["models"]
    return {
        "model": min(models.items(), key=lambda kv: (-kv[1], kv[0]))[0] if models else UNKNOWN_MODEL,
        "output_per_call": session["output"] / session["main_calls"],
        "output_per_prompt": session["output"] / prompts if prompts else None,
        "cost_per_prompt": session["cost"] / prompts if prompts else None,
        "prompts": prompts,
        "out_share": session["out_cost"] / session["cost"] if session["cost"] > 0 else None,
    }


def _median(values: Iterable[float | None]) -> float | None:
    present = [v for v in values if v is not None]
    return float(statistics.median(present)) if present else None


def _arm(metrics: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "sessions": len(metrics),
        **{name: _median(m[name] for m in metrics) for name in METRICS[:3]},
        "prompts_per_session": statistics.fmean(m["prompts"] for m in metrics) if metrics else None,
    }


def _rel(rules: float | None, control: float | None) -> float | None:
    return None if rules is None or not control else rules / control - 1


def _cv(values: list[float]) -> float:
    mean = statistics.fmean(values) if len(values) >= 2 else 0.0
    return statistics.pstdev(values) / mean if mean else 0.0


def _model_rows(metrics: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    out = []
    for model in sorted({m["model"] for arm in ARMS for m in metrics[arm]}):
        per_arm = {arm: [m for m in metrics[arm] if m["model"] == model] for arm in ARMS}
        if all(len(per_arm[arm]) >= MIN_MODEL_SESSIONS for arm in ARMS):
            out.append({"model": model, **{arm: _arm(per_arm[arm]) for arm in ARMS}})
    return out


def summary(state: dict[str, Any]) -> dict[str, Any]:
    """Arms, exclusions, medians, MDE and verdict; `{}` until a session got the injected rules."""
    sessions = _merged(normalise(state.get("concise_ab")))
    starts = [s["start"] for s in sessions if s["injected"]]
    if not starts:
        return {}
    window = [min(starts), max(starts)]
    buckets: dict[str, list[dict[str, Any]]] = {"rules": [], "control": [], "missed": []}
    excluded = dict.fromkeys(EXCLUSIONS, 0)
    for s in sessions:
        reason = _exclusion(s, window)
        if reason is not None:
            excluded[reason] += 1
            continue
        arm = "rules" if s["injected"] else "control" if arm_for(s["session"]) == "control" else "missed"
        buckets[arm].append(s)
    metrics = {arm: [_metrics(s) for s in buckets[arm]] for arm in ARMS}
    pooled = {arm: _arm(metrics[arm]) for arm in ARMS}
    diff = {name: _rel(pooled["rules"][name], pooled["control"][name]) for name in METRICS}
    cv = _cv([m["output_per_call"] for arm in ARMS for m in metrics[arm]])
    prompts_cv = _cv([float(m["prompts"]) for arm in ARMS for m in metrics[arm]])
    n_min = min(len(metrics["rules"]), len(metrics["control"]))
    share = _median(m["out_share"] for arm in ARMS for m in metrics[arm])
    out_diff = diff["output_per_call"]
    verdict, reason = decide(n_min, out_diff, diff["prompts_per_session"], cv, prompts_cv)
    return {
        "checkpoint": CHECKPOINT_SESSIONS, "window": window,
        "sessions": {arm: len(rows) for arm, rows in buckets.items()}, "excluded": excluded,
        "pooled": pooled, "models": _model_rows(metrics), "diff": diff, "cv": cv,
        "mde": min_detectable_effect(cv, n_min) if n_min else None,
        "threshold": noise_threshold(cv, n_min) if n_min else None,
        "prompts_guard": _prompts_guard(prompts_cv, n_min) if n_min else None,
        "est_cost_effect": out_diff * share if out_diff is not None and share is not None else None,
        "verdict": verdict, "reason": reason,
    }


def _fmt(value: float | None, spec: str, prefix: str = "") -> str:
    return "n/a" if value is None else f"{prefix}{value:{spec}}"


def _arm_line(label: str, arm: str, figures: dict[str, Any]) -> str:
    return (
        f"| {label} | {arm} | {figures['sessions']:,} | {_fmt(figures['output_per_call'], ',.0f')} | "
        f"{_fmt(figures['output_per_prompt'], ',.0f')} | {_fmt(figures['cost_per_prompt'], '.4f', '$')} | "
        f"{_fmt(figures['prompts_per_session'], '.1f')} |"
    )


def render_lines(state: dict[str, Any]) -> list[str]:
    """Markdown lines for `--usage`; empty until a session got the injected rules. The first line is blank."""
    s = summary(state)
    if not s:
        return []
    d, n, ex, mde, t = s["diff"], s["sessions"], s["excluded"], s["mde"], s["threshold"]
    noise = d["output_per_call"] is not None and t is not None and abs(d["output_per_call"]) < t
    verdict = f"**{s['verdict']}** ({s['reason']})" if s["verdict"] else f"none yet, {s['reason']}"
    return [
        "",
        f"### Concise rules A/B (since `{parse_utc_day(s['window'][0])}`)",
        "",
        "| Model | Arm | Sessions | Median output/call | Median output/prompt | Median cost/prompt | Prompts/session |",
        "|---|---|---:|---:|---:|---:|---:|",
        *[_arm_line("all", arm, s["pooled"][arm]) for arm in ARMS],
        *[_arm_line(f"`{m['model']}`", arm, m[arm]) for m in s["models"] for arm in ARMS],
        "",
        f"Sessions: rules {n['rules']:,}, control {n['control']:,}, missed {n['missed']:,}; excluded: "
        f"entrypoint {ex['entrypoint']:,}, file block {ex['file_block']:,}, under {MIN_MAIN_CALLS} calls "
        f"{ex['few_calls']:,}, outside window {ex['outside_window']:,}.",
        f"Rules vs control: output/call {_fmt(d['output_per_call'], '+.1%')}, output/prompt "
        f"{_fmt(d['output_per_prompt'], '+.1%')}, prompts/session {_fmt(d['prompts_per_session'], '+.1%')}.",
        f"MDE at {min(n['rules'], n['control']):,} sessions per arm: {_fmt(mde, '.1%')}, noise threshold "
        f"{_fmt(t, '.1%')}, prompts/session guard {_fmt(s['prompts_guard'], '+.1%')}"
        + ("; the difference is not yet distinguishable from noise." if noise else "."),
        f"Estimated cost effect: {_fmt(s['est_cost_effect'], '+.1%')} (output/call change × output share of cost); "
        f"measured cost/prompt {_fmt(d['cost_per_prompt'], '+.1%')} is descriptive, not decisive.",
        f"Verdict: {verdict}.",
    ]
