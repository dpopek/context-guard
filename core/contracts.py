"""Typed Layer 0 immutable domain contracts, harness capability ceilings, and unwrap helpers."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
import json
import math
import os
from pathlib import Path
import re
from typing import Any, Literal, Mapping

from core.cold_cache import parse_iso_ts
from core.platform_io import atomic_write_bytes, coerce_float, coerce_int

VALID_CONFIRM_TIERS: tuple[int, ...] = (1, 2)
READ_CONFIRM_POLICIES: frozenset[str] = frozenset({"strict", "bounded"})
UNKNOWN_MODEL: str = "unknown"
MAX_MODEL_LABEL_LEN: int = 48
ANTIGRAVITY_LOSS_MIN_PREV_CTX: int = 30_000
ANTIGRAVITY_LOSS_RATIO: float = 0.50
MAX_FORMAT_JSON_BYTES: int = 512 * 1024
MAX_OUTLINE_FILE_BYTES: int = 2 * 1024 * 1024

_MODEL_BAD_CHARS_RE = re.compile(r"[^a-z0-9._:/-]")
_EXPLICIT_1M_TAG_RE = re.compile(r"(?<=[a-z0-9])[-_.\s]*[\[(]\s*1m\s*[\])]")
_AG_CARBON_SLUG_RE = re.compile(r"^gemini4carbon(high|low)$")
_AG_HYDROGEN_SLUG_RE = re.compile(r"^gemini4hydrogen([a-z0-9]*)$")
_AG_ORCHESTRATOR_SLUG_RE = re.compile(r"^orchestrator(carbon)$")
_CLAUDE_5_SLUG_RE = re.compile(r"^claude(sonnet|opus|haiku)5\.5$")
_CLAUDE_FABLE_SLUG_RE = re.compile(r"^claudefable5\.2$")
_AG_MODEL_CHANGE_RE = re.compile(r"changed setting `Model Selection` from .+? to ([^\n<]+)")
_AG_SETTINGS_BLOCK_RE = re.compile(r"<USER_SETTINGS_CHANGE>(.*?)</USER_SETTINGS_CHANGE>", re.DOTALL)
_AG_SIDECHAIN_HEAD_RE = re.compile(r'(?<!\\)"type"\s*:\s*"SYSTEM_MESSAGE"|(?<!\\)"content"\s*:\s*"\s*<SYSTEM_MESSAGE>')
KEEPALIVE_MARKER_PREFIX = "[cg-keepalive:"

__all__ = [
    "ANTIGRAVITY_LOSS_MIN_PREV_CTX",
    "ANTIGRAVITY_LOSS_RATIO",
    "AntigravityScanState",
    "AntigravityStepMetrics",
    "HARNESS_CAPABILITIES",
    "HarnessReadCaps",
    "KEEPALIVE_MARKER_PREFIX",
    "MAX_FORMAT_JSON_BYTES",
    "MAX_MODEL_LABEL_LEN",
    "MAX_OUTLINE_FILE_BYTES",
    "OutcomeWindow",
    "PendingRead",
    "PendingUnwrapWrite",
    "PlannerMeta",
    "PreparedOutline",
    "READ_CONFIRM_POLICIES",
    "ReadInterval",
    "ShadowEntry",
    "SpoolDecision",
    "UNKNOWN_MODEL",
    "VALID_CONFIRM_TIERS",
    "WindowAction",
    "antigravity_model_from_record",
    "extract_antigravity_model_selection",
    "finalize_outline_text",
    "fold_antigravity_step_metrics",
    "is_antigravity_sidechain_head",
    "materialize_unwrap_write",
    "normalize_antigravity_model_slug",
    "normalize_model_slug",
    "normalize_read_confirm_policy",
    "parse_antigravity_step_metrics",
    "resolve_read_confirm_policy",
    "scan_antigravity_jsonl_delta",
    "scan_antigravity_lines_reverse",
]


@dataclass(frozen=True)
class HarnessReadCaps:
    """Per-harness single-call line, slice-byte, and coverage-byte caps."""

    max_lines: int
    max_slice_bytes: int
    max_coverage_bytes: int


HARNESS_CAPABILITIES: dict[str, HarnessReadCaps] = {
    "antigravity": HarnessReadCaps(800, 46_080, 46_080),
    "claude": HarnessReadCaps(2_000, 80_000, 60_000),
    "cursor": HarnessReadCaps(2_000, 80_000, 80_000),
    "codex": HarnessReadCaps(2_000, 100_000, 100_000),
}


@dataclass(frozen=True)
class ReadInterval:
    """Confirmed read coverage interval `[start, end, step, tier]`."""

    start: int
    end: int
    step: int
    tier: int

    def to_list(self) -> list[int]:
        """Serialize interval into canonical 4-element `[start, end, step, tier]` list."""
        return [self.start, self.end, self.step, self.tier]

    @classmethod
    def from_raw(cls, raw: Any) -> ReadInterval | None:
        """Parse a 4-element interval `[start, end, step, tier]` or return None when invalid."""
        if isinstance(raw, cls):
            return raw if raw.tier in VALID_CONFIRM_TIERS else None
        if (
            not isinstance(raw, (list, tuple))
            or len(raw) < 4
            or not all(isinstance(x, int) and not isinstance(x, bool) for x in raw[:4])
            or int(raw[3]) not in VALID_CONFIRM_TIERS
        ):
            return None
        return cls(start=int(raw[0]), end=int(raw[1]), step=int(raw[2]), tier=int(raw[3]))


def _parse_optional_int(raw: Any) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, float):
        return int(raw) if math.isfinite(raw) else None
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return None
        try:
            return int(stripped)
        except ValueError:
            try:
                num = float(stripped)
            except (ValueError, OverflowError):
                return None
            return int(num) if math.isfinite(num) else None
    return None


def _parse_trimmed_spans(raw: Any) -> tuple[tuple[int, int], ...]:
    if not isinstance(raw, (list, tuple)):
        return ()
    spans: list[tuple[int, int]] = []
    for item in raw:
        if (
            isinstance(item, (list, tuple))
            and len(item) >= 2
            and isinstance(item[0], int)
            and not isinstance(item[0], bool)
            and isinstance(item[1], int)
            and not isinstance(item[1], bool)
        ):
            spans.append((int(item[0]), int(item[1])))
    return tuple(spans)


@dataclass(frozen=True)
class PendingRead:
    """Pending pre-read record awaiting PostToolUse confirmation and optional range-trim credit."""

    raw_path: str = ""
    canonical_target: str = ""
    exec_start: int = 1
    exec_end: int = -1
    delivered_end: int = -1
    target_lines: int = 0
    step: int = 0
    sha256: str = ""
    expected_norm_sha256: str | None = None
    slice_bytes: int = 0
    byte_offset: int = 0
    redirect_path: str | None = None
    is_trim: bool = False
    is_redirect: bool = False
    req_bytes: int = 0
    trimmed_bytes: int = 0
    saved_bytes: int = 0
    synthetic_id: bool = False
    post_stage: str = "pending"
    credited: bool = False
    model: str = "unknown"
    ts: float = 0.0
    trimmed_start: int | None = None
    trimmed_end: int | None = None
    trimmed_spans: tuple[tuple[int, int], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible pending_reads dict."""
        out: dict[str, Any] = {
            "raw_path": self.raw_path,
            "canonical_target": self.canonical_target,
            "exec_start": self.exec_start,
            "exec_end": self.exec_end,
            "delivered_end": self.delivered_end,
            "target_lines": self.target_lines,
            "step": self.step,
            "sha256": self.sha256,
            "expected_norm_sha256": self.expected_norm_sha256,
            "slice_bytes": self.slice_bytes,
            "byte_offset": self.byte_offset,
            "redirect_path": self.redirect_path,
            "is_trim": self.is_trim,
            "is_redirect": self.is_redirect,
            "req_bytes": self.req_bytes,
            "trimmed_bytes": self.trimmed_bytes,
            "saved_bytes": self.saved_bytes,
            "synthetic_id": self.synthetic_id,
            "post_stage": self.post_stage,
            "credited": self.credited,
            "model": self.model,
            "ts": self.ts,
        }
        if self.trimmed_start is not None:
            out["trimmed_start"] = self.trimmed_start
        if self.trimmed_end is not None:
            out["trimmed_end"] = self.trimmed_end
        if self.trimmed_spans:
            out["trimmed_spans"] = [[s, e] for s, e in self.trimmed_spans]
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> PendingRead:
        """Construct a typed PendingRead from a session-state mapping with safe coercion."""
        raw_norm = raw.get("expected_norm_sha256")
        raw_redir = raw.get("redirect_path")
        return cls(
            raw_path=str(raw.get("raw_path") or ""),
            canonical_target=str(raw.get("canonical_target") or ""),
            exec_start=coerce_int(raw.get("exec_start"), 1),
            exec_end=coerce_int(raw.get("exec_end"), -1),
            delivered_end=coerce_int(raw.get("delivered_end"), -1),
            target_lines=coerce_int(raw.get("target_lines"), 0),
            step=coerce_int(raw.get("step"), 0),
            sha256=str(raw.get("sha256") or ""),
            expected_norm_sha256=raw_norm if isinstance(raw_norm, str) and raw_norm else None,
            slice_bytes=coerce_int(raw.get("slice_bytes"), 0),
            byte_offset=coerce_int(raw.get("byte_offset"), 0),
            redirect_path=raw_redir if isinstance(raw_redir, str) and raw_redir else None,
            is_trim=bool(raw.get("is_trim", False)),
            is_redirect=bool(raw.get("is_redirect", False)),
            req_bytes=coerce_int(raw.get("req_bytes"), 0),
            trimmed_bytes=coerce_int(raw.get("trimmed_bytes"), 0),
            saved_bytes=coerce_int(raw.get("saved_bytes"), 0),
            synthetic_id=bool(raw.get("synthetic_id", False)),
            post_stage=str(raw.get("post_stage") or "pending"),
            credited=bool(raw.get("credited", False)),
            model=str(raw.get("model") or "unknown"),
            ts=coerce_float(raw.get("ts"), 0.0),
            trimmed_start=_parse_optional_int(raw.get("trimmed_start")),
            trimmed_end=_parse_optional_int(raw.get("trimmed_end")),
            trimmed_spans=_parse_trimmed_spans(raw.get("trimmed_spans")),
        )


@dataclass(frozen=True)
class PendingUnwrapWrite:
    """Deferred atomic file write for an unwrapped artifact payload."""

    target_path: Path
    content: str


@dataclass(frozen=True)
class PreparedOutline:
    """In-memory outline result prepared without touching disk for unwrapped artifacts."""

    total_lines: int
    outline_text: str
    unwrapped_target: Path | None = None
    pending_write: PendingUnwrapWrite | None = None


def materialize_unwrap_write(pending: PendingUnwrapWrite | None) -> str | None:
    """Atomically persist a deferred unwrap payload to disk and return its canonical realpath."""
    if pending is None:
        return None
    try:
        atomic_write_bytes(
            pending.target_path,
            pending.content.encode("utf-8"),
            mode=0o600,
            prefix=f".{pending.target_path.name}.",
        )
        return os.path.realpath(str(pending.target_path))
    except OSError:
        return None


def finalize_outline_text(prepared: PreparedOutline, actual_unwrapped: str | None) -> str:
    """Reconcile the planned unwrapped path in `prepared.outline_text` with `actual_unwrapped`."""
    if prepared.unwrapped_target is None:
        return prepared.outline_text
    planned_canon = os.path.realpath(str(prepared.unwrapped_target))
    planned_token = f", unwrapped at {planned_canon}"
    if actual_unwrapped:
        return prepared.outline_text.replace(planned_token, f", unwrapped at {actual_unwrapped}")
    return prepared.outline_text.replace(planned_token, "")


@dataclass(frozen=True)
class PlannerMeta:
    """Typed transaction metadata passed from pure read planning to atomic commit."""

    sha256: str
    step_idx: int
    auto_increment_step: bool
    is_outline: bool
    pending_write: PendingUnwrapWrite | None = None
    outlined_total_lines: int = 0
    pending_followup_kind: str | None = None
    target_lines: int = 0
    path_arg_key: str = "Path"
    call_id: str = ""
    pending_read: PendingRead | None = None
    clear_followups: bool = False
    peer_paths: tuple[str, ...] = ()
    expected_reads_snapshot: tuple[tuple[int, int, int, int], ...] = ()
    target_stat: tuple[int, int, int, int] | None = None
    redirect_stat: tuple[int, int, int, int] | None = None


@dataclass(frozen=True)
class WindowAction:
    """Explicit transition returned by an outcomes window reconciliation predicate."""

    kind: Literal["keep", "resolve", "drop", "mutate"]
    outcome_dims: tuple[str, str, str] | None = None


@dataclass(frozen=True)
class OutcomeWindow:
    """Open regret/recovery observation window stored in the Schema v4 outcomes ledger."""

    session_id: str
    key: str
    target_path: str = ""
    kind: str = ""
    step_idx: int = 0
    expires_step: int = 0
    meta: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible open_windows entry."""
        out: dict[str, Any] = {
            "session_id": self.session_id,
            "key": self.key,
            "target_path": self.target_path,
            "kind": self.kind,
            "step_idx": int(self.step_idx),
            "expires_step": int(self.expires_step),
        }
        if self.meta:
            out["meta"] = dict(self.meta)
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any], *, legacy_key: str = "") -> OutcomeWindow | None:
        """Parse an open_windows entry, recovering target_path/kind from legacy `|` keys if absent."""
        session_id = raw.get("session_id")
        key = raw.get("key")
        if not isinstance(session_id, str) or not isinstance(key, str):
            return None
        raw_tp = raw.get("target_path")
        raw_kind = raw.get("kind")
        fallback_tp = ""
        fallback_kind = key.rsplit("|", 1)[-1] if "|" in key else ""
        if legacy_key and "|" in legacy_key:
            prefix = f"{session_id}|"
            if legacy_key.startswith(prefix):
                rest = legacy_key[len(prefix) :]
                if "|" in rest:
                    fallback_tp, _, fallback_kind = rest.rpartition("|")
            else:
                parts = legacy_key.split("|")
                if len(parts) >= 3:
                    fallback_tp = "|".join(parts[1:-1])
                    fallback_kind = parts[-1]
        target_path = raw_tp if isinstance(raw_tp, str) and raw_tp else fallback_tp
        kind = raw_kind if isinstance(raw_kind, str) and raw_kind else fallback_kind
        raw_meta = raw.get("meta")
        meta: dict[str, Any] = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}
        return cls(
            session_id=session_id,
            key=key,
            target_path=target_path,
            kind=kind,
            step_idx=max(0, coerce_int(raw.get("step_idx"), 0)),
            expires_step=max(0, coerce_int(raw.get("expires_step"), 0)),
            meta=meta,
        )


@dataclass(frozen=True)
class ShadowEntry:
    """Pseudonymized per-path entry stored in `shadow.json`."""

    content_sha256: str = ""
    updated_ts: float = 0.0
    reads: tuple[ReadInterval, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible `shadow.json` path entry."""
        return {
            "content_sha256": self.content_sha256,
            "updated_ts": float(self.updated_ts),
            "reads": [iv.to_list() for iv in self.reads],
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ShadowEntry:
        """Deserialize a `shadow.json` path entry while coercing corrupt field types safely."""
        intervals: list[ReadInterval] = []
        raw_reads = raw.get("reads")
        if isinstance(raw_reads, (list, tuple)):
            for item in raw_reads:
                if (iv := ReadInterval.from_raw(item)) is not None:
                    intervals.append(iv)
        return cls(
            content_sha256=str(raw.get("content_sha256") or ""),
            updated_ts=coerce_float(raw.get("updated_ts"), 0.0),
            reads=tuple(intervals),
        )


@dataclass(frozen=True)
class SpoolDecision:
    """Domain-level PostToolUse spool decision decoupled from harness wire schemas."""

    harness: str
    updated_output: Any
    shape: str
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AntigravityScanState:
    """Incremental byte offset and checkpoint cursor state for Antigravity JSONL scanning."""

    start_offset: int = 0
    last_cp_step: int = 0
    cp_end_offset: int = 0
    is_subagent: bool = False


@dataclass(frozen=True)
class AntigravityStepMetrics:
    """Parsed telemetry and boundary signals from one Antigravity transcript JSONL record."""

    record_type: str
    step_index: int | None = None
    input_tokens: int = 0
    cache_read_tokens: int = 0
    output_tokens: int = 0
    context_tokens: int = 0
    model: str | None = None
    is_checkpoint: bool = False
    plan_mode_marker: str | None = None
    subagent_signal: bool | None = None
    created_at: float | None = None
    turn_kind: str | None = None


def normalize_read_confirm_policy(
    raw_policy: Any,
    known_harnesses: Sequence[str] = (),
) -> str | dict[str, str] | None:
    """Validate and normalize `read_confirm_policy` (`'strict'|'bounded'` or per-harness map)."""
    if isinstance(raw_policy, str):
        clean = raw_policy.strip().lower()
        return clean if clean in READ_CONFIRM_POLICIES else None
    if isinstance(raw_policy, Mapping):
        if not raw_policy:
            return None
        allowed = {str(h).strip().lower() for h in known_harnesses if str(h).strip()} | {"default"}
        out: dict[str, str] = {}
        for k, v in raw_policy.items():
            if not isinstance(k, str) or not isinstance(v, str):
                return None
            ck, cv = k.strip().lower(), v.strip().lower()
            if not ck or cv not in READ_CONFIRM_POLICIES or (known_harnesses and ck not in allowed):
                return None
            out[ck] = cv
        return out
    return None


def _ci_map_lookup(mapping: Mapping[str, Any], target_key: str) -> tuple[bool, Any]:
    if target_key in mapping:
        return True, mapping[target_key]
    for k, v in mapping.items():
        if isinstance(k, str) and k.strip().lower() == target_key:
            return True, v
    return False, None


def resolve_read_confirm_policy(raw_policy: Any, harness: str) -> str:
    """Resolve effective `'strict'|'bounded'` read confirmation policy for `harness`."""
    raw = (
        raw_policy.get("read_confirm_policy", "strict")
        if isinstance(raw_policy, Mapping) and "read_confirm_policy" in raw_policy
        else raw_policy
    )
    if isinstance(raw, str):
        clean = raw.strip().lower()
        return clean if clean in READ_CONFIRM_POLICIES else "strict"
    if not isinstance(raw, Mapping):
        return "strict"
    h = str(harness or "").strip().lower()
    found, cand = _ci_map_lookup(raw, h) if h else (False, None)
    if not found:
        _, cand = _ci_map_lookup(raw, "default")
    if isinstance(cand, str) and (clean := cand.strip().lower()) in READ_CONFIRM_POLICIES:
        return clean
    return "strict"


def normalize_antigravity_model_slug(cleaned_slug: str) -> str:
    """Canonicalize supported space-stripped Antigravity slugs while leaving unrelated names untouched."""
    if not isinstance(cleaned_slug, str) or not cleaned_slug:
        return cleaned_slug if isinstance(cleaned_slug, str) else ""
    if (m := _AG_CARBON_SLUG_RE.match(cleaned_slug)):
        return f"gemini-4-carbon-{m.group(1)}"
    if (m := _AG_HYDROGEN_SLUG_RE.match(cleaned_slug)):
        tier = m.group(1)
        if tier == "tieredhigh":
            tier = "tiered-high"
        return f"gemini-4-hydrogen-{tier}" if tier else "gemini-4-hydrogen"
    if (m := _AG_ORCHESTRATOR_SLUG_RE.match(cleaned_slug)):
        return f"orchestrator-{m.group(1)}"
    if (m := _CLAUDE_5_SLUG_RE.match(cleaned_slug)):
        return f"claude-{m.group(1)}-5-5"
    if _CLAUDE_FABLE_SLUG_RE.match(cleaned_slug):
        return "claude-fable-5-2"
    return cleaned_slug


def normalize_model_slug(raw: Any) -> str:
    """Lowercase model slug limited to `[a-z0-9._:/-]` and MAX_MODEL_LABEL_LEN; empty becomes `unknown`."""
    if not isinstance(raw, str):
        return UNKNOWN_MODEL
    cleaned = _MODEL_BAD_CHARS_RE.sub("", _EXPLICIT_1M_TAG_RE.sub("-1m", raw.strip().lower()))
    if not cleaned:
        return UNKNOWN_MODEL
    return normalize_antigravity_model_slug(cleaned)[:MAX_MODEL_LABEL_LEN] or UNKNOWN_MODEL


def _valid_model_slug(raw: Any) -> str | None:
    if isinstance(raw, str) and raw.strip() and not raw.strip().startswith("<"):
        norm = normalize_model_slug(raw)
        return norm if norm not in (UNKNOWN_MODEL, "auto") else None
    return None


def extract_antigravity_model_selection(content: str, *, allow_auto: bool = False) -> str | None:
    """Extract the latest `<USER_SETTINGS_CHANGE>` `Model Selection` slug; optionally keep `'auto'`."""
    if not isinstance(content, str) or "<USER_SETTINGS_CHANGE>" not in content:
        return None
    matches = _AG_MODEL_CHANGE_RE.findall("\n".join(_AG_SETTINGS_BLOCK_RE.findall(content)))
    raw_slug = matches[-1].split(". ", 1)[0].rstrip(". ").strip() if matches else ""
    norm = normalize_model_slug(raw_slug) if raw_slug and not raw_slug.startswith("<") else UNKNOWN_MODEL
    if norm == UNKNOWN_MODEL or (not allow_auto and norm == "auto"):
        return None
    return norm


def antigravity_model_from_record(rec: Mapping[str, Any]) -> str | None:
    """Extract normalized model slug from an Antigravity `USER_INPUT`, `PLANNER_RESPONSE`, or `assistant` dict."""
    rtype = rec.get("type")
    if rtype == "USER_INPUT":
        return extract_antigravity_model_selection(str(rec.get("content") or ""))
    if rtype == "PLANNER_RESPONSE":
        return next((m for k in ("model", "modelName", "model_name") for m in (_valid_model_slug(rec.get(k)),) if m), None)
    if rtype == "assistant" and isinstance((msg := rec.get("message")), Mapping):
        return _valid_model_slug(msg.get("model"))
    return None


def _parse_json_line_dict(raw_line: str) -> dict[str, Any] | None:
    try:
        rec = json.loads(raw_line) if raw_line.strip() else None
    except ValueError:
        return None
    return rec if isinstance(rec, dict) else None


def is_antigravity_sidechain_head(raw_line: str) -> bool:
    """Return True iff the first transcript line indicates a subagent/sidechain session."""
    rec = _parse_json_line_dict(raw_line)
    if rec is None:
        return bool(_AG_SIDECHAIN_HEAD_RE.search(raw_line)) and "<USER_REQUEST>" not in raw_line
    if rec.get("type") not in ("SYSTEM_MESSAGE", "USER_INPUT") or rec.get("step_index") not in (0, None):
        return False
    content = str(rec.get("content") or "")
    return "<SYSTEM_MESSAGE>" in content and (rec.get("type") == "SYSTEM_MESSAGE" or "<USER_REQUEST>" not in content)


def scan_antigravity_lines_reverse(text: str, *, ignore_settings: bool = False) -> tuple[str | None, bool]:
    """Scan Antigravity JSONL text in reverse, returning `(model_or_none, saw_auto)`."""
    for ln in reversed(text.splitlines()):
        rec = _parse_json_line_dict(ln)
        if not rec:
            continue
        if rec.get("type") == "USER_INPUT":
            if ignore_settings:
                continue
            sel = extract_antigravity_model_selection(str(rec.get("content") or ""), allow_auto=True)
            if sel == "auto":
                ignore_settings = True
            elif sel is not None:
                return sel, ignore_settings
        elif (m := antigravity_model_from_record(rec)):
            return m, ignore_settings
    return None, ignore_settings


def parse_antigravity_step_metrics(obj: Mapping[str, Any]) -> AntigravityStepMetrics | None:
    """Extract step, token, checkpoint, plan-mode, subagent, and turn_kind signals from one Antigravity record."""
    if not isinstance(obj, Mapping) or not isinstance((rtype := obj.get("type")), str) or not rtype:
        return None
    step_idx = _parse_optional_int(obj.get("step_index"))
    if rtype == "CHECKPOINT":
        return AntigravityStepMetrics(record_type=rtype, step_index=step_idx, is_checkpoint=True)
    if rtype == "PLANNER_RESPONSE":
        inp = max(0, coerce_int(obj.get("input_tokens"), 0))
        cr = max(0, coerce_int(obj.get("cache_read_tokens"), 0))
        out = max(0, coerce_int(obj.get("output_tokens"), 0))
        return AntigravityStepMetrics(
            record_type=rtype, step_index=step_idx, input_tokens=inp, cache_read_tokens=cr,
            output_tokens=out, context_tokens=inp + cr, model=antigravity_model_from_record(obj),
            created_at=parse_iso_ts(obj.get("created_at")),
        )
    if rtype == "USER_INPUT":
        content = str(obj.get("content") or "")
        sub_sig: bool | None = (
            False if "<USER_REQUEST>" in content else (True if step_idx == 0 and "<SYSTEM_MESSAGE>" in content else None)
        )
        body = content.split("<USER_REQUEST>", 1)[1].split("</USER_REQUEST>", 1)[0].strip() if "<USER_REQUEST>" in content else ""
        tk = "keepalive" if (body or content).lstrip().startswith(KEEPALIVE_MARKER_PREFIX) else ("user_explicit" if obj.get("source") == "USER_EXPLICIT" and body else "other")
        return AntigravityStepMetrics(
            record_type=rtype, step_index=step_idx,
            model=extract_antigravity_model_selection(content), subagent_signal=sub_sig, turn_kind=tk,
        )
    if rtype == "SYSTEM_MESSAGE":
        content = str(obj.get("content") or "")
        sub_sig = True if step_idx == 0 and "<SYSTEM_MESSAGE>" in content else None
        pm = "on" if "Plan mode is on" in content else ("off" if "Plan mode is off" in content else None)
        return AntigravityStepMetrics(record_type=rtype, step_index=step_idx, plan_mode_marker=pm, subagent_signal=sub_sig, turn_kind="system")
    if rtype == "assistant" and isinstance(obj.get("message"), Mapping):
        return AntigravityStepMetrics(record_type=rtype, step_index=step_idx, model=antigravity_model_from_record(obj))
    return None


def scan_antigravity_jsonl_delta(
    file_path: str,
    state: AntigravityScanState | None = None,
    *,
    collect_metrics: bool = False,
) -> tuple[AntigravityScanState, list[AntigravityStepMetrics]]:
    """Incrementally scan Antigravity JSONL bytes from `state.start_offset`, returning updated state and metrics."""
    cur = state or AntigravityScanState()
    current_offset, last_cp_step, cp_end_offset, is_subagent = (
        cur.start_offset, cur.last_cp_step, cur.cp_end_offset, cur.is_subagent,
    )
    metrics: list[AntigravityStepMetrics] = []
    with open(file_path, "rb") as fh:
        if cur.start_offset > 0:
            fh.seek(cur.start_offset)
        for raw_line in fh:
            line_offset = current_offset
            current_offset += len(raw_line)
            has_core = b"CHECKPOINT" in raw_line or b"<SYSTEM_MESSAGE>" in raw_line or b"<USER_REQUEST>" in raw_line
            has_met = collect_metrics and (
                b"PLANNER_RESPONSE" in raw_line or b"Plan mode is " in raw_line
                or b"<USER_SETTINGS_CHANGE>" in raw_line or b'"assistant"' in raw_line
                or b'"USER_INPUT"' in raw_line or b'"SYSTEM_MESSAGE"' in raw_line
            )
            if not has_core and not has_met:
                continue
            entry = _parse_json_line_dict(raw_line.decode("utf-8", errors="replace"))
            if entry is None or (parsed := parse_antigravity_step_metrics(entry)) is None:
                continue
            if parsed.is_checkpoint:
                last_cp_step = parsed.step_index or 0
                cp_end_offset = current_offset
            elif parsed.record_type in ("USER_INPUT", "SYSTEM_MESSAGE"):
                raw_step = entry.get("step_index")
                if parsed.subagent_signal is False:
                    is_subagent = False
                elif (raw_step == 0 or (raw_step is None and line_offset == 0)) and "<SYSTEM_MESSAGE>" in str(entry.get("content") or ""):
                    is_subagent = True
            if collect_metrics and (parsed.record_type == "PLANNER_RESPONSE" or parsed.plan_mode_marker or parsed.model or parsed.is_checkpoint or parsed.turn_kind):
                metrics.append(parsed)
    return AntigravityScanState(
        start_offset=current_offset, last_cp_step=last_cp_step, cp_end_offset=cp_end_offset, is_subagent=is_subagent,
    ), metrics


def fold_antigravity_step_metrics(
    canon_metrics: Sequence[AntigravityStepMetrics],
    full_metrics: Sequence[AntigravityStepMetrics] = (),
    prev_cursor: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Fold deduplicated step token counts and Plan-Mode / model-change cache losses across transcript deltas."""
    c = prev_cursor if isinstance(prev_cursor, Mapping) else {}
    max_step = coerce_int(c.get("max_metric_step_idx"), -1)
    max_ctrl_step = coerce_int(c.get("max_ctrl_step_idx"), -1)
    last_turn_kind, last_turn_step = str(c.get("last_turn_kind") or ""), coerce_int(c.get("last_turn_step_idx"), -1)
    latest_ctx = max(0, coerce_int(c.get("latest_context_tokens"), 0))
    latest_inp = max(0, coerce_int(c.get("latest_input_tokens"), 0))
    latest_cr = max(0, coerce_int(c.get("latest_cache_read_tokens"), 0))
    latest_model = str(c.get("latest_model") or "")
    last_exec_model = str(c.get("last_exec_model") or "") if "last_exec_model" in c else latest_model
    seed_ts = c.get("latest_call_ts")
    latest_ts = float(seed_ts) if isinstance(seed_ts, (int, float)) and not isinstance(seed_ts, bool) else None
    pending_plan = c.get("pending_plan_mode") if isinstance(c.get("pending_plan_mode"), str) else None
    loss_tokens = max(0, coerce_int(c.get("plan_mode_loss_tokens"), 0))
    loss_transition = str(c.get("plan_mode_transition") or "")
    raw_models = c.get("post_cp_models")
    post_cp_models = [x for x in raw_models if isinstance(x, str) and x][:8] if isinstance(raw_models, list) else []
    post_cp_churn = bool(c.get("post_cp_model_churn", False))
    has_canon_planner = any(m.record_type == "PLANNER_RESPONSE" for m in canon_metrics)
    raw_events = (
        list(canon_metrics) + list(full_metrics)
        if not has_canon_planner
        else list(canon_metrics) + [m for m in full_metrics if m.record_type != "PLANNER_RESPONSE"]
    )
    events = sorted(
        raw_events,
        key=lambda m: (m.step_index is None, m.step_index if m.step_index is not None else 0, m.record_type == "PLANNER_RESPONSE"),
    )
    prev_ctrl_step = max_ctrl_step
    seen_ctrl: set[tuple[int, str]] = set()
    # Antigravity emits monotonic step_index; on same-step collisions fail closed (keepalive > system > user_explicit > other).
    turn_prio = {"other": 0, "user_explicit": 1, "system": 2, "keepalive": 3}
    for m in events:
        if m.record_type == "PLANNER_RESPONSE":
            if m.step_index is not None and m.step_index <= max_step:
                continue
            if m.step_index is not None:
                max_step = m.step_index
            cur_model = m.model or latest_model
            if latest_ctx >= ANTIGRAVITY_LOSS_MIN_PREV_CTX and m.cache_read_tokens < ANTIGRAVITY_LOSS_RATIO * latest_ctx:
                if pending_plan or (last_exec_model and cur_model and last_exec_model != cur_model):
                    loss_tokens, post_cp_churn = m.input_tokens, True
                    loss_transition = f"plan_mode_{pending_plan}" if pending_plan else f"{last_exec_model}->{cur_model}"
            else:
                loss_tokens, loss_transition = 0, ""
            pending_plan = None
            latest_ctx, latest_inp, latest_cr, latest_ts = m.context_tokens, m.input_tokens, m.cache_read_tokens, m.created_at
            if cur_model:
                latest_model = last_exec_model = cur_model
                if cur_model not in post_cp_models and len(post_cp_models) < 8:
                    post_cp_models.append(cur_model)
            continue
        if m.step_index is not None:
            ctrl_key = (m.step_index, m.record_type)
            if m.step_index <= prev_ctrl_step:
                continue
            if ctrl_key in seen_ctrl:
                if m.turn_kind is not None and m.step_index == last_turn_step and turn_prio.get(m.turn_kind, 0) > turn_prio.get(last_turn_kind, -1):
                    last_turn_kind = m.turn_kind
                continue
            seen_ctrl.add(ctrl_key)
            max_ctrl_step = max(max_ctrl_step, m.step_index)
        if m.turn_kind is not None:
            cand_step = m.step_index if m.step_index is not None else -1
            if cand_step != last_turn_step or turn_prio.get(m.turn_kind, 0) > turn_prio.get(last_turn_kind, -1):
                last_turn_kind, last_turn_step = m.turn_kind, cand_step
        if m.is_checkpoint:
            pending_plan, loss_tokens, loss_transition, post_cp_models, post_cp_churn = None, 0, "", [], False
            last_exec_model = ""
        elif m.plan_mode_marker is not None:
            pending_plan = m.plan_mode_marker
        elif m.record_type in ("USER_INPUT", "assistant") and m.model:
            latest_model = m.model
            if m.record_type == "assistant":
                last_exec_model = m.model
                if m.model not in post_cp_models and len(post_cp_models) < 8:
                    post_cp_models.append(m.model)
    return {
        "max_metric_step_idx": max_step,
        "max_ctrl_step_idx": max_ctrl_step,
        "latest_context_tokens": latest_ctx,
        "latest_input_tokens": latest_inp,
        "latest_cache_read_tokens": latest_cr,
        "latest_model": latest_model,
        "last_exec_model": last_exec_model,
        "latest_call_ts": latest_ts,
        "pending_plan_mode": pending_plan,
        "plan_mode_loss_tokens": loss_tokens,
        "plan_mode_transition": loss_transition,
        "post_cp_models": post_cp_models, "last_turn_kind": last_turn_kind,
        "post_cp_model_churn": post_cp_churn, "last_turn_step_idx": last_turn_step,
    }
