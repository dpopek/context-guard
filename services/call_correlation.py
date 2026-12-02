"""Per-call_id and Antigravity step_index turn cost indexing and outcomes attribution."""

from __future__ import annotations

from dataclasses import replace
import math
from typing import Any, Mapping

from services.tariffs import compute_turn_tariff_cost_usd
from services.transcript_parsers import UsageEvent

__all__ = [
    "CALL_COST_INDEX_MAX",
    "TurnCostAccumulator",
    "attribute_outcomes_with_call_join",
    "extract_codex_pending_call_id",
    "normalise_recent_turn_costs",
    "record_turn_cost_entry",
]

CALL_COST_INDEX_MAX: int = 512
_CODEX_COMPLETED_TOOL_TYPES = frozenset(
    ("CommandExecution", "FileChange", "McpToolCall", "ImageView", "Extension")
)


def _coerce_turn_cost_entry(entry: Any) -> dict[str, Any] | None:
    if not isinstance(entry, Mapping):
        return None
    raw_usd = entry.get("usd")
    if isinstance(raw_usd, bool) or not isinstance(raw_usd, (int, float)):
        return None
    usd_val = float(raw_usd)
    if not math.isfinite(usd_val) or usd_val < 0.0:
        return None
    raw_k = entry.get("k")
    k_val = int(raw_k) if isinstance(raw_k, int) and not isinstance(raw_k, bool) and raw_k >= 1 else 1
    raw_model = entry.get("model")
    model = raw_model.strip() if isinstance(raw_model, str) and raw_model.strip() else "unknown"
    return {"usd": round(usd_val, 8), "k": k_val, "model": model}


def _clean_nonempty_str(raw: Any) -> str | None:
    if isinstance(raw, str) and (cleaned := raw.strip()):
        return cleaned
    return None


def extract_codex_pending_call_id(record: Mapping[str, Any]) -> str | None:
    """Extract Codex tool call ID from `response_item` or `item_completed` (skipping outer `exec` wrapper)."""
    if not isinstance(record, Mapping):
        return None
    payload = record.get("payload")
    if not isinstance(payload, Mapping):
        return None
    rec_type, ptype = record.get("type"), payload.get("type")
    if rec_type == "response_item":
        if ptype == "function_call":
            return _clean_nonempty_str(payload.get("call_id"))
        if ptype == "custom_tool_call" and payload.get("name") != "exec":
            return _clean_nonempty_str(payload.get("call_id"))
        return None
    if rec_type == "event_msg" and ptype == "item_completed":
        item = payload.get("item")
        if isinstance(item, Mapping) and item.get("type") in _CODEX_COMPLETED_TOOL_TYPES:
            return _clean_nonempty_str(item.get("id"))
    return None


def _prune_per_harness(index: dict[str, Any], max_per_harness: int) -> None:
    limit = max(0, int(max_per_harness))
    if len(index) <= limit:
        return
    counts: dict[str, int] = {}
    for key in index:
        harness = key.partition("|")[0]
        counts[harness] = counts.get(harness, 0) + 1
    for harness, count in counts.items():
        excess = count - limit
        if excess <= 0:
            continue
        prefix = f"{harness}|"
        for old_key in [k for k in index if k.startswith(prefix)][:excess]:
            index.pop(old_key, None)


def normalise_recent_turn_costs(raw: Any) -> dict[str, dict[str, Any]]:
    """Normalise a persisted `recent_turn_costs` map, dropping malformed entries and capping per harness."""
    if not isinstance(raw, Mapping):
        return {}
    cleaned: dict[str, dict[str, Any]] = {}
    for key, val in raw.items():
        if not isinstance(key, str) or "|" not in key:
            continue
        if (entry := _coerce_turn_cost_entry(val)) is not None:
            cleaned[key] = entry
    _prune_per_harness(cleaned, CALL_COST_INDEX_MAX)
    return cleaned


def _build_turn_cost_entries(
    event: UsageEvent, usd: float, *, session_id: str = ""
) -> list[tuple[str, dict[str, Any]]]:
    clean_cids = tuple(dict.fromkeys(c.strip() for c in event.call_ids if isinstance(c, str) and c.strip()))
    entries: list[tuple[str, dict[str, Any]]] = []
    rounded_usd = round(usd, 8)
    if clean_cids:
        base = {"usd": rounded_usd, "k": len(clean_cids), "model": event.model}
        for cid in clean_cids:
            entries.append((f"{event.harness}|{cid}", dict(base)))
    if (
        event.harness == "antigravity"
        and isinstance(event.step_idx, int)
        and not isinstance(event.step_idx, bool)
        and event.step_idx > 0
    ):
        clean_sid = session_id.strip() if isinstance(session_id, str) else ""
        tool_n = (
            event.step_tool_count
            if isinstance(event.step_tool_count, int)
            and not isinstance(event.step_tool_count, bool)
            and event.step_tool_count > 0
            else 0
        )
        if tool_n >= 1:
            ag_k = max(tool_n, len(clean_cids))
            for offset in range(1, tool_n + 1):
                step_num = event.step_idx + offset
                step_suffix = f"{clean_sid}:{step_num}" if clean_sid else f"step:{step_num}"
                entries.append((f"antigravity|{step_suffix}", {"usd": rounded_usd, "k": ag_k, "model": event.model}))
        else:
            step_suffix = f"{clean_sid}:{event.step_idx}" if clean_sid else f"step:{event.step_idx}"
            ag_k = max(1, len(clean_cids))
            entries.append((f"antigravity|{step_suffix}", {"usd": rounded_usd, "k": ag_k, "model": event.model}))
    return entries


def _ensure_index(state: dict[str, Any]) -> dict[str, Any]:
    raw_index = state.get("recent_turn_costs")
    if not isinstance(raw_index, dict):
        raw_index = {}
        state["recent_turn_costs"] = raw_index
    return raw_index


def record_turn_cost_entry(
    state: dict[str, Any],
    event: UsageEvent,
    *,
    session_id: str = "",
    max_entries: int = CALL_COST_INDEX_MAX,
) -> None:
    """Index priced turn USD cost by call_id (and Antigravity session:step) with per-harness FIFO eviction."""
    usd = compute_turn_tariff_cost_usd(
        event.model,
        input_tokens=event.input,
        cache_write_tokens=event.cache_write,
        cache_read_tokens=event.cache_read,
        output_tokens=event.output,
        total_only=event.total_only,
    )
    if usd is None:
        return
    entries = _build_turn_cost_entries(event, usd, session_id=session_id)
    if not entries:
        return
    raw_index = _ensure_index(state)
    for lookup_key, payload in entries:
        raw_index.pop(lookup_key, None)
        raw_index[lookup_key] = payload
    _prune_per_harness(raw_index, max_entries)


def _parse_msg_seed(seed: Any) -> tuple[tuple[str, str], dict[str, Any]] | None:
    if not isinstance(seed, Mapping):
        return None
    raw_h = seed["harness"] if "harness" in seed else seed.get("session_id")
    raw_mid = seed.get("msg_id")
    if not isinstance(raw_h, str) or not raw_h.strip() or not isinstance(raw_mid, str) or not raw_mid.strip():
        return None
    raw_usd = seed["usd"] if "usd" in seed else seed.get("cost_usd")
    if isinstance(raw_usd, bool) or not isinstance(raw_usd, (int, float)):
        return None
    usd_val = float(raw_usd)
    if not math.isfinite(usd_val) or usd_val < 0.0:
        return None
    raw_cids = seed["cids"] if "cids" in seed else seed.get("call_ids")
    if not isinstance(raw_cids, (list, tuple)):
        return None
    cids = list(dict.fromkeys(c.strip() for c in raw_cids if isinstance(c, str) and c.strip()))
    raw_model = seed.get("model")
    model = raw_model.strip() if isinstance(raw_model, str) and raw_model.strip() else "unknown"
    return (raw_h.strip(), raw_mid.strip()), {"usd": usd_val, "model": model, "cids": cids}


class TurnCostAccumulator:
    """Per-file turn cost tracker merging multi-line streaming message call_ids without double-counting."""

    def __init__(
        self,
        *,
        max_entries: int = CALL_COST_INDEX_MAX,
        msg_cache_limit: int = 256,
        seed: Any = None,
    ) -> None:
        self.max_entries = max(0, int(max_entries))
        self._msg_cache_limit = max(1, int(msg_cache_limit))
        self._by_msg: dict[tuple[str, str], dict[str, Any]] = {}
        self._keys_by_harness: dict[str, dict[str, None]] = {}
        self._indexed_ref: dict[str, Any] | None = None
        self._indexed_len: int = -1
        if (seeded := _parse_msg_seed(seed)) is not None:
            self._by_msg[seeded[0]] = seeded[1]

    def export_seed(self) -> dict[str, Any] | None:
        """Return the latest message-level cost/call_id state for persistence across polls."""
        if not self._by_msg:
            return None
        harness, msg_id = next(reversed(self._by_msg))
        ent = self._by_msg[(harness, msg_id)]
        return {
            "harness": harness,
            "msg_id": msg_id,
            "usd": round(float(ent["usd"]), 8),
            "model": str(ent["model"]),
            "cids": list(ent["cids"]),
        }

    def _write_entries(self, state: dict[str, Any], entries: list[tuple[str, dict[str, Any]]]) -> None:
        if not entries:
            return
        raw_index = _ensure_index(state)
        if raw_index is not self._indexed_ref or len(raw_index) != self._indexed_len:
            self._keys_by_harness = {}
            for key in raw_index:
                if isinstance(key, str):
                    self._keys_by_harness.setdefault(key.partition("|")[0], {})[key] = None
        for lookup_key, payload in entries:
            harness = lookup_key.partition("|")[0]
            h_keys = self._keys_by_harness.setdefault(harness, {})
            h_keys.pop(lookup_key, None)
            h_keys[lookup_key] = None
            raw_index.pop(lookup_key, None)
            raw_index[lookup_key] = payload
            while len(h_keys) > self.max_entries:
                old_key = next(iter(h_keys))
                h_keys.pop(old_key, None)
                raw_index.pop(old_key, None)
        self._indexed_ref = raw_index
        self._indexed_len = len(raw_index)

    def record(self, state: dict[str, Any], event: UsageEvent, *, session_id: str = "") -> None:
        """Record or merge `event`'s call_ids and turn cost into `state['recent_turn_costs']`."""
        msg_key = (event.harness, event.message_id) if event.message_id else None
        prev_peek = self._by_msg.get(msg_key) if msg_key is not None else None
        eff_model = (
            event.model
            if event.model and event.model != "unknown"
            else (str(prev_peek["model"]) if prev_peek is not None else event.model)
        )
        usd = compute_turn_tariff_cost_usd(
            eff_model,
            input_tokens=event.input,
            cache_write_tokens=event.cache_write,
            cache_read_tokens=event.cache_read,
            output_tokens=event.output,
            total_only=event.total_only,
        )
        if usd is None:
            return
        if msg_key is None:
            self._write_entries(state, _build_turn_cost_entries(event, usd, session_id=session_id))
            return
        prev = self._by_msg.pop(msg_key, None)
        merged_cids: list[str] = list(prev["cids"]) if prev is not None else []
        for raw_cid in event.call_ids:
            if isinstance(raw_cid, str) and (cid := raw_cid.strip()) and cid not in merged_cids:
                merged_cids.append(cid)
        eff_usd = max(float(prev["usd"]), usd) if prev is not None else usd
        self._by_msg[msg_key] = {"usd": eff_usd, "model": eff_model, "cids": merged_cids}
        while len(self._by_msg) > self._msg_cache_limit:
            self._by_msg.pop(next(iter(self._by_msg)))
        merged_event = replace(event, model=eff_model, call_ids=tuple(merged_cids))
        self._write_entries(state, _build_turn_cost_entries(merged_event, eff_usd, session_id=session_id))


def _resolve_lookup_key(
    harness: str, event_id: str, step_key: str, costs: Mapping[str, dict[str, Any]]
) -> str:
    cid, sep, _ = event_id.rpartition(":")
    if not sep:
        cid = event_id
    if cid and (call_key := f"{harness}|{cid}") in costs:
        return call_key
    if harness == "antigravity" and (step_lookup := f"antigravity|{step_key}") in costs:
        return step_lookup
    return ""


def attribute_outcomes_with_call_join(
    outcomes_state: Mapping[str, Any] | None,
    usage_state: Mapping[str, Any] | None,
    *,
    include_transcript_groups: bool = False,
) -> dict[str, Any]:
    """Match `step_ledger` entries against `recent_turn_costs` without double-counting `(lookup_key, kind)`."""
    step_ledger = outcomes_state.get("step_ledger") if isinstance(outcomes_state, Mapping) else None
    raw_costs = usage_state.get("recent_turn_costs") if isinstance(usage_state, Mapping) else None
    if not isinstance(step_ledger, Mapping) or not isinstance(raw_costs, Mapping):
        return {}
    costs = {
        k: parsed
        for k, v in raw_costs.items()
        if isinstance(k, str) and "|" in k and (parsed := _coerce_turn_cost_entry(v)) is not None
    }
    if not costs:
        return {}

    per_key_calls: dict[str, int] = {}
    per_key_weight: dict[str, float] = {}
    lookup_pair_weights: dict[str, dict[tuple[str, str], float]] = {}

    for step_key, raw_evs in step_ledger.items():
        if not isinstance(step_key, str) or ":" not in step_key or not isinstance(raw_evs, list):
            continue
        dedup = {
            str(it["event_id"]): str(it["key"])
            for it in raw_evs
            if isinstance(it, Mapping)
            and isinstance(it.get("event_id"), str)
            and it["event_id"]
            and isinstance(it.get("key"), str)
            and it["key"]
        }
        if not dedup:
            continue
        share = 1.0 / len(dedup)
        for event_id, out_key in dedup.items():
            harness, _, rest = out_key.partition("|")
            _model, _, kind = rest.partition("|")
            lookup_key = _resolve_lookup_key(harness, event_id, step_key, costs)
            if not lookup_key:
                continue
            per_key_calls[out_key] = per_key_calls.get(out_key, 0) + 1
            per_key_weight[out_key] = per_key_weight.get(out_key, 0.0) + share
            pair_map = lookup_pair_weights.setdefault(lookup_key, {})
            pair_map[(out_key, kind)] = pair_map.get((out_key, kind), 0.0) + share

    per_key_cost: dict[str, float] = {}
    per_key_tgroups: dict[str, dict[str, float]] = {}
    for lookup_key, pair_map in lookup_pair_weights.items():
        entry = costs[lookup_key]
        slice_usd = float(entry["usd"]) / max(1, int(entry["k"]))
        total_w = sum(pair_map.values())
        if total_w <= 0.0:
            continue
        for (out_key, _kind), pair_w in pair_map.items():
            part_usd = slice_usd * (pair_w / total_w)
            per_key_cost[out_key] = per_key_cost.get(out_key, 0.0) + part_usd
            if include_transcript_groups:
                harness, _, _ = out_key.partition("|")
                raw_m = entry.get("model")
                t_model = raw_m.strip() if isinstance(raw_m, str) and raw_m.strip() else "unknown"
                tg = f"{harness}|{t_model}"
                tmap = per_key_tgroups.setdefault(out_key, {})
                tmap[tg] = tmap.get(tg, 0.0) + part_usd

    out: dict[str, Any] = {}
    for out_key in sorted(per_key_calls):
        row_out: dict[str, Any] = {
            "matched_calls": per_key_calls[out_key],
            "matched_cost_usd": round(per_key_cost.get(out_key, 0.0), 8),
            "matched_weighted_steps": round(per_key_weight[out_key], 6),
        }
        if include_transcript_groups:
            raw_tg = per_key_tgroups.get(out_key, {})
            row_out["by_transcript_group"] = {tg: round(val, 8) for tg, val in sorted(raw_tg.items())}
        out[out_key] = row_out
    return out
