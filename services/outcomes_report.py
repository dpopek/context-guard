"""Outcomes Schema v4 cost attribution (per-call_id join + step-weighted fallback) and Markdown rendering."""

from __future__ import annotations

import math
from typing import Any, Mapping

from services.call_correlation import attribute_outcomes_with_call_join
from services.tariffs import TARIFF_EFFECTIVE_DATE, attribute_turn_cost, resolve_model_tariff

COST_ATTRIBUTION_BASIS = (
    "Exact per-call_id / Antigravity step_index turn cost attribution (1/k across parallel tool calls) "
    "when matched, with 1/k step-weighted budget-capped mean event cost fallback; non-causal approximation"
)


def _safe_nonneg_float(val: Any) -> float:
    try:
        num = float(val or 0.0)
    except (TypeError, ValueError):
        return 0.0
    return max(0.0, num) if math.isfinite(num) else 0.0


def _pct_label(part: int, total: int) -> str:
    return f"{round(part * 100 / total)}%" if total > 0 else "n/a"


def _row_attribution_method(
    matched_calls: int, remaining_w: float, can_fallback: bool, unpriced: bool
) -> str:
    if matched_calls > 0:
        return "mixed_call_id_and_step_weighted" if (remaining_w > 0.0 and can_fallback) else "call_id_joined"
    if unpriced:
        return "unpriced"
    return "step_weighted_fallback" if (remaining_w > 0.0 and can_fallback) else "none"


def _overall_attribution_method(per_key_out: Mapping[str, Mapping[str, Any]]) -> str:
    if not per_key_out:
        return "none"
    methods = {str(row.get("attribution_method") or "none") for row in per_key_out.values()}
    active = methods - {"none", "unpriced"}
    if not active:
        return "unpriced" if "unpriced" in methods else "none"
    if active == {"call_id_joined"}:
        return "call_id_joined"
    if active == {"step_weighted_fallback"}:
        return "step_weighted_fallback"
    return "mixed_call_id_and_step_weighted"


def compute_associated_model_costs(
    outcomes_state: Mapping[str, Any] | None,
    usage_state: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Compute dimensionless step weights, call-joined USD, and budget-capped fallback cost per row."""
    by_key = outcomes_state.get("by_key") if isinstance(outcomes_state, Mapping) else {}
    if not isinstance(by_key, Mapping):
        by_key = {}
    totals = usage_state.get("totals") if isinstance(usage_state, Mapping) else {}
    attributed = attribute_turn_cost(totals if isinstance(totals, Mapping) else {})
    call_joined = attribute_outcomes_with_call_join(outcomes_state, usage_state, include_transcript_groups=True)

    raw_rows: dict[str, dict[str, Any]] = {}
    matched_by_tgroup: dict[str, float] = {}
    fallback_by_group: dict[str, float] = {}
    active_groups: set[str] = set()
    total_weighted = 0.0
    total_matched_calls = 0
    total_matched_cost = 0.0

    for key, row in sorted(by_key.items()):
        if not isinstance(key, str) or not isinstance(row, Mapping):
            continue
        harness, _, rest = key.partition("|")
        model, _, _kind = rest.partition("|")
        group_key = f"{harness or 'unknown'}|{model or 'unknown'}"
        w_steps = round(_safe_nonneg_float(row.get("weighted_turns")), 6)
        total_weighted += w_steps

        join_info = call_joined.get(key)
        matched_calls = int(join_info["matched_calls"]) if join_info else 0
        matched_cost = float(join_info["matched_cost_usd"]) if join_info else 0.0
        matched_w = float(join_info["matched_weighted_steps"]) if join_info else 0.0
        raw_rem = round(max(0.0, w_steps - matched_w), 6)
        remaining_w = raw_rem if raw_rem > 1e-5 else 0.0

        total_matched_calls += matched_calls
        total_matched_cost += matched_cost

        g_info = attributed.get(group_key)
        raw_mean = g_info.get("mean_event_cost_usd") if g_info else None
        mean_ev = float(raw_mean) if isinstance(raw_mean, (int, float)) and not isinstance(raw_mean, bool) else None
        unpriced_model = resolve_model_tariff(model) is None
        can_fallback = (mean_ev is not None) and (not unpriced_model)
        fallback_usd = (remaining_w * mean_ev) if (remaining_w > 0.0 and mean_ev is not None and not unpriced_model) else 0.0
        is_priced_row = (matched_calls > 0) or can_fallback
        raw_usd: float | None = (matched_cost + fallback_usd) if is_priced_row else None
        raw_tg = join_info.get("by_transcript_group") if join_info else None
        by_tg: dict[str, float] = (
            {str(tg): float(val) for tg, val in raw_tg.items()}
            if isinstance(raw_tg, Mapping) and raw_tg
            else ({group_key: matched_cost} if matched_cost > 0.0 else {})
        )

        if is_priced_row:
            active_groups.add(group_key)
            for tg, tg_usd in by_tg.items():
                active_groups.add(tg)
                matched_by_tgroup[tg] = matched_by_tgroup.get(tg, 0.0) + tg_usd
            fallback_by_group[group_key] = fallback_by_group.get(group_key, 0.0) + fallback_usd

        method = _row_attribution_method(matched_calls, remaining_w, can_fallback, unpriced_model)
        raw_rows[key] = {
            "group_key": group_key,
            "weighted_intervention_steps": w_steps,
            "matched_calls": matched_calls,
            "matched_cost_usd": matched_cost,
            "by_tg": by_tg,
            "fallback_usd": fallback_usd,
            "is_priced": is_priced_row,
            "raw_cost_usd": raw_usd,
            "unpriced": unpriced_model and matched_calls == 0,
            "attribution_method": method,
        }

    groups: dict[str, dict[str, Any]] = {}
    t_m_alpha: dict[str, float] = {}
    f_alpha_map: dict[str, float] = {}
    any_capped = False
    for group_key in sorted(active_groups):
        t_sum = matched_by_tgroup.get(group_key, 0.0)
        f_sum = fallback_by_group.get(group_key, 0.0)
        raw_sum = t_sum + f_sum
        measured = (attributed.get(group_key) or {}).get("measured_cost_usd")
        if measured is not None:
            meas_f = float(measured)
            if t_sum > meas_f and t_sum > 0.0:
                m_alpha = meas_f / t_sum
                f_alpha = 0.0 if f_sum > 0.0 else 1.0
            else:
                m_alpha = 1.0
                rem_budget = max(0.0, meas_f - t_sum)
                f_alpha = min(1.0, rem_budget / f_sum) if f_sum > 0.0 else 1.0
        else:
            m_alpha, f_alpha = 1.0, 1.0
        capped_g = (m_alpha < 1.0) or (f_sum > 0.0 and f_alpha < 1.0)
        if capped_g:
            any_capped = True
        t_m_alpha[group_key] = m_alpha
        f_alpha_map[group_key] = f_alpha
        eff_alpha = ((t_sum * m_alpha + f_sum * f_alpha) / raw_sum) if raw_sum > 0.0 else 1.0
        groups[group_key] = {
            "measured_cost_usd": round(float(measured), 6) if measured is not None else None,
            "raw_sum_usd": round(raw_sum, 6),
            "alpha": eff_alpha,
            "budget_capped": capped_g,
        }

    per_key_out: dict[str, dict[str, Any]] = {}
    priced_total = 0.0
    has_priced = False
    for key, entry in raw_rows.items():
        g_key = entry["group_key"]
        raw_usd = entry["raw_cost_usd"]
        row_capped = False
        if entry["is_priced"]:
            matched_est = 0.0
            for tg, tg_usd in entry["by_tg"].items():
                ma = t_m_alpha.get(tg, 1.0)
                matched_est += tg_usd * ma
                if ma < 1.0:
                    row_capped = True
            fa = f_alpha_map.get(g_key, 1.0)
            if entry["fallback_usd"] > 0.0 and fa < 1.0:
                row_capped = True
            est_val = round(matched_est + entry["fallback_usd"] * fa, 6)
            priced_total += est_val
            has_priced = True
            est_usd: float | None = est_val
        else:
            est_usd = None
        per_key_out[key] = {
            "weighted_intervention_steps": entry["weighted_intervention_steps"],
            "raw_cost_usd": round(raw_usd, 6) if raw_usd is not None else None,
            "estimated_associated_model_cost_usd": est_usd,
            "budget_capped": row_capped,
            "unpriced": entry["unpriced"],
            "attribution_method": entry["attribution_method"],
            "matched_calls": entry["matched_calls"],
            "matched_cost_usd": round(entry["matched_cost_usd"], 8),
        }

    return {
        "tariff_effective_date": TARIFF_EFFECTIVE_DATE,
        "basis": COST_ATTRIBUTION_BASIS,
        "causal_ab": {"status": "not_run"},
        "attribution_method": _overall_attribution_method(per_key_out),
        "matched_calls": total_matched_calls,
        "matched_cost_usd": round(total_matched_cost, 8),
        "weighted_intervention_steps": round(total_weighted, 6),
        "estimated_associated_model_cost_usd": round(priced_total, 6) if has_priced else None,
        "budget_capped": any_capped,
        "by_key": per_key_out,
        "groups": groups,
    }


def _dim_int(row: Mapping[str, Any], dim: str, field: str) -> int:
    sub = row.get(dim)
    if isinstance(sub, Mapping):
        try:
            return max(0, int(sub.get(field) or 0))
        except (TypeError, ValueError):
            return 0
    return 0


def _format_cost_cell(cost_row: Mapping[str, Any]) -> str:
    est_usd = cost_row.get("estimated_associated_model_cost_usd")
    if est_usd is not None:
        tags: list[str] = []
        method = cost_row.get("attribution_method")
        if method == "call_id_joined":
            tags.append("call_id")
        elif method == "mixed_call_id_and_step_weighted":
            tags.append("mixed")
        if cost_row.get("budget_capped"):
            tags.append("capped")
        return f"${float(est_usd):.4f}" + (f" ({', '.join(tags)})" if tags else "")
    return "n/a (unpriced)" if cost_row.get("unpriced") else "—"


def render_outcomes_report(
    ledger: Mapping[str, Any],
    usage_state: Mapping[str, Any] | None = None,
    *,
    receipt_summary: Mapping[str, Any] | None = None,
) -> str:
    """Render Schema v4 Markdown table of outcomes and estimated associated model costs (no paths)."""
    lines = ["# 🛡️ Context-Guard Intervention Outcomes", ""]
    by_key = ledger.get("by_key") if isinstance(ledger, Mapping) else {}
    if not isinstance(by_key, Mapping) or not by_key:
        lines.append("No interventions recorded yet.")
    else:
        costs = compute_associated_model_costs(ledger, usage_state)
        lines.append(
            "| Harness | Model | Kind | Interventions | Targeted recovery | Full recovery | "
            "Suspected regret | Confirmed regret | Weighted steps | Est. associated model cost |"
        )
        lines.append("|---|---|---|---:|---:|---:|---:|---:|---:|---:|")
        for key in sorted(by_key):
            row = by_key[key]
            if not isinstance(row, Mapping):
                continue
            harness, _, rest = key.partition("|")
            model, _, kind = rest.partition("|")
            total = max(0, int(row.get("total") or 0))
            rec_t = _dim_int(row, "recovery", "targeted")
            rec_f = _dim_int(row, "recovery", "full")
            reg_s = _dim_int(row, "regret", "suspected")
            reg_c = _dim_int(row, "regret", "confirmed")
            if kind in ("outline", "outline_pull", "output_spool") or any((rec_t, rec_f, reg_s, reg_c)):
                cols = [f"{c:,} ({_pct_label(c, total)})" for c in (rec_t, rec_f, reg_s, reg_c)]
            else:
                cols = ["—", "—", "—", "—"]
            cost_row = costs["by_key"].get(key) or {}
            w_steps = float(cost_row.get("weighted_intervention_steps") or 0.0)
            lines.append(
                "| "
                + " | ".join([harness, model, kind, f"{total:,}", *cols, f"{w_steps:.2f}", _format_cost_cell(cost_row)])
                + " |"
            )
        unattr = (ledger.get("unattributed_anon") or {}).get("total", 0) if isinstance(ledger, Mapping) else 0
        late = (ledger.get("late_unattributed") or {}).get("total", 0) if isinstance(ledger, Mapping) else 0
        if unattr or late:
            lines.append(f"\n_Unattributed interventions: {int(unattr):,} · Late post-archive: {int(late):,}_")
        lines.append(f"\n_Basis: {COST_ATTRIBUTION_BASIS}_")
        lines.append(
            f"_Attribution: {costs['attribution_method']} ({costs['matched_calls']:,} matched calls, "
            f"${costs['matched_cost_usd']:.4f}) · Causal A/B: {costs['causal_ab']['status']} · "
            f"Tariff date: {TARIFF_EFFECTIVE_DATE}_"
        )
    if isinstance(receipt_summary, Mapping):
        rc_tot = max(0, int(receipt_summary.get("receipt_count") or 0))
        rc_cr = max(0, int(receipt_summary.get("created_count") or 0))
        rc_ver = max(0, int(receipt_summary.get("delivery_verified_count") or 0))
        rc_rec = max(0, int(receipt_summary.get("recovery_count") or 0))
        rc_fail = max(0, int(receipt_summary.get("integrity_failures") or 0))
        lines.append(
            f"\n_Spool Receipts & Integrity: {rc_tot:,} total · {rc_cr:,} created · "
            f"{rc_ver:,} delivery_verified · {rc_rec:,} recovery · {rc_fail:,} integrity_failures_"
        )
    lines.append("")
    schema_v = ledger.get("schema_version", 4) if isinstance(ledger, Mapping) else 4
    upd = (ledger.get("updated_at") or "never") if isinstance(ledger, Mapping) else "never"
    lines.append(f"_Schema: v{schema_v} · updated: {upd}_")
    return "\n".join(lines) + "\n"
