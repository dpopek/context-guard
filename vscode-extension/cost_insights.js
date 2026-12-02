"use strict";

const ISO_DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
const INPUT_USD_PER_MILLION = 4.0;
const COST_BASIS_NOTE = "approx.: saved tokens × $4/M input (Claude Opus 5.5 list price), priced once";
const TARGET_WINDOW_DAYS = 30;
const CACHE_READ_PRICE_RATIO = 0.1;
const DENIAL_KINDS = new Set(["outline", "reread_block", "shell_block", "wide_followup"]);
const TARIFF_EFFECTIVE_DATE = "2026-11-19";
const COST_ATTRIBUTION_BASIS = "Exact per-call_id / Antigravity step_index turn cost attribution (1/k across parallel tool calls) when matched, with 1/k step-weighted budget-capped mean event cost fallback; non-causal approximation";

const OPUS_RATE = [15.0, 18.75, 1.5, 75.0];
const SONNET_RATE = [3.0, 3.75, 0.3, 15.0];
const FABLE_RATE = [8.0, 10.0, 0.8, 40.0];
const SOL_RATE = [2.0, 2.0, 0.1, 10.0];
const MODEL_TARIFFS_PER_M = {
  "claude-opus-5-5": [4.0, 5.0, 0.4, 20.0], "claude-opus-5": [5.0, 6.25, 0.5, 25.0], "claude-opus-4-8": [4.0, 5.0, 0.4, 20.0],
  "claude-opus-4-6": OPUS_RATE, "claude-opus-4-5": OPUS_RATE, "claude-opus-4-1": OPUS_RATE, "claude-opus-4": OPUS_RATE,
  "claude-sonnet-5-5": [2.0, 2.5, 0.1, 10.0], "claude-sonnet-5": [2.0, 2.5, 0.1, 10.0],
  "claude-sonnet-4-6": SONNET_RATE, "claude-sonnet-4-5": SONNET_RATE, "claude-sonnet-4": SONNET_RATE,
  "claude-haiku-5-5": [0.1, 0.125, 0.01, 0.5], "claude-haiku-4-5": [1.0, 1.25, 0.1, 5.0], "claude-3-5-haiku": [0.8, 1.0, 0.08, 4.0],
  "claude-fable-5-2": FABLE_RATE, "claude-fable-5-1": FABLE_RATE, "claude-fable-5": FABLE_RATE,
  "gpt-6.2-astra": [8.0, 8.0, 0.8, 40.0], "gpt-6-astra": [8.0, 8.0, 0.8, 40.0],
  "gpt-6.2-sol": SOL_RATE, "gpt-6.1-sol": SOL_RATE, "gpt-6-sol": SOL_RATE, "gpt-6-luna": [0.1, 0.1, 0.01, 0.5],
  "gpt-5.4": [2.5, 2.5, 0.25, 15.0], "gpt-5-mini": [0.25, 0.25, 0.025, 2.0], "gpt-5": [1.25, 1.25, 0.125, 10.0],
  "gpt-4.1-mini": [0.4, 0.4, 0.1, 1.6], "gpt-4.1": [2.0, 2.0, 0.5, 8.0], "gpt-4o-mini": [0.15, 0.15, 0.075, 0.6],
  "gpt-4o": [2.5, 2.5, 1.25, 10.0], "o4-mini": [1.1, 1.1, 0.275, 4.4], o3: [2.0, 2.0, 0.5, 8.0],
  "gemini-4-neon": [3.0, 3.0, 0.15, 15.0], "gemini-4-hydrogen": [1.5, 1.5, 0.075, 7.5],
  "gemini-4-carbon": [2.0, 2.0, 0.1, 10.0], "gemini-4-argon": [2.0, 2.0, 0.1, 10.0],
  "gemini-3.8-flash": [0.75, 0.75, 0.075, 3.75], "gemini-3.5-flash": [1.5, 1.5, 0.15, 9.0],
  "gemini-3.1-pro": [2.0, 2.0, 0.2, 12.0], "gemini-3-flash": [0.5, 0.5, 0.05, 3.0],
  "gemini-2.5-pro": [1.25, 1.25, 0.3125, 10.0], "gemini-2.5-flash": [0.3, 0.3, 0.075, 2.5],
};
const SORTED_PREFIXES = Object.keys(MODEL_TARIFFS_PER_M).sort((a, b) => b.length - a.length);
const PROVIDER_PREFIXES = ["models/", "anthropic/", "openai/", "google/"];
const MODEL_ALIASES = {
  gemini4neon: ["gemini-4-neon", "list_price"],
  gemini4hydrogen: ["gemini-4-hydrogen", "list_price"],
  gemini4carbon: ["gemini-4-carbon", "list_price"],
  gemini4argon: ["gemini-4-argon", "list_price"],
  "gemini-pro-orchestrator": ["gemini-4-carbon", "tier_alias"],
  orchestratorcarbon: ["gemini-4-carbon", "tier_alias"],
  orchestratorargon: ["gemini-4-carbon", "tier_alias"],
  "gemini-flash-worker-agy": ["gemini-3.5-flash", "tier_alias"],
  "codex-auto-review": ["gpt-6.1-sol", "tier_alias"],
  "claudesonnet4.6": ["claude-sonnet-4-6", "list_price"],
  "claudesonnet5.5": ["claude-sonnet-5-5", "list_price"],
  "claudeopus5.5": ["claude-opus-5-5", "list_price"],
  "claudehaiku5.5": ["claude-haiku-5-5", "list_price"],
  "claudefable5.2": ["claude-fable-5-2", "list_price"],
};
const SORTED_ALIASES = Object.keys(MODEL_ALIASES).sort((a, b) => b.length - a.length);
const HYPHENLESS_ALIASES = Object.fromEntries(
  Object.entries(MODEL_ALIASES).map(([k, v]) => [k.replace(/-/g, ""), v])
);
const SORTED_HYPHENLESS_ALIASES = Object.keys(HYPHENLESS_ALIASES).sort((a, b) => b.length - a.length);

function finiteNonNeg(value) {
  if (typeof value === "boolean") return 0;
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

function clampNonNegativeInt(value) { return Math.round(finiteNonNeg(value)); }
function round6(num) { return Number.isFinite(num) ? Math.round(num * 1000000) / 1000000 : 0; }

function estimateCostUsd(tokens, ratePerMillion = INPUT_USD_PER_MILLION) {
  return ((finiteNonNeg(tokens) / 1000000) * finiteNonNeg(ratePerMillion)).toFixed(2);
}

function parseIsoDayUtcMs(dayStr) {
  if (typeof dayStr !== "string" || !ISO_DAY_RE.test(dayStr)) return null;
  const ms = Date.parse(`${dayStr}T00:00:00Z`);
  return Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 10) === dayStr ? ms : null;
}

function dayDiffInclusive(since, until) {
  const s = parseIsoDayUtcMs(since);
  const u = parseIsoDayUtcMs(until);
  return s !== null && u !== null && u >= s ? Math.round((u - s) / 86400000) + 1 : 0;
}

function validIsoDayKeys(obj) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return [];
  return Object.keys(obj).filter((d) => parseIsoDayUtcMs(d) !== null && obj[d] && typeof obj[d] === "object" && !Array.isArray(obj[d])).sort();
}

function sumUsageWindow(usageByDay, usageDays, since, until) {
  let realInput = 0;
  let freshInput = 0;
  let totalCacheRead = 0;
  let events = 0;
  const byHarness = {};
  for (const day of usageDays) {
    if ((since && day < since) || (until && day > until)) continue;
    for (const [h, row] of Object.entries(usageByDay[day])) {
      if (!row || typeof row !== "object") continue;
      const inp = clampNonNegativeInt(row.input);
      const cw = clampNonNegativeInt(row.cache_write);
      const cr = clampNonNegativeInt(row.cache_read);
      const fresh = inp + cw;
      const hEntry = byHarness[h] || (byHarness[h] = { freshInput: 0, cacheRead: 0, weightedInput: 0 });
      hEntry.freshInput += fresh;
      hEntry.cacheRead += cr;
      freshInput += fresh;
      totalCacheRead += cr;
      realInput += fresh + cr;
      events += clampNonNegativeInt(row.events);
    }
  }
  for (const hEntry of Object.values(byHarness)) {
    hEntry.weightedInput = hEntry.freshInput + Math.round(hEntry.cacheRead * CACHE_READ_PRICE_RATIO);
  }
  const weightedRealInput = freshInput + Math.round(totalCacheRead * CACHE_READ_PRICE_RATIO);
  return { realInput, freshInput, weightedRealInput, events, byHarness };
}

function resolveModelTariffInfo(model) {
  if (typeof model !== "string") return { rates: null, canonical_model: null, precision: "unpriced" };
  let norm = model.trim().toLowerCase();
  for (const pfx of PROVIDER_PREFIXES) {
    if (norm.startsWith(pfx)) { norm = norm.slice(pfx.length); break; }
  }
  if (!norm || norm === "unknown") return { rates: null, canonical_model: null, precision: "unpriced" };
  if (Object.prototype.hasOwnProperty.call(MODEL_TARIFFS_PER_M, norm)) {
    return { rates: MODEL_TARIFFS_PER_M[norm], canonical_model: norm, precision: "list_price" };
  }
  for (const cand of SORTED_PREFIXES) {
    if (norm.startsWith(`${cand}-`) || norm.startsWith(`${cand}.`) || norm.startsWith(`${cand}:`)) {
      return { rates: MODEL_TARIFFS_PER_M[cand], canonical_model: cand, precision: "list_price" };
    }
  }
  for (const alias of SORTED_ALIASES) {
    if (norm.startsWith(alias)) {
      const [canonical, precision] = MODEL_ALIASES[alias];
      return { rates: MODEL_TARIFFS_PER_M[canonical], canonical_model: canonical, precision };
    }
  }
  const hyphenless = norm.replace(/-/g, "");
  for (const alias of SORTED_HYPHENLESS_ALIASES) {
    if (hyphenless.startsWith(alias)) {
      const [canonical, precision] = HYPHENLESS_ALIASES[alias];
      return { rates: MODEL_TARIFFS_PER_M[canonical], canonical_model: canonical, precision };
    }
  }
  return { rates: null, canonical_model: null, precision: "unpriced" };
}

function resolveModelTariff(model) {
  return resolveModelTariffInfo(model).rates;
}

function computeGroupCostMetrics(totals) {
  const out = {};
  if (!totals || typeof totals !== "object") return out;
  for (const [key, row] of Object.entries(totals)) {
    if (!key.includes("|") || !row || typeof row !== "object") continue;
    const events = clampNonNegativeInt(row.events);
    const rates = resolveModelTariff(key.slice(key.indexOf("|") + 1));
    if (!rates || events <= 0 || clampNonNegativeInt(row.total_only) >= events) {
      out[key] = { events, measuredCostUsd: null, meanEventCostUsd: null };
      continue;
    }
    const [pIn, pCw, pCr, pOut] = rates;
    const measured = (finiteNonNeg(row.input) * pIn + finiteNonNeg(row.cache_write) * pCw +
      finiteNonNeg(row.cache_read) * pCr + finiteNonNeg(row.output) * pOut) / 1000000.0;
    out[key] = { events, measuredCostUsd: measured, meanEventCostUsd: measured / events };
  }
  return out;
}

function isSupportedOutcomes(outcomes) {
  return Boolean(
    outcomes && typeof outcomes === "object" &&
    (outcomes.schema_version === undefined || outcomes.schema_version === 3 || outcomes.schema_version === 4) &&
    outcomes.by_key && typeof outcomes.by_key === "object"
  );
}

function computeSunsetVerdict(norm, tokenUsage, outcomes) {
  const usageByDay = tokenUsage && typeof tokenUsage.by_day === "object" && !Array.isArray(tokenUsage.by_day) ? tokenUsage.by_day : {};
  const usageDays = validIsoDayKeys(usageByDay);
  if (!usageDays.length) return null;
  const statsDays = validIsoDayKeys(norm.byDay);
  const byDayTotalEvents = sumUsageWindow(usageByDay, usageDays, "", null).events;
  let windowDays = 0, saved = 0, realInput = 0, freshInput = 0, weightedRealInput = 0, windowEvents = 0;
  let byHarness = {};
  if (statsDays.length) {
    const since = statsDays[0] > usageDays[0] ? statsDays[0] : usageDays[0];
    const until = statsDays[statsDays.length - 1] < usageDays[usageDays.length - 1] ? statsDays[statsDays.length - 1] : usageDays[usageDays.length - 1];
    if (since <= until) {
      windowDays = dayDiffInclusive(since, until);
      let savedBytesSum = 0;
      for (const d of statsDays) {
        if (d >= since && d <= until) {
          const sb = typeof norm.byDay[d].saved_bytes === "boolean" ? 0 : Number(norm.byDay[d].saved_bytes);
          if (Number.isFinite(sb)) savedBytesSum += Math.trunc(sb);
        }
      }
      saved = Math.floor(Math.max(0, savedBytesSum) / 4);
      ({ realInput, freshInput, weightedRealInput, events: windowEvents, byHarness } = sumUsageWindow(usageByDay, usageDays, since, until));
    }
  } else {
    const rawStart = tokenUsage && typeof tokenUsage.started_at === "string" ? tokenUsage.started_at.slice(0, 10) : "";
    const since = parseIsoDayUtcMs(rawStart) !== null ? rawStart : "";
    windowDays = since ? dayDiffInclusive(since, usageDays[usageDays.length - 1]) : 0;
    saved = Math.max(0, clampNonNegativeInt(norm.savedTokens) - clampNonNegativeInt(tokenUsage && tokenUsage.saved_tokens_at_start));
    const win = sumUsageWindow(usageByDay, usageDays, since, null);
    realInput = win.realInput;
    freshInput = win.freshInput;
    weightedRealInput = win.weightedRealInput;
    byHarness = win.byHarness;
    if (since) windowEvents = win.events;
  }
  let denials = 0, denialTokens = 0;
  if (isSupportedOutcomes(outcomes)) {
    const totals = tokenUsage && typeof tokenUsage.totals === "object" ? tokenUsage.totals : {};
    const callsByH = {}, cacheByH = {};
    for (const [tk, row] of Object.entries(totals)) {
      if (!row || typeof row !== "object") continue;
      const h = String(tk).split("|")[0];
      callsByH[h] = (callsByH[h] || 0) + clampNonNegativeInt(row.events);
      cacheByH[h] = (cacheByH[h] || 0) + clampNonNegativeInt(row.cache_read);
    }
    for (const [key, row] of Object.entries(outcomes.by_key)) {
      if (!row || typeof row !== "object") continue;
      const parts = String(key).split("|");
      if (!DENIAL_KINDS.has(parts[parts.length - 1])) continue;
      const cnt = clampNonNegativeInt(row.total) + clampNonNegativeInt(row.repeats);
      if (!cnt) continue;
      denials += cnt;
      if (callsByH[parts[0]] > 0 && cacheByH[parts[0]] > 0) {
        denialTokens += cnt * (cacheByH[parts[0]] / callsByH[parts[0]]) * CACHE_READ_PRICE_RATIO;
      }
    }
  }
  let roundedDenialTokens = Math.floor(denialTokens);
  if (windowEvents > 0 && windowEvents < byDayTotalEvents) {
    roundedDenialTokens = Math.floor((roundedDenialTokens * windowEvents) / byDayTotalEvents);
  }
  const statsSaved = {};
  let sumStatsSaved = 0;
  if (norm && norm.harnesses && typeof norm.harnesses === "object") {
    for (const [h, row] of Object.entries(norm.harnesses)) {
      const val = clampNonNegativeInt(row && row.savedTokens);
      if (val > 0) { statsSaved[h] = val; sumStatsSaved += val; }
    }
  }
  const perHarnessShare = {};
  for (const h of new Set([...Object.keys(byHarness), ...Object.keys(statsSaved)])) {
    const hu = byHarness[h] || { freshInput: 0, weightedInput: 0 };
    const rawHs = statsSaved[h] || 0;
    const hSaved = (saved <= 0 || sumStatsSaved <= 0) ? 0
      : (sumStatsSaved <= saved ? rawHs : Math.floor((rawHs * saved) / sumStatsSaved));
    const hFreshPct = hu.freshInput > 0 && hSaved > 0 ? Math.round((hSaved / (hu.freshInput + hSaved)) * 10000) / 100 : 0;
    perHarnessShare[h] = { saved: hSaved, fresh_input: hu.freshInput, weighted_input: hu.weightedInput, fresh_share_pct: hFreshPct };
  }
  const netSaved = saved - roundedDenialTokens;
  const denom = weightedRealInput + Math.max(0, netSaved);
  const netSharePct = denom > 0 ? Math.round((netSaved / denom) * 10000) / 100 : 0;
  const hasPositiveHarness = netSaved > 0 && Object.values(perHarnessShare).some(
    (r) => r.saved > 0 && r.fresh_input > 0 && (r.saved / (r.fresh_input + r.saved)) * 100 >= 0.5
  );
  const status = windowDays < TARGET_WINDOW_DAYS ? "collecting_30d_window"
    : netSharePct >= 0.5 ? "net_positive"
    : hasPositiveHarness ? "partial_coverage_positive" : "sunset_candidate";
  return {
    windowDays, targetDays: TARGET_WINDOW_DAYS, netSaved, netSharePct, freshInput, weightedRealInput,
    perHarnessShare, denials, denialTokens: roundedDenialTokens, status,
  };
}

function coerceTurnCostEntry(entry) {
  if (!entry || typeof entry !== "object" || Array.isArray(entry) || typeof entry.usd !== "number") return null;
  const usd = entry.usd;
  if (!Number.isFinite(usd) || usd < 0) return null;
  const k = typeof entry.k === "number" && Number.isInteger(entry.k) && entry.k >= 1 ? entry.k : 1;
  const model = typeof entry.model === "string" && entry.model.trim() ? entry.model.trim() : "unknown";
  return { usd: Math.round(usd * 1e8) / 1e8, k, model };
}

function resolveLookupKey(harness, eventId, stepKey, costs) {
  const idx = eventId.lastIndexOf(":");
  const cid = idx >= 0 ? eventId.slice(0, idx) : eventId;
  if (cid && Object.prototype.hasOwnProperty.call(costs, `${harness}|${cid}`)) return `${harness}|${cid}`;
  if (harness === "antigravity" && Object.prototype.hasOwnProperty.call(costs, `antigravity|${stepKey}`)) return `antigravity|${stepKey}`;
  return "";
}

function attributeOutcomesWithCallJoin(outcomes, tokenUsage) {
  const stepLedger = outcomes && typeof outcomes.step_ledger === "object" ? outcomes.step_ledger : null;
  const rawCosts = tokenUsage && typeof tokenUsage.recent_turn_costs === "object" ? tokenUsage.recent_turn_costs : null;
  if (!stepLedger || !rawCosts) return {};
  const costs = {};
  for (const [k, v] of Object.entries(rawCosts)) {
    const parsed = k.includes("|") ? coerceTurnCostEntry(v) : null;
    if (parsed) costs[k] = parsed;
  }
  if (!Object.keys(costs).length) return {};
  const perKeyCalls = {}, perKeyWeight = {}, lookupPairWeights = {};
  for (const [stepKey, rawEvs] of Object.entries(stepLedger)) {
    if (!stepKey.includes(":") || !Array.isArray(rawEvs)) continue;
    const dedup = {};
    for (const it of rawEvs) {
      if (it && typeof it === "object" && typeof it.event_id === "string" && it.event_id && typeof it.key === "string" && it.key) {
        dedup[it.event_id] = it.key;
      }
    }
    const entries = Object.entries(dedup);
    if (!entries.length) continue;
    const share = 1.0 / entries.length;
    for (const [eventId, outKey] of entries) {
      const p1 = outKey.indexOf("|");
      const h = p1 >= 0 ? outKey.slice(0, p1) : outKey;
      const p2 = p1 >= 0 ? outKey.indexOf("|", p1 + 1) : -1;
      const kind = p2 >= 0 ? outKey.slice(p2 + 1) : "";
      const lk = resolveLookupKey(h, eventId, stepKey, costs);
      if (!lk) continue;
      perKeyCalls[outKey] = (perKeyCalls[outKey] || 0) + 1;
      perKeyWeight[outKey] = (perKeyWeight[outKey] || 0) + share;
      const pm = lookupPairWeights[lk] || (lookupPairWeights[lk] = {});
      const pKey = `${outKey}\0${kind}`;
      pm[pKey] = (pm[pKey] || 0) + share;
    }
  }
  const perKeyCost = {}, perKeyTgroups = {};
  for (const [lk, pm] of Object.entries(lookupPairWeights)) {
    const entry = costs[lk];
    const sliceUsd = entry.usd / Math.max(1, entry.k);
    const totalW = Object.values(pm).reduce((a, b) => a + b, 0);
    if (!(totalW > 0)) continue;
    for (const [pKey, pairW] of Object.entries(pm)) {
      const outKey = pKey.slice(0, pKey.indexOf("\0"));
      const partUsd = sliceUsd * (pairW / totalW);
      perKeyCost[outKey] = (perKeyCost[outKey] || 0) + partUsd;
      const p1 = outKey.indexOf("|");
      const h = p1 >= 0 ? outKey.slice(0, p1) : outKey;
      const tg = `${h}|${entry.model}`;
      const tm = perKeyTgroups[outKey] || (perKeyTgroups[outKey] = {});
      tm[tg] = (tm[tg] || 0) + partUsd;
    }
  }
  const out = {};
  for (const outKey of Object.keys(perKeyCalls).sort()) {
    const rawTg = perKeyTgroups[outKey] || {};
    const byTranscriptGroup = Object.fromEntries(
      Object.entries(rawTg).map(([tg, val]) => [tg, Math.round(val * 1e8) / 1e8])
    );
    out[outKey] = {
      matchedCalls: perKeyCalls[outKey],
      matchedCostUsd: Math.round((perKeyCost[outKey] || 0) * 1e8) / 1e8,
      matchedWeightedSteps: round6(perKeyWeight[outKey]),
      byTranscriptGroup,
    };
  }
  return out;
}

function rowAttributionMethod(matchedCalls, remainingW, canFallback, unpriced) {
  if (matchedCalls > 0) return remainingW > 0 && canFallback ? "mixed_call_id_and_step_weighted" : "call_id_joined";
  if (unpriced) return "unpriced";
  return remainingW > 0 && canFallback ? "step_weighted_fallback" : "none";
}

function summarizeOutcomesCostImpact(outcomes, tokenUsage) {
  const base = {
    costImpactLabel: "Estimated Cost Impact (non-counterfactual)", tariff_effective_date: TARIFF_EFFECTIVE_DATE,
    basis: COST_ATTRIBUTION_BASIS, causal_ab: { status: "not_run" }, attribution_method: "none",
    matched_calls: 0, matched_cost_usd: 0, weighted_intervention_steps: 0,
    estimated_associated_model_cost_usd: null, budget_capped: false, unpriced: false, by_key: {},
  };
  if (!isSupportedOutcomes(outcomes)) return base;
  const metrics = computeGroupCostMetrics(tokenUsage && tokenUsage.totals);
  const callJoined = attributeOutcomesWithCallJoin(outcomes, tokenUsage);
  const rawRows = {}, matchedByTgroup = {}, fallbackByGroup = {}, activeGroups = new Set();
  let totalWeighted = 0, totalMatchedCalls = 0, totalMatchedCost = 0, anyUnpriced = false;
  for (const key of Object.keys(outcomes.by_key).sort()) {
    const row = outcomes.by_key[key];
    if (!row || typeof row !== "object") continue;
    const parts = String(key).split("|");
    const gKey = `${parts[0] || "unknown"}|${parts[1] || "unknown"}`;
    const w = round6(finiteNonNeg(row.weighted_turns));
    totalWeighted += w;
    const ji = callJoined[key];
    const matchedCalls = ji ? ji.matchedCalls : 0, matchedCost = ji ? ji.matchedCostUsd : 0;
    const rawRem = ji ? round6(Math.max(0, w - ji.matchedWeightedSteps)) : w;
    const remW = rawRem > 1e-5 ? rawRem : 0;
    totalMatchedCalls += matchedCalls;
    totalMatchedCost += matchedCost;
    const g = metrics[gKey], unpriced = resolveModelTariff(parts[1] || "unknown") === null;
    if (unpriced && matchedCalls === 0) anyUnpriced = true;
    const canFallback = Boolean(g && g.meanEventCostUsd !== null && !unpriced);
    const fallbackUsd = remW > 0 && canFallback ? remW * g.meanEventCostUsd : 0;
    const isPriced = matchedCalls > 0 || canFallback;
    const byTg = ji && Object.keys(ji.byTranscriptGroup).length ? ji.byTranscriptGroup : (matchedCost > 0 ? { [gKey]: matchedCost } : {});
    if (isPriced) {
      activeGroups.add(gKey);
      for (const [tg, tgUsd] of Object.entries(byTg)) {
        activeGroups.add(tg);
        matchedByTgroup[tg] = (matchedByTgroup[tg] || 0) + tgUsd;
      }
      fallbackByGroup[gKey] = (fallbackByGroup[gKey] || 0) + fallbackUsd;
    }
    rawRows[key] = {
      gKey, w, matchedCalls, matchedCost, byTg, fallbackUsd, isPriced,
      unpriced: unpriced && matchedCalls === 0, method: rowAttributionMethod(matchedCalls, remW, canFallback, unpriced),
    };
  }
  const tMAlpha = {}, fAlpha = {};
  let anyCapped = false;
  for (const gKey of activeGroups) {
    const tSum = matchedByTgroup[gKey] || 0, fSum = fallbackByGroup[gKey] || 0;
    const measured = metrics[gKey] ? metrics[gKey].measuredCostUsd : null;
    if (measured !== null) {
      if (tSum > measured && tSum > 0) { tMAlpha[gKey] = measured / tSum; fAlpha[gKey] = fSum > 0 ? 0 : 1; }
      else { tMAlpha[gKey] = 1; fAlpha[gKey] = fSum > 0 ? Math.min(1, Math.max(0, measured - tSum) / fSum) : 1; }
    } else { tMAlpha[gKey] = 1; fAlpha[gKey] = 1; }
    if (tMAlpha[gKey] < 1 || (fSum > 0 && fAlpha[gKey] < 1)) anyCapped = true;
  }
  let pricedSum = 0, hasPriced = false;
  const activeMethods = new Set();
  for (const [key, entry] of Object.entries(rawRows)) {
    let est = null, capped = false;
    if (entry.isPriced) {
      let matchedEst = 0;
      for (const [tg, tgUsd] of Object.entries(entry.byTg)) {
        const ma = tMAlpha[tg] !== undefined ? tMAlpha[tg] : 1;
        matchedEst += tgUsd * ma;
        if (ma < 1) capped = true;
      }
      const fa = fAlpha[entry.gKey] !== undefined ? fAlpha[entry.gKey] : 1;
      if (entry.fallbackUsd > 0 && fa < 1) capped = true;
      est = round6(matchedEst + entry.fallbackUsd * fa);
      pricedSum += est;
      hasPriced = true;
    }
    if (entry.method !== "none" && entry.method !== "unpriced") activeMethods.add(entry.method);
    base.by_key[key] = {
      weighted_intervention_steps: entry.w, estimated_associated_model_cost_usd: est, budget_capped: capped,
      unpriced: entry.unpriced, attribution_method: entry.method, matched_calls: entry.matchedCalls,
      matched_cost_usd: Math.round(entry.matchedCost * 1e8) / 1e8,
    };
  }
  base.attribution_method = activeMethods.size === 0 ? (anyUnpriced ? "unpriced" : "none")
    : activeMethods.size === 1 ? [...activeMethods][0] : "mixed_call_id_and_step_weighted";
  base.matched_calls = totalMatchedCalls;
  base.matched_cost_usd = Math.round(totalMatchedCost * 1e8) / 1e8;
  base.weighted_intervention_steps = round6(totalWeighted);
  base.estimated_associated_model_cost_usd = hasPriced ? round6(pricedSum) : null;
  base.budget_capped = anyCapped;
  base.unpriced = anyUnpriced;
  return base;
}

module.exports = {
  ISO_DAY_RE, INPUT_USD_PER_MILLION, COST_BASIS_NOTE, TARGET_WINDOW_DAYS, CACHE_READ_PRICE_RATIO, DENIAL_KINDS,
  TARIFF_EFFECTIVE_DATE, COST_ATTRIBUTION_BASIS, finiteNonNeg, clampNonNegativeInt, estimateCostUsd,
  parseIsoDayUtcMs, dayDiffInclusive, validIsoDayKeys, sumUsageWindow, resolveModelTariff, resolveModelTariffInfo,
  computeSunsetVerdict, summarizeOutcomesCostImpact,
};
