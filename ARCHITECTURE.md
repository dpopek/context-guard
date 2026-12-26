# Context-Guard Architecture

Production code is an 8-layer acyclic import DAG: `core` -> `policies` -> `spool`/`integrations` -> `hooks` -> `services` -> `evidence` -> `bin`. `vscode-extension/` is the IDE status UI. Layer rules, hygiene and LOC ceilings: [AGENTS.md §2](AGENTS.md#2-architecture-runtime-compatibility--conciseness-gates), enforced by `tests/test_module_boundaries.py`. `tests/test_version_source.py` keeps this inventory complete.

## Core

| Module | Responsibility |
|---|---|
| `core/platform_io.py` | Cross-OS `flock`, atomic I/O, quarantine, `warn`. |
| `core/contracts.py` | `HARNESS_CAPABILITIES`, `PendingRead`, `PlannerMeta`, `SpoolDecision`. |
| `core/cold_cache.py` | Model-tiered `CompactionProfile` thresholds (Antigravity `125k`/`220k`, `6`m/`70k` cold-cache) & `/compact` hint. |
| `core/cli_rewrites.py` | Lossless CLI flag rewrites, multi-prefix peeling, `git -C` (`status`/`diff`/`log`), full-output intent detection. |
| `core/concise_rules.py` | Opt-in concise-response rules text, stable A/B arm, Claude & Antigravity `SessionStart` outputs. |
| `core/scrub.py` | Canonical PII, path, domain, artifact scrubber. |
| `core/shell_lexer.py` | Shell prep, segmentation, tokenization, unwrapping. |
| `core/markup_outliners.py` | Outliners for `.phtml`/`.vue`/`.xml`/`.md`/`.diff`/`.json`/`.yaml`. |

## Policies

| Module | Responsibility |
|---|---|
| `policies/api.py` | `POLICY_API_VERSION = 1`, `CORE_SCHEMA_VERSIONS`, contracts. |
| `policies/governor.py` | Governor modes, ceilings, persisted gate, breakers. |
| `policies/hook_thrash.py` | Domain-agnostic PostToolUse commit/push hook-thrash state machine. |
| `policies/loader.py` | Verified pack loader (`file_hashes`, `tree_sha256`). |
| `policies/repeat_deny.py` | Session-scoped repeat-deny escalation note (fail-open). |

## Spool and Integrations

| Module | Responsibility |
|---|---|
| `spool/receipts.py` | Workspace `samefile`, link checks, `receipts.jsonl`. |
| `spool/store.py` | Write-once blobs, UTF-8/byte guard, fd-safe GC, inspect. |
| `spool/gc.py` | Dedup blob verification, epoch/inode GC, orphan staging. |
| `spool/spans.py` | Grep span metrics, raw source digests, verified turn keys. |
| `spool/classifier.py` | Command signatures, verbose overrides, follow-ups. |
| `spool/mcp_server.py` | Dual-framed stdio MCP and `.cursor/mcp.json` sync. |
| `integrations/atlassian_twg.py` | Opt-in CLI rewriter & JSON summarizer (`"atlassian_twg"`). |
| `integrations/antigravity.py` | Antigravity `SessionStart` sentinel checks, `PostToolUse` `run_command` helpers & `invoke_subagent` down-tier rewriter. |
| `integrations/antigravity_keepalive.py` | Opt-in Antigravity keep-alive fuse state machine & locked registry. |
| `integrations/claude_keepalive.py` | Opt-in Claude keep-alive config, head/tail inspector, cache ratio gate & locked registry. |

## Hooks

| Module | Responsibility |
|---|---|
| `hooks/policy_engine.py` | Pack evaluation, canonical Pass-2 fallbacks, hooks. |
| `hooks/pre_tool_use.py` | Policy passes, `range_trim`, CLI rewrites, `invoke_subagent` down-tier, regret. |
| `hooks/pre_invocation.py` | Antigravity `SessionStart`, `O(delta)` scan, `125k`/`220k` compact sensor, probes; Claude cold-cache hint. |
| `hooks/pre_compact.py` | `PreCompact` read-cache, `shadow_spools`, policy reset. |
| `hooks/post_tool_use.py` | `PostToolUse`/`PostToolBatch` spooling, confirm, outcomes, hook-thrash. |
| `hooks/session_end.py` | Clears `pending_reads`, closes windows, unlocked end. |
| `hooks/harness_adapter.py` | 4-harness payload & spool normalization (`delete_file`). |
| `hooks/read_planner.py` | Pure `decide_file_read`, TOCTOU commits, unwrap plan. |
| `hooks/shell_parser.py` | Quiet CLI rewriter, `cg-outline` detector, read parser. |
| `hooks/session_lifecycle.py` | Checkpoint compaction & rewind state pruning. |
| `hooks/state_store.py` | State dir, subagents, `StatePersistenceError`, RO. |
| `hooks/file_io.py` | Streaming 64 KB `SHA-256` (`10 MB`), lines, `tail -n`. |
| `hooks/config.py` | Pure stat-keyed `config.json` loader & path resolver. |
| `hooks/drift_probe.py` | Claude CLI probe & security drift/corruption checks. |

Outliners and telemetry, also in `hooks/`:

| Module | Responsibility |
|---|---|
| `hooks/outline.py` | AST/regex/tree-sitter outliner across 21 exts (`<= 2 MB`). |
| `hooks/json_outliners.py` | Unwrappers for MCP JSON envelopes, rows, transcripts. |
| `hooks/telemetry_core.py` | Pure core for stats, daily rollups, `shadow` state. |
| `hooks/telemetry.py` | Locked shell for `stats.json`, `shadow.json`, slice caps. |
| `hooks/outcomes.py` | `O(1)` Outcomes v4 (`outcomes.json`), `WindowAction`. |
| `hooks/shell_output.py` | Shell stdout/stderr extraction & `stats.json` updates. |
| `hooks/model_identity.py` | Canonical model slugs (AG/Claude/Codex) & labels. |

## Services

| Module | Responsibility |
|---|---|
| `services/installer_service.py` | 4-harness installer/uninstaller with `RollbackJournal`. |
| `services/migration_guard.py` | `StagedPackTransaction`, rollback journal, preflight. |
| `services/harness_status.py` | Cycle-free status verifier & matcher merger. |
| `services/codex_toml.py` | Lexical TOML scanner for `~/.codex/config.toml`. |
| `services/instruction_block.py` | `cg*` PATH shims & managed instruction rule blocks. |
| `services/status_service.py` | Status line, Claude HUD, Markdown/JSON, doctor. |
| `services/explain_service.py` | Scrubbed intervention explainer (`ExplainContractV1`). |
| `services/export_service.py` | Off-hot-path stdlib OTLP/JSON & NDJSON exporter. |
| `services/replay_benchmark.py` | `--replay`, `--benchmark`, Schema v4 totals, hygiene. |
| `services/mcp_inventory.py` | Passive 4-harness MCP inventory, overlaps, `--probe`. |
| `services/budget_advisor.py` | Preamble measurements, `session_profiles`, advice. |
| `services/antigravity_cache.py` | Antigravity cache-loss causes, context bands. |
| `services/antigravity_steps.py` | Offline `steps/<stepIdx>/output.txt` measurement & `(conv_id, step_idx)` dedup for `token_usage.json`. |
| `services/cache_gaps.py` | Cache loss by idle gap. |
| `services/concise_ab.py` | Concise-rules A/B: per-session rows from Claude transcripts, arm report. |
| `services/cost_drivers.py` | Claude cost drivers per day: turn triggers, effort, recaps, idle compaction, subagent runs. |
| `services/cost_driver_report.py` | `cg budget` cost-driver figures, evidence-gated advice, LSP check, Markdown lines. |
| `services/token_usage.py` | Incremental reader (`token_usage.json` v3, retention). |
| `services/usage_retention.py` | Seals old cursors & prunes stale `seen_ids`. |
| `services/transcript_parsers.py` | Stateless parsers, `call_ids`/`step_idx`, UTC norm. |
| `services/call_correlation.py` | Per-`call_id`/`step_idx` turn cost index and `1/k` join. |
| `services/preamble_attribution.py` | Instruction sizing, CLI/Desktop split, 30d `sunset_verdict`. |
| `services/usage_report.py` | Formats token usage, cache share, preambles, sunset. |
| `services/outcomes_report.py` | Outcomes v4 & call/step-weighted cost attribution. |
| `services/tariffs.py` | 2026 tariffs, Antigravity aliases (`TARIFF_EFFECTIVE_DATE`). |
| `services/session_cost.py` | Per-session Claude cost from transcripts (tokens, input-equivalent, USD). |
| `services/keepalive_daemon.py` | Opt-in sidecar daemon polling idle state and sending keep-alive pings. |
| `services/claude_keepalive_daemon.py` | Opt-in Claude keep-alive runner (`--no-session-persistence`, `disableAllHooks`). |

## Evidence

| Module | Responsibility |
|---|---|
| `evidence/ledger.py` | Deduplicated `evidence_events.json`, static ceilings. |
| `evidence/metrics.py` | `Cost per Passed Run`, noise guard, CIs, matrix plan. |
| `evidence/runner.py` | Campaign controls, isolated executor, hardening gates. |
| `evidence/pilot_runner.py` | Pilot readiness, plans, `evidence_report.json` gate. |
| `evidence/conformance.py` | 4-harness matrix, `replay_governor_decisions`, conformance gates. |

## CLI (`bin/`)

Commands and flags: [README CLI Reference](README.md#cli-reference).

| Module | Responsibility |
|---|---|
| `bin/cg.py` | Unified `cg` subcommand dispatcher. |
| `bin/cg_eval.py` | Evidence, conformance and readiness CLI. |
| `bin/cg_explain.py` | Thin CLI for `cg explain <event-id>`. |
| `bin/cg_export.py` | Thin CLI for `cg export`. |
| `bin/cg_session_cost.py` | Thin CLI for `cg session-cost`. |
| `bin/cg_budget.py` | Budget advisor CLI. |
| `bin/cg_status.py` | Status CLI. |
| `bin/cg_spool.py` | Spool CLI and stdio MCP server. |
| `bin/install_harnesses.py` | Installer CLI. |
| `bin/outline.py` | CLI wrapper around `hooks/outline.py` (`cg-outline`). |
| `bin/update_check.py` | Non-blocking `origin` tag checker (`update.json`). |
| `bin/cg_keepalive_sidecar.py` | Thin CLI entrypoint for Antigravity keep-alive sidecar (`--once`). |

## IDE (`vscode-extension/`)

| Module | Responsibility |
|---|---|
| `vscode-extension/extension.js` | Status pill, 4s pulse, report panel, `update.lock` backoff. |
| `vscode-extension/view_model.js` | Normalization, `outputs_spooled`/`reliability_failures`, CSP. |
| `vscode-extension/updater.js` | Self-updater, dirty precheck, `git reset --keep`. |
| `vscode-extension/renderers.js` | Escaped tooltip Markdown, SVG donut HTML, reports. |
| `vscode-extension/cost_insights.js` | Non-counterfactual costs, 2026 tariffs & aliases. |
