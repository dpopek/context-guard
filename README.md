# Context-Guard (v5.12.1)

Zero-prompt token and context optimizer for **Antigravity**, **Claude Code**, **Cursor IDE** and **OpenAI Codex** on macOS, Linux and Windows: guarded reads, outlines, reversible output spooling, compaction hints, cost telemetry. Pure Python 3.9+ stdlib.

## Multi-Harness Support Matrix

| Harness | Config | Hooks | Read Caps | Compaction | Status UI |
|---|---|---|---|---|---|
| **Google Antigravity** | `hooks.json` | `SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse` | `800` L (`45 KB`) | `O(delta)` `PreInvocation` (`125k` soft / `220k` hard) | IDE Bar & Panel |
| **Claude Code** | `~/.claude/settings.json` | `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `PostToolBatch`, `PreCompact`, `SessionEnd`, `UserPromptSubmit`, `statusLine` | `2,000` L (`80 KB`) | `autoCompactWindow` + `PreCompact` | `statusLine` HUD |
| **Cursor IDE** | `~/.cursor/hooks.json` | `preToolUse` (`cursor_pre_matcher`), `postToolUse`, `postToolUseFailure`, `preCompact` | `2,000` L (`80 KB`) | Native + `preCompact` | IDE Bar & Panel |
| **OpenAI Codex** | `~/.codex/hooks.json`, `config.toml` | `PreToolUse`, `PostToolUse`, `PreCompact` | `Bash` / `exec_command` | `model_auto_compact_token_limit` + `PreCompact` | `cg_status.py` |

## Machine-Artifact `AUTO-OUTLINE` & Unwrap (`PreToolUse`)

Code/Markdown reads never block; `cg-outline <path>` covers 21 exts (optional `tree-sitter-language-pack`); `AUTO-OUTLINE` unwraps bloated artifacts:

| Target | Trigger | Action |
|---|---|---|
| **Wrapped JSON MCP** (`.system_generated/steps/<N>/output.txt`) | `>= 16 KB` 1-line `"content"` | Unwraps `"content"` (`output_formatted.json`); redirects reads. |
| **Tabular Rows MCP** (`rows[]`) | `>= 16 KB` JSON `rows[]` | Unwraps to `output_formatted.json` (count, schema, 3 rows). |
| **Generic JSON List/Items** | `>= 16 KB` list / `items`/`results`/`values` | Unwraps to `output_formatted.json` (count, keys, preview). |
| **Integrations** (`integrations/atlassian_twg.py`) | `>= 6 KB` (`"atlassian_twg": "active"`) | Summarizes issue/doc JSON to sibling text files. |
| **Transcripts** (`.system_generated/logs/transcript*.jsonl`) | `>= 16 KB` unbounded or `> 8` L | Streams step index (`step_index`, `type`, `tools`, bytes). |

## Core Guard & Telemetry Layers

### 1. Read Ledger v2 & Silent `range_trim`
- Tracks 64 KB `SHA-256` (`10 MB`), clamped `[StartLine, EndLine]`, `confirm_tier`, shell follow-ups in `.context_guard_state.json` (`READ_LEDGER_SCHEMA = 2`).
- **Read Policy:** `"read_confirm_policy"` accepts `"strict"`/`"bounded"`/harness dict; unbounded Claude/Cursor reads skip `range_trim` so `Edit` keeps state.
- **Shadow Mode:** `"shadow"` logs counterfactual savings to `0o600` `telemetry/shadow.json`, invalidated on edit, compaction, or rewind.

### 2. Verified Policy API v1 & Security (`policies/api.py`, `policies/loader.py`)
- Normalizes MCP calls across Antigravity (`mcp_<server>_<tool>`), Claude/Codex (`mcp__<server>__<tool>`), Cursor (`MCP:<tool>`), `call_mcp_tool`.
- Loads verified packs from memory (`file_hashes` + `tree_sha256`) with Stage-2 scoped canonicalized fallbacks and `verify_security_policies_post_transform`.
- **Repeat-Block & Edit-Loop Guard (`policies/repeat_deny.py`):** 2nd same-rule deny in 600 s warns to stop; optional `shell_edit_guard` skips `.gitignore`/scratch paths unless `Edit` failed.
- **Hook-Thrash Guard (`policies/hook_thrash.py`):** 2nd post-edit commit/push hook rejection in 12 steps / 900 s emits a lossless `PostToolUse` hint and logs `hook_thrash_bounces` in `cg status`.
- **Fail-Closed:** Claude `>= 2.1.295` `"onFailure": "block"`; Cursor `"failClosed": true` (`NATIVE_FAIL_CLOSED_DRIFT`); Antigravity `exit 2`; Codex `[features].hooks = true`.

### 3. Guardrailed Quiet CLI Rewrites (`PreToolUse`)

Default `"auto"` and `"force"` apply strictly lossless output flags (including `npm install`/`ci --no-fund`, preserving npm's default audit) unless verbosity flags (`-v`/`--verbose`/`--tb=long`/`--tb=full`/`--no-quiet`) appear; `grep -r`/`find`/`tree` search-scope exclusions require explicit `"cli_rewrites": "scoped"`:

| Command | Injected Flags (Antigravity, Claude, Cursor) | Guardrails |
|---|---|---|
| `grep -r`/`grep -rn`, `find`, `tree` (`"scoped"`) | `-I --exclude-dir={...}` / pruned dirs / minified+lock exclusions | Opt-in `"cli_rewrites": "scoped"` only; skipped on `--include`/`--exclude` or lock target. |
| `pytest`, `poetry`/`uv run pytest` | `-q --tb=short --no-header` (`cd`/`export` aware) | Skipped on `-v`, `-q`, `--tb`, `--no-header`, `--`, pipes. |
| `git` (`status`/`diff`/`log`) | `-sb` / `--stat` / `--oneline -n 20` (`-C` & `--` aware) | Skipped on incompatible flags or user `lastUserInput` full-output request. |
| `cargo test` | `-q` (`cd <dir> &&` aware) | Skipped on verbosity flags, `--`, or pipes. |
| `vitest` | `--reporter=dot` | Skipped on output flags, `--`, or pipes. |
| `npm install`, `npm ci` | `--no-fund` (preserves npm's default audit) | Skipped on `--fund`, `--no-fund`, `--silent`, `-s`, `--json`, `--loglevel`. |
| Integrations | Opt-in rewriters via `integrations.*` | Off by default (`"atlassian_twg": "off"`, `"cursor_spool_mcp": "off"`). |

### 4. Auto-Compact Sensor & Preamble Attribution
- Scans `transcript*.jsonl` (`O(delta)`): `SENSOR` (`125k` Antigravity; `140k`–`260k` others, `-25%` churn), `HIGH-WATERMARK WARNING` (`175k`–`400k`; `512`/`1024 KB`), Plan (`30k`).
- **Cold Cache (`COLD CACHE`, `70k`–`150k`, `60`/`6` m):** Claude skips the hint at or above native `idleCompaction` (`CLAUDE_CODE_IDLE_COMPACT_MIN_TOKENS`, default `200k`) unless turned off.
- Splits `claude`/`codex` `(cli)`/`(desktop)` (`mcp:ccd_*`), scores `Recent (10)`, computes 30d `sunset_verdict`, prunes old cursors.
- **Budget Advisor (`cg budget`):** Audits preambles, MCPs and Claude cost drivers read-only (`measured`/`estimated`/`unavailable`); `--probe` runs opt-in stdio `tools/list`.

### 5. Reversible Output Spooling & Regret (`spool/`)
- **Opt-In Spooling:** `"output_spool": "active"` (`max_spool_entry_bytes` `4 MiB`) swaps `>= 12,288` B / `200`-line shell (MCP: bytes only) outputs for `<= 3,072` B summaries (`overwriteResult` on AG; `"shadow"` logs).
- **MCP `structuredContent` Bypass:** MCP responses carrying non-`None` `structuredContent` bypass spool replacement untouched in both `"active"` and `"shadow"` modes.
- **Recovery & GC:** Stores `sp_<12hex>.txt` (`source_sha256`, `blob_sha256`, `24h`/`64`/`32 MB` GC) across `available`/`evicting`/`evicted`/`corrupt`; checks fd SHA-256 off-lock.
- **Scoped Access & Spans:** `cg-spool`/MCP (`--workspace-root`) enforce `samefile()`; `spool/spans.py` tracks grep spans, source digests, verified turns, `ContextReceiptV1`.
- **Bounded `slice` & `grep`:** `cg-spool slice` supports `--byte-offset`/`--max-bytes` (`32 KiB` default cap, intra-line UTF-8 pagination) and `grep` supports `--max-bytes` (`32 KiB` default).

### 6. Evidence, Governor, Hardening & Conformance
- **Outcomes & 2026 Tariffs:** Joins costs by `call_id`/`step_idx` + `1/k` with tariffs & Antigravity aliases.
- **Ledger, Pilot & Governor:** Deduplicates `evidence_events.json`, verifies `evidence_report.json` gates, enforces breakers.
- **Explain, OTel & Hardening:** `cg explain <event-id>` inspects `ExplainContractV1`; `cg export --otel` emits OTLP/HTTP (`partialSuccess`); `cg eval --hardening-check` runs the hardening gates.
- **Platform & Conformance:** Freezes `POLICY_API_VERSION = 1` + 17 `CORE_SCHEMA_VERSIONS`; checked by `cg doctor --contracts` / `cg eval --conformance` (`offline_benchmarks_included`, `adapter_contract_only`).
- **`cg doctor` Diagnostics:** Reports hook registration separately from effective per-harness feature availability (`--contracts`, `--json`).

## Architecture

8-layer acyclic DAG with independent locks + `os.replace`. Module inventory and layer rules: [ARCHITECTURE.md](ARCHITECTURE.md).

## Installation & Multi-Harness Setup

Clone anywhere (`~/.gemini/config/plugins/context-guard` for Antigravity; `CONTEXT_GUARD_HOME` overrides):

```bash
CG_DIR=~/tools/context-guard  # or unpack dist/context-guard-v5.12.1.zip
git clone https://github.com/dpopek/context-guard.git "$CG_DIR"
python3 "$CG_DIR/bin/install_harnesses.py" --install  # hooks + advox.context-guard-statusbar-5.12.1
python3 "$CG_DIR/bin/install_harnesses.py" --status   # also: --dry-run, --pack-source <dir>, --uninstall
```

## CLI Reference

```bash
cg doctor --contracts --json                  # hook registration vs effective per-harness features & contracts
cg eval --conformance                         # 10 gates (--platform-matrix, --offline-replay)
cg eval --hardening-check                     # 8 gates (--governor-check, --cursor-conformance, --ledger-verify, --readiness, --save-gate, --pilot/--release --plan)
cg explain <event-id>                         # scrubbed spool lifecycle & tier (--json)
cg export --otel --output /tmp/otel.json      # off-hot-path OTLP/JSON (--ndjson, --endpoint)
cg session-cost <session-id>...                # calls, tokens, list-price USD (--json, --root DIR; exit 3 = id not found)
cg budget --preamble --mcp --recommendations  # passive audit (--probe --probe-timeout 3)
cg status --short                             # cg help [cmd], cg spool list --json, cg outline <file>
python3 "$CG_DIR/bin/cg_status.py" --short    # --claude-hud/--markdown/--json/--outcomes/--usage/--doctor/--replay/--benchmark/--public-json
python3 "$CG_DIR/bin/cg_status.py" --json --stats-path P --outcomes-path P --usage-path P --update-path P
cg-outline path/to/file.py                    # or python3 "$CG_DIR/bin/outline.py"
cg-spool slice <id> --byte-offset 0 --max-bytes 32768 --workspace .  # 32 KiB default cap, UTF-8 pagination
cg-spool grep <id> <pat> --max-bytes 32768 --workspace .             # 32 KiB default cap (--session)
cg-spool list --workspace . --json            # also: gc (--workspace/--workspace-root, --session)
```

## Configuration Reference (`~/.config/context-guard/config.json`)

Optional (`CONTEXT_GUARD_CONFIG_PATH`). Absent = universal optimizers only; malformed = scoped fail-closed.

| Key | Default | Description |
|---|---|---|
| `"read_confirm_policy"` | `"strict"` | `"strict"`/`"bounded"` or per-harness dict. |
| `"optimizers"` | `{"range_trim": "active", "auto_outline": "active", "cli_rewrites": "auto", "output_spool": "off", "subagent_model": "flash", "hook_thrash_guidance": "active"}` | `active`/`shadow`/`off` (`cli_rewrites` `"auto"`/`"scoped"`/`"force"`, opt `shell_edit_guard`, `subagent_model` `"flash"`/`"flash_lite"`/`"off"`, `hook_thrash_guidance` `"active"`/`"telemetry_only"`/`"off"`). |
| `"integrations"` | `{"atlassian_twg": "off", "cursor_spool_mcp": "off"}` | Opt-in adapters (`"active"`/`"off"`). |
| `"spool"` | `{"isolation": "workspace", "max_spool_entry_bytes": 4194304}` | `"workspace"`/`"session"`/`"global"` isolation, byte cap. |
| `"regret_window_steps"` | `2` | Regret window across steps. |
| `"policy_packs"` | `[]` | Verified Policy API v1 packs (`file_hashes`, `tree_sha256`, `scopes`). |
| `"model_labels"` | `{}` | Harness model overrides (`antigravity`, `claude`, `cursor`, `codex`). |
| `"workspace_root"` | `null` | Workspace root for packs/`InstallerHookSpec`. |
| `"repo_map_path"` | `null` | Repo map path for verified packs. |
| `"keepalive"` | `{"antigravity": {"mode": "off", ...}, "claude": {"mode": "off", "auth_mode": "api_key", "interval_seconds": 3000, "max_gap_seconds": 3480, "max_pings": 3, "min_context_tokens": 100000, "max_sessions": 3, "max_transcript_bytes": 536870912, "timeout_seconds": 45, "min_cache_read_ratio": 0.9, "max_cache_write_ratio": 0.25, "poll_seconds": 60}}` | Opt-in sidecar keep-alive (`"off"`/`"shadow"`/`"active"`); Antigravity `210s`/`300s`/`6`/`1800s`/`15s`. Claude `auth_mode`: `"api_key"` (default: requires `ANTHROPIC_API_KEY` or Bedrock/Vertex/Foundry env, strips `CLAUDE_CODE_OAUTH_TOKEN`) or `"any"`. Diag: `bin/cg_keepalive_sidecar.py --once`. |
| `"concise_rules"` | `"off"` | `"file"`: rules block or Antigravity `SessionStart` `injectSteps`; `"ab"`: Claude/Antigravity `SessionStart` A/B. |

## Running Tests

```bash
mypy core policies spool integrations hooks services evidence bin tests
pytest tests/ -q
```

## Roadmap & License

[ROADMAP.md](ROADMAP.md) · [MIT License](LICENSE).
