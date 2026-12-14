"""Antigravity-specific SessionStart sentinel detection and run_command payload helpers."""

from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Any, Mapping

from core.concise_rules import RULES_SENTINEL
from core.platform_io import extract_workspace_roots

AG_TRUNCATION_MARKER = "The tool's output was truncated due to being too long."
AG_ASYNC_LAUNCH_MARKER = "Tool is running as a background task with task id:"
AG_EXIT_CODE_RE = re.compile(r"^(?:Command exited with code (-?\d+)\.?|Exited with code (-?\d+)\.?)", re.MULTILINE)
AG_STEP_OUTPUT_RE = re.compile(
    r"((?:file://)?[^\s'\"<>]*(?:[/\\]\.system_generated[/\\]steps|[/\\]steps|(?<![/\\A-Za-z0-9_-])steps)[/\\](\d+)[/\\]output\.txt)"
)

_MAX_SENTINEL_READ_BYTES = 512 * 1024
_MAX_TRANSCRIPT_SCAN_BYTES = 2 * 1024 * 1024

__all__ = [
    "AG_ASYNC_LAUNCH_MARKER",
    "AG_EXIT_CODE_RE",
    "AG_STEP_OUTPUT_RE",
    "AG_TRUNCATION_MARKER",
    "extract_ag_command_body",
    "extract_antigravity_step_output_ref",
    "has_concise_rules_sentinel",
    "is_antigravity_async_launch",
    "is_antigravity_subagent_payload",
    "is_antigravity_truncated_output",
    "parse_antigravity_shell_result",
    "rewrite_antigravity_subagent_args",
    "should_downtier_antigravity_subagent",
]


def is_antigravity_async_launch(text: str) -> bool:
    """Return True when `text` is an Antigravity background-task launch notice."""
    return isinstance(text, str) and AG_ASYNC_LAUNCH_MARKER in text


def is_antigravity_truncated_output(text: str) -> bool:
    """Return True when `text` carries Antigravity's truncation notice or `steps/<idx>/output.txt` pointer."""
    return isinstance(text, str) and (AG_TRUNCATION_MARKER in text or bool(AG_STEP_OUTPUT_RE.search(text)))


def extract_antigravity_step_output_ref(text: str) -> tuple[str, int] | None:
    """Extract `(filesystem_path, step_idx)` from a truncated Antigravity `steps/<idx>/output.txt` pointer."""
    if not isinstance(text, str) or not (m := AG_STEP_OUTPUT_RE.search(text)):
        return None
    raw_ref, step_str = m.group(1), m.group(2)
    try:
        step_idx = int(step_str)
    except ValueError:
        return None
    if step_idx < 0:
        return None
    if raw_ref.startswith("file://"):
        rest = raw_ref[7:]
        if not rest.startswith("/") and "/" in rest:
            host, _, path_part = rest.partition("/")
            rest = f"/{path_part}" if host.lower() == "localhost" else f"//{host}/{path_part}"
        fs_path = re.sub(r"%([0-9A-Fa-f]{2})", lambda hx: chr(int(hx.group(1), 16)), rest)
        if len(fs_path) >= 3 and fs_path[0] == "/" and fs_path[1].isalpha() and fs_path[2] == ":":
            fs_path = fs_path[1:]
        return fs_path, step_idx
    return raw_ref, step_idx


def extract_ag_command_body(text: str) -> str:
    """Strip Antigravity's `Command exited with code 0.` header wrapper when present."""
    for sep in ("Command output:\r\n", "Command output:\n"):
        if sep in text:
            return text.split(sep, 1)[1]
    if (m := AG_EXIT_CODE_RE.search(text)) is not None:
        after = text[m.end() :].lstrip("\r\n")
        if after.startswith("Command output:"):
            return after[len("Command output:") :].lstrip("\r\n")
        return after
    return text


def _dict_output_of(data: Mapping[str, Any]) -> str | None:
    if isinstance((out := data.get("output")), str):
        return out
    parts = [s for k in ("stdout", "stderr") if isinstance((s := data.get(k)), str)]
    if parts:
        return "".join(parts)
    for k in ("text", "content"):
        if isinstance((v := data.get(k)), str):
            return v
    return None


def parse_antigravity_shell_result(
    raw_res: Any,
    error: Any = None,
    *,
    is_error: bool = False,
    from_result: bool = True,
) -> tuple[str | None, str]:
    """Parse Antigravity `PostToolUse` shell `result`/fallback into `(output_text, outcome)`."""
    err_str = error if isinstance(error, str) and error else None
    has_err = bool(is_error) or bool(error)
    if raw_res is None:
        if has_err:
            return err_str, "fail"
        return None, "unknown"
    if isinstance(raw_res, Mapping):
        out = _dict_output_of(raw_res)
        dict_err = raw_res.get("error")
        dict_err_str = dict_err if isinstance(dict_err, str) and dict_err else err_str
        if has_err or bool(raw_res.get("is_error")) or bool(dict_err):
            return (out if out is not None else dict_err_str), "fail"
        for ck in ("exit_code", "exitCode"):
            if ck in raw_res and isinstance((c := raw_res[ck]), int) and not isinstance(c, bool):
                return out, ("ok" if c == 0 else "fail")
        if out is None:
            return None, "unknown"
        return out, ("ok" if from_result else "unknown")
    if not isinstance(raw_res, str):
        return (err_str, "fail") if has_err else (None, "unknown")
    if has_err:
        return (raw_res if raw_res else (err_str or "")), "fail"
    if (m := AG_EXIT_CODE_RE.search(raw_res)) is not None:
        code_str = m.group(1) if m.group(1) is not None else m.group(2)
        if int(code_str) != 0:
            return raw_res, "fail"
        return extract_ag_command_body(raw_res), "ok"
    if is_antigravity_async_launch(raw_res):
        return raw_res, "ok"
    if from_result:
        return raw_res, "ok"
    return raw_res, "unknown"


def _file_contains_sentinel(path: Path, max_bytes: int) -> bool:
    try:
        if not path.is_file():
            return False
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size <= max_bytes:
                raw = fh.read(max_bytes)
            else:
                head = fh.read(max_bytes // 2)
                fh.seek(max(0, size - (max_bytes // 2)))
                raw = head + b"\n" + fh.read(max_bytes // 2)
        return RULES_SENTINEL in raw.decode("utf-8", errors="ignore")
    except OSError:
        return False


def has_concise_rules_sentinel(payload: Mapping[str, Any], *, home: Path | None = None) -> bool:
    """Return True when Antigravity instruction files or `transcriptPath` already carry `RULES_SENTINEL`."""
    eff_home = home or Path.home()
    candidates: list[Path] = [eff_home / ".gemini" / "GEMINI.md"]
    roots = list(extract_workspace_roots(payload))
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd.strip():
        clean_cwd = os.path.normpath(cwd.strip())
        if clean_cwd not in roots:
            roots.append(clean_cwd)
    for root in roots:
        rp = Path(root)
        candidates.extend((rp / "AGENTS.md", rp / "GEMINI.md", rp / ".agents" / "AGENTS.md"))
    seen: set[Path] = set()
    for path in candidates:
        if path in seen:
            continue
        seen.add(path)
        if _file_contains_sentinel(path, _MAX_SENTINEL_READ_BYTES):
            return True
    tr_raw = payload.get("transcriptPath") or payload.get("transcript_path")
    if isinstance(tr_raw, str) and tr_raw.strip():
        if _file_contains_sentinel(Path(tr_raw.strip()), _MAX_TRANSCRIPT_SCAN_BYTES):
            return True
    return False


def is_antigravity_subagent_payload(payload: Mapping[str, Any]) -> bool:
    """Return True when Antigravity hook payload belongs to a child subagent conversation."""
    root_id = payload.get("rootConversationId")
    conv_id = payload.get("conversationId") or payload.get("conversation_id")
    if not isinstance(root_id, str) or not root_id.strip():
        return False
    if not isinstance(conv_id, str) or not conv_id.strip():
        return False
    return root_id.strip() != conv_id.strip()


def should_downtier_antigravity_subagent(parent_model: str, target_model: str = "flash") -> bool:
    """Return True when down-tiering an unspecified `research` subagent will not upgrade `parent_model`."""
    if target_model not in ("flash", "flash_lite"):
        return False
    pm = re.sub(r"[^a-z0-9]+", "", (parent_model or "").strip().lower())
    if not pm or pm in ("unknown", "auto"):
        return True
    if "flashlite" in pm:
        return False
    if target_model == "flash":
        if "flashworker" in pm or ("flash" in pm and "pro" not in pm):
            return False
        if "hydrogen" in pm and any(lvl in pm for lvl in ("medium", "low")):
            return False
    return True


def _needs_research_model(entry: Mapping[str, Any]) -> bool:
    if entry.get("TypeName") != "research":
        return False
    m_upper, m_lower = entry.get("Model"), entry.get("model")
    if isinstance(m_upper, str) and m_upper.strip():
        return False
    if m_upper is not None and not isinstance(m_upper, str):
        return False
    return not (isinstance(m_lower, str) and m_lower.strip())


def rewrite_antigravity_subagent_args(
    args: Mapping[str, Any], *, target_model: str = "flash", parent_model: str = ""
) -> dict[str, Any] | None:
    """Return shallow `overwrite` dict setting `Model` on unspecified `research` entries, or None."""
    if not isinstance(args, Mapping) or not should_downtier_antigravity_subagent(parent_model, target_model):
        return None
    ow: dict[str, Any] = {}
    if _needs_research_model(args):
        ow["Model"] = target_model
    raw_subs = args.get("Subagents")
    if isinstance(raw_subs, list) and any(isinstance(it, Mapping) and _needs_research_model(it) for it in raw_subs):
        ow["Subagents"] = [
            ({**it, "Model": target_model} if isinstance(it, Mapping) and _needs_research_model(it) else it)
            for it in raw_subs
        ]
    return ow or None
