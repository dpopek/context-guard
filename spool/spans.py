"""Accurate grep span merging, raw source byte hashing, turn verification, and recovery outcome helpers."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any, Mapping, NamedTuple, Sequence

from core.contracts import OutcomeWindow
from core.platform_io import check_unsafe_link, coerce_float, coerce_int, now_iso

OUTCOMES_SCHEMA_VERSION, STEP_LEDGER_MAX_ENTRIES, ARCHIVED_STEP_KEYS_MAX = 4, 128, 512
RECOVERY_KEYS = ("none", "targeted", "full", "pending_or_unknown")
REGRET_KEYS = ("none", "suspected", "confirmed", "unknown")
EVIDENCE_KEYS = ("observed", "heuristic", "replay", "causal_ab")
OUTCOMES_DIM_KEYS = (("recovery", RECOVERY_KEYS), ("regret", REGRET_KEYS), ("evidence", EVIDENCE_KEYS))
_SPOOL_ID_RE = re.compile(r"^sp_[0-9a-f]{12}$")
_SPOOL_ID_TOKEN_RE = re.compile(r"\b(sp_[0-9a-f]{12})\b")
_BLOB_TOKEN_RE = re.compile(r"(sp_[0-9a-f]{12})\.txt(?![A-Za-z0-9_])")
_SELF_CLI_RE = re.compile(r"(?<![A-Za-z0-9_-])(?:cg-spool(?:\.(?:exe|cmd|bat))?|cg_spool\.py)(?![A-Za-z0-9_-])", re.I)
_EXIT_LINE_RE = re.compile(r"(?:^|\n)Exit code (-?\d+)\s*$")
_TRANSCRIPT_TAIL_BYTES = 65_536
_PENDING_META_KEYS = ("p_cid", "p_rec", "p_reg", "p_step")
DEFAULT_SPOOL_SLICE_MAX_BYTES: int = 32_768
MAX_SPOOL_SLICE_MAX_BYTES: int = 262_144
DEFAULT_SPOOL_GREP_MAX_BYTES: int = 32_768
DEFAULT_SPOOL_GREP_LINE_BYTES: int = 4_096


@dataclass(frozen=True)
class SpoolBytePage:
    """Intra-line byte offset and response byte cap for `slice_verified_lines`."""

    byte_offset: int = 0
    max_bytes: int = DEFAULT_SPOOL_SLICE_MAX_BYTES

if sys.platform == "win32":
    _O_FLAGS = os.O_BINARY
else:
    _O_FLAGS = os.O_NOFOLLOW


def merge_spans(spans: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sort and merge overlapping or adjacent half-open spans without bridging gaps."""
    norm = sorted((max(0, int(s)), max(0, int(e))) for s, e in spans if int(e) > max(0, int(s)))
    if not norm:
        return []
    merged: list[tuple[int, int]] = [norm[0]]
    for s, e in norm[1:]:
        prev_s, prev_e = merged[-1]
        if s <= prev_e:
            merged[-1] = (prev_s, max(prev_e, e))
        else:
            merged.append((s, e))
    return merged


def interval_union_bytes(spans: Sequence[tuple[int, int]]) -> int:
    """Compute unique covered bytes over possibly overlapping half-open spans."""
    return sum(e - s for s, e in merge_spans(spans))


def _line_byte_offsets(lines: Sequence[str]) -> tuple[list[int], list[int]]:
    offsets, lengths, cur = [], [], 0  # type: tuple[list[int], list[int], int]
    for line_text in lines:
        offsets.append(cur)
        blen = len(line_text.encode("utf-8"))
        lengths.append(blen)
        cur += blen + 1
    return offsets, lengths

def _line_span_bytes(offsets: Sequence[int], lengths: Sequence[int], start: int, end: int) -> tuple[int, int]:
    return (offsets[start], offsets[end - 1] + lengths[end - 1])


def compute_grep_span_metrics(lines: Sequence[str], match_windows: Sequence[tuple[int, int]]) -> dict[str, Any]:
    """Compute disjoint merged spans, envelope spans, unique bytes, and repeated context bytes."""
    n_lines = len(lines)
    valid = [(max(0, int(s)), min(n_lines, int(e))) for s, e in match_windows if min(n_lines, int(e)) > max(0, int(s))]
    if not valid:
        return {"merged_line_spans": [], "merged_byte_spans": [], "line_span": (0, 0), "byte_span": (0, 0), "unique_bytes": 0, "repeated_context_bytes": 0}
    offsets, lengths = _line_byte_offsets(lines)
    win_byte_spans = [_line_span_bytes(offsets, lengths, s, e) for s, e in valid]
    raw_window_bytes, unique_win_bytes = sum(e - s for s, e in win_byte_spans), interval_union_bytes(win_byte_spans)
    merged_line_spans = merge_spans(valid)
    merged_byte_spans = [_line_span_bytes(offsets, lengths, s, e) for s, e in merged_line_spans]
    return {
        "merged_line_spans": merged_line_spans, "merged_byte_spans": merged_byte_spans,
        "line_span": (merged_line_spans[0][0], merged_line_spans[-1][1]),
        "byte_span": (merged_byte_spans[0][0], merged_byte_spans[-1][1]),
        "unique_bytes": interval_union_bytes(merged_byte_spans),
        "repeated_context_bytes": max(0, raw_window_bytes - unique_win_bytes),
    }


def utf8_slice_window(raw: bytes, start_byte: int, max_bytes: int) -> tuple[int, int, bytes]:
    """Return `(actual_start, actual_end, slice_bytes)` on UTF-8 boundaries, advancing >= 1 codepoint."""
    n = len(raw)
    if n == 0:
        return 0, 0, b""
    eff_start = max(0, int(start_byte))
    if eff_start >= n:
        return n, n, b""
    actual_start = eff_start
    while actual_start > 0 and (raw[actual_start] & 0xC0) == 0x80:
        actual_start -= 1
    target_end = min(n, actual_start + max(1, int(max_bytes)))
    if target_end >= n:
        actual_end = n
    else:
        actual_end = target_end
        while actual_end > actual_start and (raw[actual_end] & 0xC0) == 0x80:
            actual_end -= 1
        if actual_end <= actual_start:
            actual_end = min(n, actual_start + 1)
            while actual_end < n and (raw[actual_end] & 0xC0) == 0x80:
                actual_end += 1
    return actual_start, actual_end, raw[actual_start:actual_end]


def utf8_clip_line(line_text: str, max_bytes: int, match_start: int = 0, match_end: int = 0) -> tuple[str, bool]:
    """Clip `line_text` around char span `[match_start, match_end)` within `max_bytes` UTF-8 bytes."""
    raw, eff_max = line_text.encode("utf-8"), max(1, int(max_bytes))
    if len(raw) <= eff_max:
        return line_text, False
    n = len(raw)
    s_idx = max(0, int(match_start))
    e_idx = max(s_idx, int(match_end))
    ms = len(line_text[:s_idx].encode("utf-8"))
    me = ms + len(line_text[s_idx:e_idx].encode("utf-8"))
    add_dots = eff_max > 12
    budget = (eff_max - 6) if add_dots else eff_max
    if (me - ms) >= budget:
        cand_start = ms
    else:
        cand_start = max(0, ms - (budget - (me - ms)) // 2)
        if cand_start + budget > n:
            cand_start = max(0, n - budget)
    ws, we, chunk = utf8_slice_window(raw, cand_start, budget)
    prefix = "..." if (add_dots and ws > 0) else ""
    suffix = "..." if (add_dots and we < n) else ""
    return f"{prefix}{chunk.decode('utf-8')}{suffix}", True


def _clip_ctx_seq(raw_seq: Sequence[str], eff_line_bytes: int) -> tuple[list[str], bool, int]:
    out: list[str] = []
    clipped, total_b = False, 0
    for raw_c in raw_seq:
        cc, was_c = utf8_clip_line(raw_c, eff_line_bytes)
        out.append(cc)
        clipped = clipped or was_c
        total_b += len(cc.encode("utf-8"))
    return out, clipped, total_b


def _pack_ctx_line(raw_line: str, dst: list[str], eff_line_bytes: int, rem: int) -> tuple[int, bool]:
    """Append clipped context line within remaining byte budget; return `(rem, clipped)`."""
    cc, was_c = utf8_clip_line(raw_line, eff_line_bytes)
    if (cb := len(cc.encode("utf-8"))) <= rem:
        dst.append(cc)
        return rem - cb, was_c
    if rem >= 16:
        cc2, _ = utf8_clip_line(raw_line, rem)
        if len(cc2.encode("utf-8")) <= rem:
            dst.append(cc2)
    return 0, True


def _pack_first_match_ctx(
    lines: Sequence[str], idx: int, eff_ctx: int, eff_line_bytes: int, rem: int,
) -> tuple[list[str], list[str], bool, int]:
    before_rev, after, ctx_clipped = [], [], False  # type: tuple[list[str], list[str], bool]
    for dist in range(1, eff_ctx + 1):
        for target_idx, dst in ((idx - dist, before_rev), (idx + dist, after)):
            if not (0 <= target_idx < len(lines)):
                continue
            rem, was_c = _pack_ctx_line(lines[target_idx], dst, eff_line_bytes, rem)
            ctx_clipped = ctx_clipped or was_c
            if rem == 0 and ctx_clipped:
                break
        if rem == 0 and ctx_clipped:
            break
    before = list(reversed(before_rev))
    total_b = sum(len(x.encode("utf-8")) for x in before) + sum(len(x.encode("utf-8")) for x in after)
    return before, after, ctx_clipped, total_b


def grep_lines_with_spans(
    lines: Sequence[str], rx: re.Pattern[str], max_matches: int, context_lines: int, *,
    max_bytes: int = DEFAULT_SPOOL_GREP_MAX_BYTES,
) -> tuple[list[dict[str, Any]], bool, dict[str, Any]]:
    """Run bounded regex search on lines and return `(matches, truncated, span_metrics)`."""
    eff_max, eff_ctx = max(1, min(200, int(max_matches))), max(0, min(10, int(context_lines)))
    eff_max_bytes = max(1, min(MAX_SPOOL_SLICE_MAX_BYTES, int(max_bytes)))
    eff_line_bytes = max(1, min(eff_max_bytes, DEFAULT_SPOOL_GREP_LINE_BYTES))
    truncated, used_bytes, matches, windows = False, 0, [], []  # type: tuple[bool, int, list[dict[str, Any]], list[tuple[int, int]]]
    for idx, line_text in enumerate(lines):
        if (m := rx.search(line_text)) is None:
            continue
        if len(matches) >= eff_max:
            truncated = True
            break
        clipped_line, line_clipped = utf8_clip_line(line_text, eff_line_bytes, m.start(), m.end())
        line_b = len(clipped_line.encode("utf-8"))
        if matches and used_bytes + line_b > eff_max_bytes:
            truncated = True
            break
        if not matches:
            before, after, ctx_clipped, ctx_b = _pack_first_match_ctx(lines, idx, eff_ctx, eff_line_bytes, max(0, eff_max_bytes - line_b))
            w_start, w_end = idx - len(before), idx + 1 + len(after)
        else:
            w_start, w_end = max(0, idx - eff_ctx), min(len(lines), idx + 1 + eff_ctx)
            before, b_clip, bb = _clip_ctx_seq(lines[w_start:idx], eff_line_bytes) if eff_ctx else ([], False, 0)
            after, a_clip, ab = _clip_ctx_seq(lines[idx + 1 : w_end], eff_line_bytes) if eff_ctx else ([], False, 0)
            ctx_clipped, ctx_b = (b_clip or a_clip), (bb + ab)
            if used_bytes + line_b + ctx_b > eff_max_bytes:
                truncated = True
                break
        if line_clipped or ctx_clipped:
            truncated = True
        used_bytes += line_b + ctx_b
        windows.append((w_start, w_end))
        matches.append({"line": idx + 1, "text": clipped_line, "before": before, "after": after})
    return matches, truncated, compute_grep_span_metrics(lines, windows)


def _normalize_span_list(raw: Any) -> list[tuple[int, int]] | None:
    if not isinstance(raw, (list, tuple)):
        return None
    out: list[tuple[int, int]] = []
    for item in raw:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            return None
        s, e = item[0], item[1]
        if isinstance(s, bool) or not isinstance(s, int) or isinstance(e, bool) or not isinstance(e, int) or s < 0 or e < s:
            return None
        out.append((int(s), int(e)))
    return out


def extract_optional_receipt_fields(row: Mapping[str, Any]) -> dict[str, Any]:
    """Extract and validate optional additive `ContextReceiptV1` fields when present."""
    extra: dict[str, Any] = {}
    for span_key in ("recovered_line_spans", "recovered_byte_spans"):
        if span_key in row and (parsed := _normalize_span_list(row.get(span_key))) is not None:
            extra[span_key] = parsed
    for int_key in ("recovered_context_bytes", "blob_bytes"):
        if isinstance((val := row.get(int_key)), int) and not isinstance(val, bool) and val >= 0:
            extra[int_key] = int(val)
    if isinstance((b_sha := row.get("blob_sha256")), str) and b_sha:
        extra["blob_sha256"] = b_sha
    return extra


def measure_raw_source_bytes(raw_text: str | bytes) -> tuple[str, int] | None:
    """Hash and size exact received UTF-8 bytes prior to newline normalization."""
    if isinstance(raw_text, bytes):
        try:
            decoded = raw_text.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return None
        return None if "\x00" in decoded else (hashlib.sha256(raw_text).hexdigest(), len(raw_text))
    if isinstance(raw_text, str) and "\x00" not in raw_text:
        try:
            encoded = raw_text.encode("utf-8", errors="strict")
        except UnicodeEncodeError:
            return None
        return hashlib.sha256(encoded).hexdigest(), len(encoded)
    return None


def _read_regular_tail_bytes(path: Path, max_bytes: int) -> tuple[bytes | None, bool]:
    if check_unsafe_link(path):
        return None, False
    try:
        l_st = os.lstat(str(path))
        if not stat.S_ISREG(l_st.st_mode) or l_st.st_size <= 0:
            return None, False
        fd = os.open(str(path), os.O_RDONLY | _O_FLAGS)
    except OSError:
        return None, False
    try:
        with os.fdopen(fd, "rb") as fh:
            f_st = os.fstat(fh.fileno())
            if not stat.S_ISREG(f_st.st_mode) or f_st.st_size <= 0:
                return None, False
            if (l_st.st_ino != 0 or f_st.st_ino != 0) and (f_st.st_dev, f_st.st_ino) != (l_st.st_dev, l_st.st_ino):
                return None, False
            if (trimmed := int(f_st.st_size) > max_bytes):
                fh.seek(int(f_st.st_size) - max_bytes)
            return fh.read(max_bytes), trimmed
    except OSError:
        return None, False


def _token_from_transcript_objs(objs: Sequence[Mapping[str, Any]]) -> str:
    for obj in reversed(objs):
        for sk in ("step_index", "stepIdx", "step", "turn_index"):
            sv = obj.get(sk)
            if isinstance(sv, int) and not isinstance(sv, bool) and sv >= 0:
                return f"s{sv}"
        for ik in ("turn_id", "turnId", "uuid", "id", "request_id", "call_id"):
            iv = obj.get(ik)
            if isinstance(iv, int) and not isinstance(iv, bool) and iv > 0:
                return str(iv)
            if isinstance(iv, str) and (cleaned := re.sub(r"[^A-Za-z0-9._:-]", "_", iv.strip())[:48]):
                return cleaned
    return f"n{len(objs)}"


def _verified_transcript_token(raw_path: str) -> str | None:
    if not raw_path.strip():
        return None
    raw_bytes, trimmed = _read_regular_tail_bytes(Path(raw_path.strip()).expanduser(), _TRANSCRIPT_TAIL_BYTES)
    if raw_bytes is None:
        return None
    if trimmed and b"\n" in raw_bytes:
        raw_bytes = raw_bytes.split(b"\n", 1)[1]
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    objs: list[Mapping[str, Any]] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            parsed = json.loads(line)
        except (ValueError, TypeError):
            return None
        if not isinstance(parsed, dict):
            return None
        objs.append(parsed)
    return _token_from_transcript_objs(objs) if objs else None


def resolve_verified_turn_key(payload: Mapping[str, Any], snap: Mapping[str, Any], sess_id: str) -> tuple[str, str]:
    """Resolve `(turn_correlation, turn_key)` strictly from verified native or transcript evidence."""
    clean_sess = str(sess_id or "default")
    if isinstance((rs := payload.get("stepIdx")), int) and not isinstance(rs, bool) and rs > 0:
        return "harness_native", f"{clean_sess}:step:{rs}"
    tid_raw = payload.get("turn_id") if payload.get("turn_id") is not None else payload.get("turnId")
    if isinstance(tid_raw, str) and tid_raw.strip():
        return "harness_native", f"{clean_sess}:turn:{' '.join(tid_raw.split())[:128]}"
    if isinstance(tid_raw, int) and not isinstance(tid_raw, bool) and tid_raw > 0:
        return "harness_native", f"{clean_sess}:turn:{tid_raw}"
    if isinstance((lsi := snap.get("last_step_index")), int) and not isinstance(lsi, bool) and lsi >= 0:
        return "transcript_derived", f"{clean_sess}:transcript_step:{lsi}"
    p_tr = payload.get("transcript_path") if isinstance(payload.get("transcript_path"), str) else payload.get("transcriptPath")
    tr_cand = p_tr if (isinstance(p_tr, str) and p_tr.strip()) else snap.get("transcript_path")
    if isinstance(tr_cand, str) and (token := _verified_transcript_token(tr_cand)) is not None:
        return "transcript_derived", f"{clean_sess}:transcript:{token}"
    snap_s = snap.get("auto_step_seq")
    seq = int(snap_s) if isinstance(snap_s, int) and not isinstance(snap_s, bool) and snap_s > 0 else 1
    return "unobserved", f"{clean_sess}:step:{max(1, seq)}"


def _payload_tool_name_and_input(payload: Mapping[str, Any]) -> tuple[str, Mapping[str, Any]]:
    tc = payload.get("toolCall")
    if isinstance(tc, Mapping):
        tn = str(payload.get("tool_name") or tc.get("name") or "")
        ti = payload.get("tool_input") if isinstance(payload.get("tool_input"), Mapping) else tc.get("args")
        return tn, ti if isinstance(ti, Mapping) else {}
    ti = payload.get("tool_input")
    return str(payload.get("tool_name") or ""), ti if isinstance(ti, Mapping) else {}


def extract_recovery_spool_id(payload: Mapping[str, Any]) -> str:
    """Extract a `sp_<12hex>` ID from a spool slice/grep/direct-read tool call payload."""
    tn, ti = _payload_tool_name_and_input(payload)
    args = ti.get("arguments") or ti.get("args") or ti if tn == "call_mcp_tool" else ti
    if isinstance(args, Mapping):
        raw_sid = str(args.get("spool_id") or "").strip()
        if _SPOOL_ID_RE.fullmatch(raw_sid):
            return raw_sid
    for key in ("file_path", "path", "Path", "AbsolutePath"):
        if isinstance((fp := ti.get(key)), str) and (m := _BLOB_TOKEN_RE.search(fp)):
            return m.group(1)
    rc = ti.get("command") or ti.get("cmd") or ti.get("CommandLine")
    cmd_text = rc if isinstance(rc, str) else (" ".join(str(x) for x in rc) if isinstance(rc, list) else "")
    if _SELF_CLI_RE.search(cmd_text) and (m := _SPOOL_ID_TOKEN_RE.search(cmd_text)):
        return m.group(1)
    if (m := _BLOB_TOKEN_RE.search(cmd_text)):
        return m.group(1)
    return ""


def _text_signals_spool_failure(text: str) -> bool:
    if not (stripped := text.strip()):
        return False
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, Mapping) and (obj.get("ok") is False or bool(obj.get("error"))):
                return True
        except (ValueError, TypeError):
            pass
    if (m := _EXIT_LINE_RE.search(stripped)) and int(m.group(1)) != 0:
        return True
    low = stripped.lower()
    return low.startswith("error:") or any(tok in low for tok in ("spool_corrupt", "integrity_mismatch", "unexpectedly_missing", "spool_evicted"))


def _response_indicates_failure(raw_resp: Any) -> bool:
    if isinstance(raw_resp, str):
        return _text_signals_spool_failure(raw_resp)
    if isinstance(raw_resp, list):
        return any(isinstance(b, Mapping) and isinstance(b.get("text"), str) and _text_signals_spool_failure(b["text"]) for b in raw_resp)
    if not isinstance(raw_resp, Mapping):
        return False
    if raw_resp.get("isError") is True or raw_resp.get("is_error") is True or raw_resp.get("ok") is False or raw_resp.get("error"):
        return True
    for ck in ("exit_code", "exitCode", "returncode"):
        if isinstance((code := raw_resp.get(ck)), int) and not isinstance(code, bool) and code != 0:
            return True
    if isinstance((content := raw_resp.get("content")), list) and _response_indicates_failure(content):
        return True
    return any(isinstance((v := raw_resp.get(k)), str) and _text_signals_spool_failure(v) for k in ("output", "stdout", "stderr", "text", "content"))


def _receipt_tail_has_failure(rcpt_path: Path, call_id: str, spool_id: str) -> bool:
    rcpt_bytes, trimmed = _read_regular_tail_bytes(rcpt_path, _TRANSCRIPT_TAIL_BYTES)
    if rcpt_bytes is None:
        return False
    if trimmed and b"\n" in rcpt_bytes:
        rcpt_bytes = rcpt_bytes.split(b"\n", 1)[1]
    for ln in rcpt_bytes.decode("utf-8", errors="ignore").splitlines():
        try:
            row = json.loads(ln) if ln.strip() else None
        except (ValueError, TypeError):
            continue
        if isinstance(row, Mapping) and row.get("event_type") == "spool_integrity_failure" and row.get("call_id") == call_id and (not spool_id or row.get("spool_id") == spool_id):
            return True
    return False


def _index_marks_unavailable(idx_path: Path, spool_id: str) -> bool:
    idx_bytes, _ = _read_regular_tail_bytes(idx_path, 4 * 1024 * 1024)
    if idx_bytes is None:
        return False
    try:
        idx = json.loads(idx_bytes.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, ValueError, TypeError):
        return False
    if not isinstance(idx, Mapping) or not isinstance((entries := idx.get("entries")), Mapping):
        return False
    ent = entries.get(spool_id)
    return not isinstance(ent, Mapping) or ent.get("state", "available") != "available"


def has_spool_integrity_failure(spool_id: str, call_id: str, spool_dir: Path) -> bool:
    """Return True when `spool_id` is unsafe, missing, corrupt/evicted, or recorded an integrity failure."""
    if not _SPOOL_ID_RE.fullmatch(spool_id):
        return False
    blob_path = spool_dir / f"{spool_id}.txt"
    if check_unsafe_link(spool_dir) or not spool_dir.is_dir() or check_unsafe_link(blob_path) or not blob_path.is_file():
        return True
    if _index_marks_unavailable(spool_dir / "spool_index.json", spool_id):
        return True
    return bool(call_id and _receipt_tail_has_failure(spool_dir / "receipts.jsonl", call_id, spool_id))

def _extract_payload_call_id(payload: Mapping[str, Any]) -> str:
    raw_tc = payload.get("toolCall")
    tc: Mapping[str, Any] = raw_tc if isinstance(raw_tc, Mapping) else {}
    for k in ("tool_use_id", "call_id", "tool_call_id", "callId"):
        if isinstance((v := payload.get(k)), str) and v.strip():
            return v.strip()
    return str(tc.get("id") or tc.get("callId") or "").strip()

def classify_post_tool_recovery_outcome(
    harness: str, payload: Mapping[str, Any], event_name: str = "PostToolUse", spool_dir: Path | None = None,
) -> tuple[bool, str]:
    """Classify `(succeeded, spool_id)` for PostToolUse / PostToolUseFailure recovery resolution."""
    sid = extract_recovery_spool_id(payload)
    if event_name == "PostToolUseFailure" or payload.get("is_error") is True or bool(payload.get("error")):
        return False, sid
    raw_resp = payload.get("tool_output") if harness == "cursor" else payload.get("tool_response", payload.get("tool_output", payload.get("result")))
    if harness == "cursor" and isinstance(raw_resp, str):
        try:
            raw_resp = json.loads(raw_resp)
        except (ValueError, TypeError):
            pass
    if _response_indicates_failure(raw_resp) or (spool_dir is not None and sid and has_spool_integrity_failure(sid, _extract_payload_call_id(payload), spool_dir)):
        return False, sid
    return True, sid


def select_spool_win_key(
    open_wins: Mapping[str, Any], session_id: str, spool_id: str, step_idx: int | None = None, call_id: str = "",
) -> str | None:
    """Pick at most one matching open `output_spool` window key for follow-up or resolution."""
    cands: list[tuple[tuple[int, int, int], str]] = []
    target_path = f"spool:{spool_id}" if spool_id else ""
    for idx, (wk, w) in enumerate(open_wins.items()):
        if not isinstance(w, Mapping) or w.get("session_id") != session_id or w.get("kind") != "output_spool":
            continue
        if target_path and w.get("target_path") != target_path:
            continue
        if step_idx is not None and step_idx > 0 and step_idx > int(w.get("expires_step", 0)):
            continue
        raw_wm = w.get("meta")
        wm: Mapping[str, Any] = raw_wm if isinstance(raw_wm, Mapping) else {}
        if call_id and wm.get("p_cid") != call_id:
            continue
        pref = 0 if wm.get("p_cid") else 1
        cands.append(((pref, int(w.get("step_idx", 0)), idx), str(wk)))
    return max(cands, key=lambda item: item[0])[1] if cands else None


def apply_pending_followup_meta(win: dict[str, Any], req: Mapping[str, Any]) -> None:
    """Attach bounded pending follow-up metadata (`p_cid`, `p_rec`, `p_reg`, `p_step`) onto a window."""
    wm = win.get("meta")
    meta = dict(wm) if isinstance(wm, Mapping) else {}
    meta["p_cid"] = str(req.get("call_id") or "")[:160]
    meta["p_rec"] = str(req.get("recovery") or "targeted")
    meta["p_reg"] = str(req.get("regret") or "none")
    raw_step = req.get("step_idx")
    meta["p_step"] = int(raw_step) if isinstance(raw_step, int) and not isinstance(raw_step, bool) else 0
    win["meta"] = meta


def clear_pending_followup_meta(win: dict[str, Any]) -> bool:
    """Remove pending follow-up keys from a window so it remains open for subsequent retries."""
    wm = win.get("meta")
    if not isinstance(wm, dict):
        return False
    removed = False
    for key in _PENDING_META_KEYS:
        if key in wm:
            wm.pop(key, None)
            removed = True
    return removed


def parse_ts_seconds(timestamp: str | None) -> float | None:
    """Parse ISO-8601 UTC timestamp string into epoch seconds or None."""
    if not isinstance(timestamp, str) or not timestamp.strip():
        return None
    try:
        return datetime.fromisoformat(timestamp.strip().replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None

def is_strictly_after_ts(created: Mapping[str, Any], rotated_at: str | None) -> bool:
    """Return True when `created` timestamp is strictly later than `rotated_at`."""
    if (rot_ep := parse_ts_seconds(rotated_at)) is None:
        return False
    if isinstance((c_ms := created.get("ts_ms")), int) and not isinstance(c_ms, bool) and c_ms > 0:
        return (c_ms / 1000.0) > rot_ep
    c_ep = parse_ts_seconds(created.get("timestamp"))
    return c_ep is not None and c_ep > rot_ep

def recovery_byte_spans(row: Mapping[str, Any]) -> Sequence[tuple[int, int]]:
    """Return detailed `recovered_byte_spans` when present, else legacy `(byte_span,)`."""
    if "recovered_byte_spans" in row and isinstance((spans := row.get("recovered_byte_spans")), (list, tuple)):
        return spans
    bs = row.get("byte_span")
    return ((int(bs[0]), int(bs[1])),) if isinstance(bs, (list, tuple)) and len(bs) == 2 else ()

def filter_lifecycle_events(
    source_rows: Sequence[Any], spool_id: str | None, window_seconds: float | None, eff_now: float,
) -> tuple[list[Any], dict[str, list[Any]]]:
    """Filter receipt rows by spool_id and time window while deduplicating non-empty event_id."""
    seen_ids, deduped, by_sid = set(), [], {}  # type: tuple[set[str], list[Any], dict[str, list[Any]]]
    for row in source_rows:
        if spool_id is not None and row["spool_id"] != spool_id:
            continue
        if window_seconds is not None:
            ep = parse_ts_seconds(row["timestamp"])
            if ep is None and row["ts_ms"] > 0:
                ep = float(row["ts_ms"]) / 1000.0
            if ep is None or (eff_now - ep) > window_seconds:
                continue
        if (eid := row["event_id"]):
            if eid in seen_ids:
                continue
            seen_ids.add(eid)
        deduped.append(row)
        by_sid.setdefault(row["spool_id"], []).append(row)
    return deduped, by_sid


def can_reuse_outcome_window(w: Mapping[str, Any], kind: str, step_idx: int, cm: Mapping[str, Any]) -> bool:
    """Return True when an existing open window may be overwritten instead of creating a sibling key."""
    if kind == "range_trim":
        return int(w.get("step_idx", -1)) == int(step_idx) and (w.get("meta") or {}) == cm
    if kind == "output_spool":
        cid = cm.get("call_id")
        return isinstance(cid, str) and bool(cid) and isinstance((wm := w.get("meta")), Mapping) and wm.get("call_id") == cid
    return True


def should_close_outcome_window(w: Mapping[str, Any], current_step: int | None, force_all: bool, rewind_step: int | None) -> bool:
    """Return True when an open window should expire, rewind-close, or stay open for an in-flight call."""
    if force_all or (rewind_step is not None and int(w.get("step_idx", 0)) >= rewind_step):
        return True
    if current_step is None or current_step < int(w.get("expires_step", 0)):
        return False
    raw_wm = w.get("meta")
    wm: Mapping[str, Any] = raw_wm if isinstance(raw_wm, Mapping) else {}
    return not (wm.get("p_rec") and current_step == int(w.get("expires_step", 0)) and int(wm.get("p_step") or 0) >= current_step)


def pop_spool_followup_in_state(open_wins: dict[str, Any], session_id: str, spool_id: str, step_idx: int) -> str | None:
    """Pop at most one matching open `output_spool` window and return its row key."""
    if (wk := select_spool_win_key(open_wins, session_id, spool_id, step_idx)) is None:
        return None
    return str(open_wins.pop(wk)["key"])


def mark_spool_followup_request_in_state(open_wins: dict[str, Any], session_id: str, spool_id: str, req: Mapping[str, Any]) -> bool:
    """Attach pending follow-up request metadata to one open `output_spool` window."""
    raw_step = req.get("step_idx")
    step_val = int(raw_step) if isinstance(raw_step, int) and not isinstance(raw_step, bool) else None
    if (wk := select_spool_win_key(open_wins, session_id, spool_id, step_val)) is None:
        return False
    apply_pending_followup_meta(open_wins[wk], req)
    return True


class SpoolWindowResolution(NamedTuple):
    """Resolved or cleared `output_spool` window state and credit-reversal metadata."""
    win_key: str
    recovery: str
    regret: str
    saved_bytes: int = 0
    harness: str = ""

def spool_window_reversal_meta(win: Mapping[str, Any]) -> tuple[int, str]:
    """Extract `(saved_bytes, harness)` from an `output_spool` window mapping."""
    wm: Mapping[str, Any] = raw_wm if isinstance((raw_wm := win.get("meta")), Mapping) else {}
    saved_bytes = int(raw_sb) if isinstance((raw_sb := wm.get("saved_bytes")), int) and not isinstance(raw_sb, bool) and raw_sb > 0 else 0
    harness = raw_h.strip() if isinstance((raw_h := wm.get("harness")), str) and raw_h.strip() else (str(win.get("key") or "").split("|", 1)[0] or "unknown")
    return saved_bytes, harness

def resolve_spool_window_in_state(
    open_wins: dict[str, Any], session_id: str, call_id: str, succeeded: bool, spool_id: str = "",
) -> SpoolWindowResolution | None:
    """Resolve or clear one pending `output_spool` window; returns `SpoolWindowResolution` on change."""
    cands = open_wins if call_id else {k: v for k, v in open_wins.items() if isinstance(v, Mapping) and isinstance((m := v.get("meta")), Mapping) and "p_rec" in m and not m.get("p_cid")}
    if (wk := select_spool_win_key(cands, session_id, spool_id, None, call_id)) is None:
        return None
    if succeeded:
        w = open_wins.pop(wk)
        wm: Mapping[str, Any] = raw_wm if isinstance((raw_wm := w.get("meta")), Mapping) else {}
        saved_bytes, harness = spool_window_reversal_meta(w)
        return SpoolWindowResolution(str(w["key"]), str(wm.get("p_rec") or "targeted"), str(wm.get("p_reg") or "none"), saved_bytes, harness)
    return SpoolWindowResolution("", "", "", 0, "") if clear_pending_followup_meta(open_wins[wk]) else None

def nni_int(val: Any) -> int:
    """Coerce `val` to a non-negative integer."""
    return max(0, coerce_int(val))

def _imap(raw: Any) -> dict[str, int]:
    return {k: nni_int(v) for k, v in raw.items() if isinstance(k, str)} if isinstance(raw, Mapping) else {}


def default_outcome_row() -> dict[str, Any]:
    """Return a clean initialized Schema v4 per-key outcomes row."""
    return {"total": 0, "applied": 0, "weighted_turns": 0.0, "archived_weighted_turns": 0.0, **{d: {k: 0 for k in ks} for d, ks in OUTCOMES_DIM_KEYS}}


def default_outcomes_dict() -> dict[str, Any]:
    """Return a clean initialized Schema v4 outcomes ledger dictionary."""
    return {
        "schema_version": OUTCOMES_SCHEMA_VERSION, "updated_at": now_iso(), "by_key": {}, "step_ledger": {},
        "archived_max_step_by_session": {}, "archived_step_keys": [], "open_windows": {},
        "unattributed_anon": {"total": 0, "by_key": {}}, "late_unattributed": {"total": 0, "by_key": {}},
    }


def normalise_outcome_row(src: Mapping[str, Any], v3: bool = False) -> dict[str, Any]:
    """Normalize one Schema v3 or v4 outcomes row safely."""
    row = default_outcome_row()
    row["total"], row["applied"] = nni_int(src.get("total")), nni_int(src.get("applied"))
    if v3:
        targ, full = nni_int(src.get("targeted_followup")), nni_int(src.get("full_bypass")) + nni_int(src.get("shell_bypass"))
        row["recovery"]["targeted"], row["recovery"]["full"] = targ, full
        row["regret"]["unknown"], row["regret"]["suspected"] = targ, full
        row["evidence"]["heuristic"], row["legacy_v3"] = targ + full, True
        return row
    for dim, keys in OUTCOMES_DIM_KEYS:
        if isinstance((rd := src.get(dim)), Mapping):
            row[dim] = {k: nni_int(rd.get(k)) for k in keys}
    for wk in ("archived_weighted_turns", "weighted_turns"):
        row[wk] = round(max(0.0, coerce_float(src.get(wk))), 6)
    return {**row, "legacy_v3": True} if src.get("legacy_v3") else row


def recompute_weighted_turns(state: dict[str, Any]) -> None:
    """Recompute active plus archived fractional weighted turns across `by_key`."""
    active: dict[str, float] = {}
    for evs in state["step_ledger"].values():
        share = 1.0 / len(evs) if evs else 0.0
        for item in evs:
            active[item["key"]] = active.get(item["key"], 0.0) + share
    for key, row in state["by_key"].items():
        row["weighted_turns"] = round(coerce_float(row.get("archived_weighted_turns")) + active.get(key, 0.0), 6)


def clean_trimmed_spans(raw: Any) -> list[list[int]]:
    """Normalize up to 8 valid 1-based inclusive `[start, end]` trimmed line spans."""
    if not isinstance(raw, (list, tuple)):
        return []
    return [
        [int(it[0]), int(it[1])] for it in raw
        if (isinstance(it, (list, tuple)) and len(it) >= 2 and isinstance(it[0], int) and not isinstance(it[0], bool)
            and isinstance(it[1], int) and not isinstance(it[1], bool) and 0 < it[0] <= it[1])
    ][:8]


def clean_outcome_meta(meta: Any) -> dict[str, Any]:
    """Sanitize up to 8 bounded scalar/span metadata entries on an open outcome window."""
    if not isinstance(meta, Mapping):
        return {}
    cleaned: dict[str, Any] = {}
    for k, v in meta.items():
        if not isinstance(k, str) or not k:
            continue
        if k == "trimmed_spans":
            if (spans := clean_trimmed_spans(v)):
                cleaned[k] = spans
        elif isinstance(v, (bool, int, str)):
            cleaned[k] = v[:160] if isinstance(v, str) else v
        elif isinstance(v, float) and math.isfinite(v):
            cleaned[k] = v
        if len(cleaned) >= 8:
            break
    return cleaned


def normalise_outcomes_ledger(raw: Any) -> dict[str, Any]:
    """Normalize a decoded Schema v3/v4 outcomes JSON object into Schema v4 defaults."""
    base = default_outcomes_dict()
    if not isinstance(raw, dict) or (ver := raw.get("schema_version")) not in (3, OUTCOMES_SCHEMA_VERSION):
        return base
    base["updated_at"] = ua if isinstance((ua := raw.get("updated_at")), str) and ua else base["updated_at"]
    if isinstance((rbk := raw.get("by_key")), dict):
        base["by_key"] = {str(k): normalise_outcome_row(v, ver == 3) for k, v in rbk.items() if isinstance(k, str) and isinstance(v, dict)}
    if ver == 3:
        return base
    for sk, evs in rs.items() if isinstance((rs := raw.get("step_ledger")), dict) else ():
        if isinstance(sk, str) and ":" in sk and isinstance(evs, list):
            if (d := {e: {"event_id": e, "key": k} for it in evs if isinstance(it, dict) and isinstance((e := it.get("event_id")), str) and e and isinstance((k := it.get("key")), str)}):
                base["step_ledger"][sk] = list(d.values())
    base["archived_max_step_by_session"] = {s: v for s, v in _imap(raw.get("archived_max_step_by_session")).items() if v > 0}
    if isinstance((ak := raw.get("archived_step_keys")), list):
        base["archived_step_keys"] = [x for x in ak if isinstance(x, str)][-ARCHIVED_STEP_KEYS_MAX:]
    if isinstance((ow := raw.get("open_windows")), dict):
        for wk, wv in ow.items():
            if isinstance(wk, str) and isinstance(wv, dict) and (p := OutcomeWindow.from_dict(wv, legacy_key=wk)):
                base["open_windows"][wk] = OutcomeWindow(p.session_id, p.key, p.target_path, p.kind, p.step_idx, p.expires_step, clean_outcome_meta(p.meta)).to_dict()
    for bn in ("unattributed_anon", "late_unattributed"):
        if isinstance((rb := raw.get(bn)), Mapping):
            base[bn] = {"total": nni_int(rb.get("total")), "by_key": _imap(rb.get("by_key"))}
    if base["step_ledger"]:
        recompute_weighted_turns(base)
    return base


def evict_step_ledger(state: dict[str, Any], max_entries: int = STEP_LEDGER_MAX_ENTRIES, max_archived_keys: int = ARCHIVED_STEP_KEYS_MAX) -> None:
    """Evict oldest step-ledger entries while archiving fractional weights and max step watermarks."""
    steps, ak = state["step_ledger"], state["archived_step_keys"]
    while len(steps) > max_entries:
        old_evs = steps.pop((old_key := next(iter(steps))))
        share = 1.0 / len(old_evs) if old_evs else 0.0
        for item in old_evs:
            r = state["by_key"].setdefault(item["key"], default_outcome_row())
            r["archived_weighted_turns"] = round(coerce_float(r.get("archived_weighted_turns")) + share, 6)
        sess, _, step_s = old_key.rpartition(":")
        if sess and step_s.isdigit() and (step_int := int(step_s)) > 0:
            state["archived_max_step_by_session"][sess] = max(nni_int(state["archived_max_step_by_session"].get(sess)), step_int)
            if old_key not in ak:
                ak.append(old_key)
                del ak[: max(0, len(ak) - max_archived_keys)]


def trim_window_overlaps(meta: Any, req_start: int, req_end: int | None, is_bypass: bool) -> bool:
    """Return True when a bypass or `[req_start, req_end]` read overlaps a recorded `range_trim` span."""
    if is_bypass:
        return True
    if not isinstance(meta, Mapping):
        return False
    spans = clean_trimmed_spans(meta.get("trimmed_spans"))
    ts, te = meta.get("trimmed_start"), meta.get("trimmed_end")
    if isinstance(ts, int) and not isinstance(ts, bool) and isinstance(te, int) and not isinstance(te, bool):
        spans.append([ts, te])
    r_lo = max(1, int(req_start))
    return any(s[1] >= s[0] > 0 and r_lo <= s[1] and (req_end is None or req_end == -1 or int(req_end) >= s[0]) for s in spans)
