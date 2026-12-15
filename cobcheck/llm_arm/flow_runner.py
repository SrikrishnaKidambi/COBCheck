"""
cobcheck/llm_arm/flow_runner.py
─────────────────────────────────
The `llm-flow-only` arm (extra arm, decision D3 in CLAUDE.md): an LLM reads
one program at a time (copybooks inlined) and lists the personal-data flows
it can see from a source field to a sink. No GDPR article is attached, so
this arm is the LLM counterpart of `deterministic-flow-only` (Arm 2).

Also holds the shared helpers the LLM-only runner imports:
_find_cobol_files, _search_paths, _build_bundle, _say.

Bundle format
─────────────
Each line the LLM sees carries a prefix telling it where the line lives:
    "  123| ..."        line 123 of the program file itself
    "[CVCUS01Y:7] ..."  line 7 of copybook CVCUS01Y
Blank lines (incl. comment lines, which normalize_fixed_format blanks) are
dropped to save tokens; the prefixes keep line numbers exact.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sys
import time
from pathlib import Path
from typing import Optional

from ..parser.copybook_resolver import CopybookResolver, _inline_copy_statements
from ..sources import expand_search_paths, find_cobol_files
from .client import GROQ_SETTINGS, LlmArmCallError, call_groq_json

logger = logging.getLogger("cobcheck.llm_arm")

# Bump whenever FLOW_SYSTEM_PROMPT or the bundle format changes: it is part
# of the cache key and of the output metadata.
FLOW_PROMPT_VERSION = "flow-v1"

CACHE_DIR = Path(".cobcheck_llm_cache/flow")

SINK_KINDS = ("logging", "file_storage", "database", "network_transfer",
              "messaging", "content_or_service")

FLOW_SYSTEM_PROMPT = (
    "You are a static-analysis assistant reading raw COBOL source. You are "
    "given ONE program with its copybooks expanded inline. You have NOT been "
    "given any data-flow graph; trace field movements yourself.\n\n"
    "Task: list every flow of personal data (any information relating to an "
    "identified or identifiable natural person: names, identifiers, contact "
    "details, dates of birth, account or card numbers, health data, etc.) "
    "from the field where it is declared or read into the program, to a sink.\n\n"
    "Sink kinds (use exactly one of these strings): "
    + ", ".join(SINK_KINDS) + ".\n"
    "  logging = DISPLAY, or a write to a log/audit/report file or TD queue\n"
    "  file_storage = WRITE/REWRITE to a file, or a CICS TS queue\n"
    "  database = EXEC SQL INSERT/UPDATE, IMS/DL-I writes\n"
    "  network_transfer = transfer to an external system or endpoint\n"
    "  messaging = MQ / message-queue operations\n"
    "  content_or_service = a CALL or CICS LINK/XCTL to another program or service\n\n"
    "Line numbers: a line prefixed '  123|' is line 123 of the program; a line "
    "prefixed '[NAME:n]' is line n of copybook NAME. Report source_line and "
    "sink_line as PROGRAM line numbers; use 0 if the line is in a copybook. "
    "source_program and sink_program are the program being analysed unless the "
    "data is passed to another program by CALL.\n\n"
    "Output a JSON array only (no prose, no markdown fences). One object per "
    "flow with exactly these keys: pii_field, pii_category, source_program, "
    "source_line, sink_program, sink_line, sink_kind, flow_path (array of "
    "{program, line, statement}), evidence (one sentence). Output [] if there "
    "are no flows."
)


# ─── Shared helpers (also used by runner.py) ────────────────────────────────

def _say(msg: str) -> None:
    """Progress line on stderr, flushed so long runs show live progress."""
    print(msg, file=sys.stderr, flush=True)


def _find_cobol_files(src_dirs: list[str]) -> list[Path]:
    return find_cobol_files(src_dirs)


def _search_paths(copybook_dirs: list[str], src_dirs: list[str]) -> list[str]:
    return expand_search_paths(copybook_dirs, src_dirs)


def _build_bundle(path: Path, resolver: CopybookResolver) -> tuple[str, list[str]]:
    """
    One program, copybooks inlined, every line prefixed with its true
    location (see module docstring). Returns (bundle, copy_members).
    """
    pid = path.stem.upper()
    raw = path.read_text(encoding="latin-1")
    line_map: list[int] = []
    expanded, splices, members = _inline_copy_statements(
        raw, resolver, pid, line_map=line_map)

    # expanded-line index -> (member, copybook line)
    in_copybook: dict[int, tuple[str, int]] = {}
    for sp in splices:
        for k, orig in enumerate(sp["orig_lines"]):
            in_copybook[sp["start_line"] - 1 + k] = (sp["member"], orig)

    out = [f"===== PROGRAM: {pid} (file: {path.name}) ====="]
    for idx, text in enumerate(expanded.splitlines()):
        if not text.strip():
            continue
        own = line_map[idx] if idx < len(line_map) else 0
        if own:
            out.append(f"{own:>5}| {text}")
        elif idx in in_copybook:
            member, orig = in_copybook[idx]
            out.append(f"[{member}:{orig}] {text}")
        else:  # unresolved-COPY placeholder
            out.append(f"    0| {text}")
    out.append(f"===== END PROGRAM: {pid} =====")
    return "\n".join(out), members


def _as_int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _normalise_flow(f: dict, pid: str) -> Optional[dict]:
    if not isinstance(f, dict) or not f.get("pii_field"):
        return None
    kind = str(f.get("sink_kind", "")).strip().lower()
    return {
        "pii_field":      str(f.get("pii_field", "")),
        "pii_category":   str(f.get("pii_category", "")).lower(),
        "source_program": str(f.get("source_program") or pid).upper(),
        "source_line":    _as_int(f.get("source_line")),
        "sink_program":   str(f.get("sink_program") or pid).upper(),
        "sink_line":      _as_int(f.get("sink_line")),
        "sink_kind":      kind if kind in SINK_KINDS else "unknown",
        "sink_kind_raw":  str(f.get("sink_kind", "")),
        "flow_path":      f.get("flow_path") if isinstance(f.get("flow_path"), list) else [],
        "evidence":       str(f.get("evidence", "")),
        "analysed_program": pid,
    }


# ─── The arm ────────────────────────────────────────────────────────────────

def run_llm_flow_only_arm(
    src_dirs: list[str],
    copybook_dirs: list[str],
    api_key: str,
    model: str,
    cache_dir: Path = CACHE_DIR,
    pause_s: float = 2.0,
) -> dict:
    """
    Run the llm-flow-only arm over every program under *src_dirs*.

    Returns a JSON-serialisable report. A program whose request failed is
    listed in report["failed"] and report["complete"] is False: failures
    are never silently counted as "no flows".
    """
    if not api_key:
        raise ValueError("run_llm_flow_only_arm requires a Groq API key")

    files = _find_cobol_files(src_dirs)
    resolver = CopybookResolver(search_paths=_search_paths(copybook_dirs, src_dirs))
    cache_dir = Path(cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)

    flows: list[dict] = []
    failed: list[str] = []
    sent = cached = 0
    t0 = time.time()
    _say(f"[llm-flow-only] model={model} files={len(files)} prompt={FLOW_PROMPT_VERSION}")

    for step, path in enumerate(files, start=1):
        pid = path.stem.upper()
        bundle, _members = _build_bundle(path, resolver)
        key = hashlib.sha256(
            (model + FLOW_PROMPT_VERSION + json.dumps(GROQ_SETTINGS, sort_keys=True)
             + bundle).encode()).hexdigest()[:20]
        cfile = cache_dir / f"{pid}_{key}.json"
        tag = f"[{step}/{len(files)}] {path.name}"

        if cfile.exists():
            raw = json.loads(cfile.read_text(encoding="utf-8"))
            cached += 1
            _say(f"{tag}  cached, {len(raw)} flows")
        else:
            ts = time.time()
            try:
                raw = call_groq_json(FLOW_SYSTEM_PROMPT, bundle, api_key, model, tag=pid)
            except LlmArmCallError as exc:
                failed.append(path.name)
                _say(f"{tag}  FAILED: {str(exc)[:120]}")
                continue
            sent += 1
            # Cache empty results too: [] is a valid answer, not a failure.
            cfile.write_text(json.dumps(raw), encoding="utf-8")
            _say(f"{tag}  {len(raw)} flows ({time.time() - ts:.1f}s)")
            if pause_s:
                time.sleep(pause_s)

        flows.extend(nf for nf in (_normalise_flow(f, pid) for f in raw) if nf)

    _say(f"\n[llm-flow-only] sent={sent} cached={cached} failed={len(failed)} "
         f"flows={len(flows)} elapsed={time.time() - t0:.0f}s")
    if failed:
        _say("  failed (re-run the same command to retry): " + ", ".join(failed))

    return {
        "arm": "llm-flow-only",
        "model": model,
        "settings": dict(GROQ_SETTINGS),
        "prompt_version": FLOW_PROMPT_VERSION,
        "programs_analysed": [p.stem.upper() for p in files],
        "requests": {"total": len(files), "sent": sent, "cached": cached,
                     "failed": len(failed)},
        "failed": failed,
        "complete": not failed,
        "total_flows": len(flows),
        "flows": flows,
    }
