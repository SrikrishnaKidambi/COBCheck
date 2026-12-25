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
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional

from ..parser.copybook_resolver import CopybookResolver, _inline_copy_statements
from ..sources import expand_search_paths, find_cobol_files
from . import client as llm_client
from .client import LlmArmCallError, call_groq_json

logger = logging.getLogger("cobcheck.llm_arm")

# Bump whenever FLOW_SYSTEM_PROMPT or the bundle format changes: it is part
# of the cache key and of the output metadata.
FLOW_PROMPT_VERSION = "flow-v2"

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
    "Line references: a line prefixed '  123|' is line 123 of the program; a "
    "line prefixed '[NAME:n]' is line n of copybook NAME. Report source_line "
    "and sink_line as the line's reference: an integer for a program line, or "
    "the string \"NAME:n\" for a copybook line; null if the line is not in "
    "the source shown. source_program and sink_program are the program being "
    "analysed unless the data is passed to another program by CALL.\n\n"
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


def _normalise_flow(f: dict, pid: str, member_paths: dict[str, str]) -> Optional[dict]:
    from .runner import parse_line_ref
    if not isinstance(f, dict) or not f.get("pii_field"):
        return None
    kind = str(f.get("sink_kind", "")).strip().lower()
    src_cb, src_line = parse_line_ref(f.get("source_line"))
    sink_cb, sink_line = parse_line_ref(f.get("sink_line"))
    out = {
        "pii_field":      str(f.get("pii_field", "")),
        "pii_category":   str(f.get("pii_category", "")).lower(),
        "source_program": str(f.get("source_program") or pid).upper(),
        "source_copybook": src_cb,
        "source_line":    src_line,
        "sink_program":   str(f.get("sink_program") or pid).upper(),
        "sink_line":      0 if sink_cb else sink_line,
        "sink_kind":      kind if kind in SINK_KINDS else "unknown",
        "sink_kind_raw":  str(f.get("sink_kind", "")),
        "flow_path":      f.get("flow_path") if isinstance(f.get("flow_path"), list) else [],
        "evidence":       str(f.get("evidence", "")),
        "analysed_program": pid,
    }
    if src_cb:
        out["source_copybook_path"] = member_paths.get(src_cb, "")
    if sink_cb:
        out.update(sink_copybook=sink_cb, sink_copybook_line=sink_line,
                   sink_copybook_path=member_paths.get(sink_cb, ""))
    out["locality"] = ("cross_program" if out["source_program"] != out["sink_program"]
                       else "intra_program")
    return out


def flow_cache_key(model: str, bundle: str) -> str:
    material = json.dumps({
        "model": model, "provider": llm_client.provider(),
        "settings": llm_client.active_settings(), "prompt": FLOW_PROMPT_VERSION,
        "system": FLOW_SYSTEM_PROMPT, "user": bundle,
    }, sort_keys=True)
    return hashlib.sha256(material.encode()).hexdigest()[:20]


# ─── The arm ────────────────────────────────────────────────────────────────

def run_llm_flow_only_arm(
    src_dirs: list[str],
    copybook_dirs: list[str],
    api_key: Optional[str] = None,
    model: Optional[str] = None,
    cache_dir: Path = CACHE_DIR,
    pause_s: float = 0.0,
    workers: int = 1,
    skip_programs: Optional[list[str]] = None,
) -> dict:
    """
    Run the llm-flow-only arm over every program under *src_dirs*.

    Returns a JSON-serialisable report. Every program is listed in
    report["request_log"] with its status (sent, cached, failed); a failed
    program makes report["complete"] False (the CLI then exits 1), and a
    rerun retries only the failed ones (answers, empty ones included, are
    cached). Failures are never counted as "no flows".
    """
    if llm_client.needs_api_key() and not api_key:
        raise ValueError("run_llm_flow_only_arm requires a Groq API key")
    api_key = api_key or ""
    model = llm_client.resolve_model(model)

    from .runner import split_skipped
    files, skipped = split_skipped(_find_cobol_files(src_dirs), skip_programs)
    resolver = CopybookResolver(search_paths=_search_paths(copybook_dirs, src_dirs))
    cache_dir = Path(cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)

    programs = []
    for path in files:
        pid = path.stem.upper()
        bundle, members = _build_bundle(path, resolver)
        member_paths = {}
        for m in members:
            p = resolver.resolve(m, pid)
            if p is not None:
                member_paths[m.upper()] = str(p)
        programs.append((pid, path, bundle, member_paths))

    total = len(programs)
    lock = threading.Lock()
    done = [0]
    t0 = time.time()
    _say(f"[llm-flow-only] model={model} provider={llm_client.provider()} files={total} "
         f"workers={workers} prompt={FLOW_PROMPT_VERSION}")

    def work(i):
        pid, path, bundle, _ = programs[i]
        cfile = cache_dir / f"{pid}_{flow_cache_key(model, bundle)}.json"
        rec = {"program": pid, "file": path.as_posix()}
        tfile = cfile.with_suffix(".truncated")
        if cfile.exists():
            raw = json.loads(cfile.read_text(encoding="utf-8"))
            rec["status"] = "cached"
            if tfile.exists():
                rec["truncated"] = True
        else:
            ts = time.time()
            try:
                raw = call_groq_json(FLOW_SYSTEM_PROMPT, bundle, api_key, model, tag=pid,
                                     max_retries=8)
            except LlmArmCallError as exc:
                rec.update(status="failed", error=str(exc)[:300])
                raw = None
            else:
                # Cache empty results too: [] is a valid answer, not a failure.
                if getattr(raw, "truncated", False):
                    tfile.write_text("", encoding="utf-8")
                    rec["truncated"] = True
                cfile.write_text(json.dumps(raw), encoding="utf-8")
                rec.update(status="sent", seconds=round(time.time() - ts, 1))
                if pause_s:
                    time.sleep(pause_s)
        rec["answers"] = len(raw) if raw is not None else 0
        with lock:
            done[0] += 1
            _say(f"[{done[0]}/{total}] {path.name}  {rec['status']}"
                 + (f", {rec['answers']} flows" if raw is not None else f": {rec.get('error', '')[:120]}"))
        return rec, raw

    if workers > 1:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            results = list(ex.map(work, range(total)))
    else:
        results = [work(i) for i in range(total)]

    flows: list[dict] = []
    malformed = 0
    for (pid, _p, _b, member_paths), (rec, raw) in zip(programs, results):
        for f in raw or []:
            nf = _normalise_flow(f, pid, member_paths)
            if nf is None:
                malformed += 1
            else:
                flows.append(nf)

    records = [r for r, _ in results]
    failed = [r["file"].rsplit("/", 1)[-1] for r in records if r["status"] == "failed"]
    count = {s: sum(r["status"] == s for r in records) for s in ("sent", "cached", "failed")}
    _say(f"\n[llm-flow-only] sent={count['sent']} cached={count['cached']} failed={count['failed']} "
         f"flows={len(flows)} malformed={malformed} elapsed={time.time() - t0:.0f}s")
    if failed:
        _say("  INCOMPLETE; rerun the same command to retry: " + ", ".join(failed[:20]))

    return {
        "arm": "llm-flow-only",
        "model": model,
        "provider": llm_client.provider(),
        "settings": llm_client.active_settings(),
        "backend": llm_client.backend_info(model),
        "prompt_version": FLOW_PROMPT_VERSION,
        "programs_analysed": [p[0] for p in programs],
        "skipped_programs": skipped,
        "requests": {"total": total, **count},
        "request_log": records,
        "failed": failed,
        "complete": not failed,
        "malformed_answers": malformed,
        "truncation_retry_max_tokens": llm_client.LOCAL_RETRY_MAX_TOKENS,
        "truncated_answers": [r["program"] for r in records if r.get("truncated")],
        "total_flows": len(flows),
        "flows": flows,
    }
