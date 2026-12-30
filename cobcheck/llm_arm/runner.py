"""
cobcheck/llm_arm/runner.py
─────────────────────────────
The LLM-only arm (Arm 1). One Groq request per (program, rule): the program
with its copybooks inlined (flow_runner._build_bundle) plus the codebook
entry of one rule. No CPG, no taint engine, no PII tagger.

Findings are returned as Violation records (the full pipeline's schema), so
emit_json and evaluation/score.py treat this arm like Arm 3.

Completeness (task 2.3, defect 7)
─────────────────────────────────
- Every (program, rule) pair is listed in the output metadata with its
  status: sent, cached or failed. A failed pair makes `complete` false and
  the CLI exits 1; rerunning the same command retries only the failed pairs
  (answers already received are cached, empty answers included).
- Transient errors are retried with back-off inside client.call_groq_json;
  nothing is silently dropped.
- The cache key covers model, settings, prompt and codebook versions, the
  system prompt and the full user message.

Line references
───────────────
The LLM reports a program line as an integer and a copybook line as
"NAME:n" (see codebook.SYSTEM_PROMPT). A copybook source is stored like the
full arm stores it (source_copybook = NAME, source_line = n); a sink in a
copybook keeps sink_line 0 (it has no program line) and its copybook, file
and line go into the flow_path entry and `sink_copybook*` extras.

INSUFFICIENT_EVIDENCE answers are kept apart from the violations (output key
`insufficient_evidence`), so scoring counts only VIOLATION verdicts.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional

from ..gdpr.rules import Violation
from ..parser.copybook_resolver import CopybookResolver
from . import client as llm_client
from .client import LlmArmCallError, build_rule_user_message, call_groq_for_rule
from .codebook import (ALL_RULES, CODEBOOK, CODEBOOK_VERSION, DEFAULT_RULES, SYSTEM_PROMPT,
                       CodebookEntry)
from .flow_runner import _build_bundle, _find_cobol_files, _say, _search_paths

logger = logging.getLogger("cobcheck.llm_arm")

# Bump when SYSTEM_PROMPT, the user-message layout or the bundle format changes.
PROMPT_VERSION = "llm-only-v2"

CACHE_DIR = Path(".cobcheck_llm_cache/llm_only")

_COPY_REF_RE = re.compile(r"^\s*\[?\s*([A-Za-z0-9#@$_\-]+)\s*:\s*(\d+)\s*\]?\s*$")


def parse_line_ref(value) -> tuple[str, int]:
    """("", n) for a program line, (MEMBER, n) for a copybook line, ("", 0) if unknown."""
    if isinstance(value, bool) or value is None:
        return "", 0
    if isinstance(value, (int, float)):
        return "", max(int(value), 0)
    s = str(value).strip()
    if s.isdigit():
        return "", int(s)
    m = _COPY_REF_RE.match(s)
    if m:
        return m.group(1).upper(), int(m.group(2))
    return "", 0


def cache_key(model: str, entry: CodebookEntry, bundle: str,
              system_prompt: Optional[str] = None, prompt_version: Optional[str] = None) -> str:
    material = json.dumps({
        "model": model, "provider": llm_client.provider(),
        "settings": llm_client.active_settings(), "prompt": prompt_version or PROMPT_VERSION,
        "codebook": CODEBOOK_VERSION, "system": system_prompt or SYSTEM_PROMPT,
        "user": build_rule_user_message(entry, bundle),
    }, sort_keys=True)
    return hashlib.sha256(material.encode()).hexdigest()[:20]


def split_skipped(files: list[Path], skip_programs: Optional[list[str]]) -> tuple[list[Path], list[dict]]:
    """Programs named in --skip-programs are left out explicitly and listed in
    the output (never silently): e.g. one larger than the model's context."""
    skip = {s.upper() for s in (skip_programs or [])}
    kept = [f for f in files if f.stem.upper() not in skip]
    skipped = [{"program": f.stem.upper(), "file": f.as_posix(),
                "reason": "excluded by --skip-programs"} for f in files if f.stem.upper() in skip]
    for s in skipped:
        _say(f"  skipping {s['program']} ({s['reason']})")
    return kept, skipped


def _fact_note(ids) -> str:
    """Hybrid arm: the flow facts a finding relied on, kept in its rationale."""
    if not isinstance(ids, list) or not ids:
        return ""
    return " [flow facts: " + ", ".join(str(i) for i in ids[:20]) + "]"


def _finding_to_violation(f: dict, entry: CodebookEntry, pid: str,
                          member_paths: dict[str, str]) -> tuple[Optional[Violation], dict]:
    """(Violation or None, extras). None for malformed or non-VIOLATION answers."""
    src_cb, src_line = parse_line_ref(f.get("source_line"))
    sink_cb, sink_line = parse_line_ref(f.get("sink_line"))
    source_program = str(f.get("source_program") or pid).upper()
    sink_program = str(f.get("sink_program") or pid).upper()
    extras = {}
    if sink_cb:
        extras = {"sink_copybook": sink_cb, "sink_copybook_line": sink_line,
                  "sink_copybook_path": member_paths.get(sink_cb, "")}
        sink_line = 0
    cross = source_program != sink_program
    v = Violation(
        rule_id=entry.rule_id,
        gdpr_article=entry.article,
        severity=entry.severity,
        pii_field=str(f.get("pii_field", "")),
        pii_category=str(f.get("pii_category", "")).lower(),
        source_program=source_program,
        source_copybook=src_cb,
        source_line=src_line,
        sink_kind=str(f.get("sink_kind", "")).lower(),
        sink_program=sink_program,
        sink_line=sink_line,
        flow_path=[
            {"program": source_program, "line": src_line,
             **({"copybook": src_cb, "copybook_path": member_paths.get(src_cb, "")} if src_cb else {}),
             "stmt": "(LLM-identified source; no recovered flow path)"},
            {"program": sink_program, "line": sink_line,
             **({"copybook": sink_cb, "copybook_line": extras["sink_copybook_line"],
                 "copybook_path": extras["sink_copybook_path"]} if sink_cb else {}),
             "stmt": "(LLM-identified sink; no recovered flow path)"},
        ],
        rationale=str(f.get("rationale", "")) + _fact_note(f.get("fact_ids")),
        remediation=str(f.get("remediation", "")),
        locality="cross_program" if cross else "intra_program",
        boundary_crossings=[f"{source_program} -> {sink_program}"] if cross else [],
        programs_crossed=[source_program, sink_program] if cross else [source_program],
    )
    return v, extras


def run_llm_only_arm(
    src_dirs: list[str],
    copybook_dirs: list[str],
    rules: Optional[list[str]] = None,
    api_key: Optional[str] = None,
    model: Optional[str] = None,
    workers: int = 1,
    cache_dir: Path = CACHE_DIR,
    pause_s: float = 0.0,
    skip_programs: Optional[list[str]] = None,
) -> dict:
    """
    Run Arm 1 over every program under *src_dirs* for every rule in *rules*.

    Returns {"violations": [Violation], "insufficient_evidence": [dict],
    "metadata": {...}}; metadata["complete"] is False if any pair failed.
    """
    return run_rule_arm("llm-only", src_dirs, copybook_dirs, rules=rules, api_key=api_key,
                        model=model, workers=workers, cache_dir=cache_dir, pause_s=pause_s,
                        skip_programs=skip_programs)


def run_rule_arm(
    arm: str,
    src_dirs: list[str],
    copybook_dirs: list[str],
    rules: Optional[list[str]] = None,
    api_key: Optional[str] = None,
    model: Optional[str] = None,
    workers: int = 1,
    cache_dir: Path = CACHE_DIR,
    pause_s: float = 0.0,
    system_prompt: Optional[str] = None,
    prompt_version: Optional[str] = None,
    context_for=None,
    extra_metadata: Optional[dict] = None,
    skip_programs: Optional[list[str]] = None,
) -> dict:
    """
    Shared core of the per-(program, rule) LLM arms (llm-only, hybrid).

    *context_for(pid) -> str*, if given, is appended to the program bundle
    (after the source, before the rule text): the hybrid arm's flow facts.
    """
    system_prompt = system_prompt or SYSTEM_PROMPT
    prompt_version = prompt_version or PROMPT_VERSION
    rules = list(rules or DEFAULT_RULES)
    unknown = [r for r in rules if r not in CODEBOOK]
    if unknown:
        raise ValueError(f"no codebook entry for {unknown}; known: {ALL_RULES}")
    if llm_client.needs_api_key() and not api_key:
        raise ValueError(f"--arm {arm} requires a Groq API key")
    api_key = api_key or ""
    model = llm_client.resolve_model(model)

    files, skipped = split_skipped(_find_cobol_files(src_dirs), skip_programs)
    resolver = CopybookResolver(search_paths=_search_paths(copybook_dirs, src_dirs))
    cache_dir = Path(cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)

    programs = []      # (pid, path, bundle, member_paths)
    for path in files:
        pid = path.stem.upper()
        bundle, members = _build_bundle(path, resolver)
        if context_for is not None:
            bundle = bundle + "\n\n" + context_for(pid)
        member_paths = {}
        for m in members:
            p = resolver.resolve(m, pid)
            if p is not None:
                member_paths[m.upper()] = str(p)
        programs.append((pid, path, bundle, member_paths))

    pairs = [(i, rule) for i in range(len(programs)) for rule in rules]
    total = len(pairs)
    _say(f"[{arm}] model={model} provider={llm_client.provider()} files={len(files)} "
         f"rules={len(rules)} requests={total} workers={workers} prompt={prompt_version} "
         f"codebook={CODEBOOK_VERSION}")

    lock = threading.Lock()
    done = [0]
    t0 = time.time()

    def work(pair):
        i, rule = pair
        pid, path, bundle, _ = programs[i]
        entry = CODEBOOK[rule]
        cfile = cache_dir / f"{pid}_{rule}_{cache_key(model, entry, bundle, system_prompt, prompt_version)}.json"
        rec = {"program": pid, "file": path.as_posix(), "rule": rule}
        tfile = cfile.with_suffix(".truncated")
        if cfile.exists():
            answer = json.loads(cfile.read_text(encoding="utf-8"))
            rec["status"] = "cached"
            if tfile.exists():
                rec["truncated"] = True
        else:
            ts = time.time()
            try:
                answer = call_groq_for_rule(entry, bundle, api_key, model,
                                            system_prompt=system_prompt)
            except LlmArmCallError as exc:
                rec.update(status="failed", error=str(exc)[:300])
                answer = None
            else:
                if getattr(answer, "truncated", False):
                    tfile.write_text("", encoding="utf-8")
                    rec["truncated"] = True
                cfile.write_text(json.dumps(answer), encoding="utf-8")   # [] is cached too
                rec.update(status="sent", seconds=round(time.time() - ts, 1))
                if pause_s:
                    time.sleep(pause_s)
        rec["answers"] = len(answer) if answer is not None else 0
        with lock:
            done[0] += 1
            _say(f"[{done[0]}/{total}] {path.name} {rule}  {rec['status']}"
                 + (f", {rec['answers']} answers" if answer is not None else f": {rec.get('error', '')[:120]}"))
        return rec, answer

    if workers > 1:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            results = list(ex.map(work, pairs))          # input order kept
    else:
        results = [work(p) for p in pairs]

    violations: list[Violation] = []
    insufficient: list[dict] = []
    malformed = 0
    for (i, rule), (rec, answer) in zip(pairs, results):
        if not answer:
            continue
        pid, _path, _bundle, member_paths = programs[i]
        for f in answer:
            if not isinstance(f, dict) or not f.get("pii_field"):
                malformed += 1
                continue
            verdict = str(f.get("verdict", "")).strip().upper()
            if verdict not in ("VIOLATION", "INSUFFICIENT_EVIDENCE"):
                malformed += 1
                continue
            v, extras = _finding_to_violation(f, CODEBOOK[rule], pid, member_paths)
            if verdict == "VIOLATION":
                violations.append(v)
            else:
                d = {"rule_id": v.rule_id, "gdpr_article": v.gdpr_article,
                     "pii_field": v.pii_field, "source_program": v.source_program,
                     "source_copybook": v.source_copybook, "source_line": v.source_line,
                     "sink_program": v.sink_program, "sink_line": v.sink_line,
                     "sink_kind": v.sink_kind, "rationale": v.rationale, **extras}
                insufficient.append(d)
    for n, v in enumerate(violations, start=1):
        v.violation_id = f"{'HYB' if arm == 'hybrid' else 'LLM'}-{n:05d}"

    records = [rec for rec, _ in results]
    failed = [f"{r['program']}:{r['rule']}" for r in records if r["status"] == "failed"]
    truncated = [f"{r['program']}:{r['rule']}" for r in records if r.get("truncated")]
    count = {s: sum(r["status"] == s for r in records) for s in ("sent", "cached", "failed")}
    if truncated:
        _say(f"  {len(truncated)} answer(s) cut at max_tokens even after the retry "
             f"(complete objects kept): " + ", ".join(truncated[:20]))
    _say(f"\n[{arm}] sent={count['sent']} cached={count['cached']} failed={count['failed']} "
         f"violations={len(violations)} insufficient={len(insufficient)} malformed={malformed} "
         f"elapsed={time.time() - t0:.0f}s")
    if failed:
        _say("  INCOMPLETE; rerun the same command to retry: " + ", ".join(failed[:20])
             + (" ..." if len(failed) > 20 else ""))

    metadata = {
        "arm": arm,
        "model": model,
        "provider": llm_client.provider(),
        "settings": llm_client.active_settings(),
        "backend": llm_client.backend_info(model),
        "prompt_version": prompt_version,
        "codebook_version": CODEBOOK_VERSION,
        "rules_evaluated": rules,
        "programs_analysed": [p[0] for p in programs],
        "skipped_programs": skipped,
        "requests": {"total": total, **count},
        "request_log": records,
        "failed": failed,
        "complete": not failed,
        "malformed_answers": malformed,
        "truncation_retry_max_tokens": llm_client.LOCAL_RETRY_MAX_TOKENS,
        "truncated_answers": truncated,
        "total_insufficient_evidence": len(insufficient),
        **(extra_metadata or {}),
    }
    return {"violations": violations, "insufficient_evidence": insufficient, "metadata": metadata}
