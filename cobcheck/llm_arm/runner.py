"""
cobcheck/llm_arm/runner.py
─────────────────────────────
Orchestrates the LLM-only arm end to end and returns list[Violation],
the SAME schema the full pipeline's RuleEngine produces, so
report/emitter.py's emit_json / emit_summary work unmodified and a
scoring script can diff Arm 1 output against Arm 3 output directly.

No CPG, no taint engine, no PII tagger — this arm reasons over raw
concatenated COBOL source only, per obligation, via Groq.
"""

from __future__ import annotations
import logging
from pathlib import Path
from typing import Optional

from ..parser.copybook_resolver import CopybookResolver
from ..gdpr.rules import Violation
from .codebook import CODEBOOK, DEFAULT_RULES, CodebookEntry
from .source_bundle import build_source_bundle
from .client import call_groq_for_rule

import hashlib, json, time
from .flow_runner import _find_cobol_files, _search_paths, _build_bundle, _say
from .client import LlmArmCallError

logger = logging.getLogger("cobcheck.llm_arm")

_VALID_VERDICTS = {"VIOLATION", "INSUFFICIENT_EVIDENCE"}  # NOT_A_VIOLATION omitted by design


def _classify_locality(source_program: str, sink_program: str) -> tuple[str, list[str]]:
    if source_program and source_program != sink_program:
        return "cross_program", [f"{source_program} -> {sink_program}"]
    return "intra_program", []


def _finding_to_violation(finding: dict, entry: CodebookEntry, counter: int) -> Optional[Violation]:
    verdict = str(finding.get("verdict", "")).upper()
    if verdict not in _VALID_VERDICTS:
        return None  # NOT_A_VIOLATION, or malformed — drop it

    source_program = str(finding.get("source_program", "") or "")
    sink_program = str(finding.get("sink_program", "") or "")
    locality, boundary_crossings = _classify_locality(source_program, sink_program)

    rationale = str(finding.get("rationale", ""))
    if verdict == "INSUFFICIENT_EVIDENCE":
        rationale = f"[INSUFFICIENT EVIDENCE] {rationale}"

    return Violation(
        violation_id       = f"LLM-{counter:04d}",
        rule_id            = entry.rule_id,
        gdpr_article       = entry.article,
        severity           = entry.severity,
        pii_field          = str(finding.get("pii_field", "")),
        pii_category       = str(finding.get("pii_category", "")).lower(),
        source_program     = source_program,
        source_copybook    = "",
        source_line        = int(finding.get("source_line") or 0),
        sink_kind          = str(finding.get("sink_kind", "")).lower(),
        sink_program       = sink_program,
        sink_line          = int(finding.get("sink_line") or 0),
        flow_path=[
            {"program": source_program, "line": int(finding.get("source_line") or 0),
             "stmt": "(LLM-identified source — no recovered flow path)"},
            {"program": sink_program, "line": int(finding.get("sink_line") or 0),
             "stmt": "(LLM-identified sink — no recovered flow path)"},
        ],
        sanitised          = False,
        consent_checked    = False,
        retention_checked  = False,
        rationale          = rationale,
        remediation         = str(finding.get("remediation", "")),
        locality            = locality,
        boundary_crossings  = boundary_crossings,
    )


def run_llm_only_arm(
    src_dirs: list[str],
    copybook_dirs: list[str],
    rules: Optional[list[str]] = None,
    api_key: Optional[str] = None,
    model: str = "openai/gpt-oss-120b",
) -> list[Violation]:
    """
    Run the LLM-only arm over every .cbl file found under src_dirs.
    Returns list[Violation] matching the full pipeline's output schema.
    """
    rules = rules or DEFAULT_RULES
    if not api_key:
        raise ValueError("run_llm_only_arm requires a Groq API key")

    cbl_files = _find_cobol_files(src_dirs)
    if not cbl_files:
        logger.error("No .cbl files found in: %s", src_dirs)
        return []

    resolver = CopybookResolver(search_paths=_search_paths(copybook_dirs, src_dirs))
    cache = Path(".cobcheck_llm_cache/llm_only")
    cache.mkdir(parents=True, exist_ok=True)

    NOTE = ("Lines prefixed with a plain number belong to the program: report those "
            "numbers as source_line and sink_line. Lines prefixed [NAME:n] come from a "
            "copybook: use 0 for those. source_program and sink_program must be the "
            "program being analysed unless the code CALLs another program.\n\n")

    violations: list[Violation] = []
    counter, sent, cached, failed = 0, 0, 0, []
    total = len(cbl_files) * len(rules)
    step, t0 = 0, time.time()
    _say(f"[llm-only] model={model} files={len(cbl_files)} rules={len(rules)} requests<={total}")

    for path in cbl_files:
        pid = path.stem.upper()
        bundle, members = _build_bundle(path, resolver)
        bundle = NOTE + bundle
        for rule_id in rules:
            step += 1
            if rule_id not in CODEBOOK:
                continue
            entry = CODEBOOK[rule_id]
            key = hashlib.sha256((model + rule_id + bundle).encode()).hexdigest()[:20]
            cfile = cache / f"{pid}_{rule_id}_{key}.json"
            tag = f"[{step}/{total}] {path.name} {rule_id}"
            if cfile.exists():
                findings = json.loads(cfile.read_text(encoding="utf-8"))
                cached += 1
                _say(f"{tag}  cached, {len(findings)} findings")
            else:
                ts = time.time()
                try:
                    findings = call_groq_for_rule(entry, bundle, api_key, model)
                except LlmArmCallError as exc:
                    failed.append(f"{path.name}:{rule_id}")
                    _say(f"{tag}  FAILED: {str(exc)[:120]}")
                    continue
                sent += 1
                if findings:
                    cfile.write_text(json.dumps(findings), encoding="utf-8")
                _say(f"{tag}  {len(findings)} findings ({time.time() - ts:.1f}s)")
                time.sleep(2)
            for f in findings:
                f["source_program"] = f.get("source_program") or pid
                f["sink_program"] = f.get("sink_program") or pid
                counter += 1
                v = _finding_to_violation(f, entry, counter)
                if v is not None:
                    violations.append(v)

    _say(f"\n[llm-only] sent={sent} cached={cached} failed={len(failed)} "
         f"violations={len(violations)} elapsed={time.time() - t0:.0f}s")
    if failed:
        _say("  failed (re-run the same command to retry): " + ", ".join(failed))
    return violations