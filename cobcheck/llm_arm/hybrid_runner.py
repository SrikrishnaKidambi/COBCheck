"""
cobcheck/llm_arm/hybrid_runner.py
─────────────────────────────────
The hybrid arm (Arm 4, task 3.1). For each (program, rule) pair the LLM gets
exactly what the LLM-only arm gets (the program with its copybooks inlined,
the same codebook entry) PLUS the flow facts that Arm 2
(`deterministic-flow-only`) recovered for that program: source field and
category, sink kind and statement, path, programs crossed with the transfer
at each boundary, and the sanitised / consent-checked / retention-checked
flags. It decides the rule and outputs Violations in the same schema as the
other rule arms, so evaluation/score.py scores it unchanged.

So Arm 1 and Arm 4 differ ONLY in the flow facts; the comparison isolates
what the recovered flows add.

Flow facts come from a saved Arm 2 output (`--flow-facts <file>`, e.g.
runs/genapp-eval/deterministic-flow-only.json): Arm 2 is deterministic, so
reusing its saved output is the same as recomputing it, and saves up to an
hour per system. The file's sha256 is recorded in the output metadata.

A program's facts are the flows whose source, sink or path touches it,
ordered by (sink program, sink line, field); at most MAX_FACTS_PER_PROGRAM
(and MAX_FACT_CHARS of text) are shown and the number left out is recorded
per program.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Optional

from .codebook import SYSTEM_PROMPT
from .runner import run_rule_arm

HYBRID_PROMPT_VERSION = "hybrid-v1"
CACHE_DIR = Path(".cobcheck_llm_cache/hybrid")
MAX_FACTS_PER_PROGRAM = 200
MAX_FACT_CHARS = 30000         # about 10K tokens: keeps the largest programs inside a 128K context

HYBRID_SYSTEM_PROMPT = SYSTEM_PROMPT + (
    "\n\nAfter the source you are also given FLOW FACTS recovered by a "
    "deterministic static analysis of the whole system (all programs, "
    "including the called ones you cannot see). Each fact F<n> is one path "
    "along which personal data moves from a source field to a sink, with the "
    "programs it crosses and whether a masking/encryption step (sanitised), a "
    "consent check (consent_checked) or a retention/expiry marker "
    "(retention_checked) was found on it. Use the facts as evidence, check "
    "them against the source where you can, and decide the obligation "
    "yourself: a fact is not a finding by itself, and you may report findings "
    "that no fact covers. Add the key \"fact_ids\" (list of the F<n> you "
    "relied on, possibly empty) to each finding."
)

_RAW_TEXT_RE = re.compile(r"raw_text=(['\"])(.*?)\1, loc=", re.S)


def _stmt_text(stmt: str, limit: int = 140) -> str:
    """Short statement text from a flow-path 'stmt' repr."""
    m = _RAW_TEXT_RE.search(stmt or "")
    text = m.group(2) if m else (stmt or "")
    text = text.replace("\\n", " ").replace("\n", " ")
    return re.sub(r"\s+", " ", text).strip()[:limit]


def load_flow_facts(path: str | Path) -> tuple[list[dict], str]:
    """(flows, sha256 of the file) from a deterministic-flow-only output."""
    raw = Path(path).read_bytes()
    data = json.loads(raw.decode("utf-8"))
    if data.get("arm") not in (None, "deterministic-flow-only") or "flows" not in data:
        raise ValueError(f"{path} is not a deterministic-flow-only output")
    return data["flows"], hashlib.sha256(raw).hexdigest()


def facts_for_program(flows: list[dict], pid: str) -> list[dict]:
    pid = pid.upper()
    rel = [f for f in flows
           if pid in {str(f.get("source_program", "")).upper(),
                      str(f.get("sink_program", "")).upper()}
           or pid in {str(p).upper() for p in f.get("programs_crossed") or []}]
    rel.sort(key=lambda f: (str(f.get("sink_program", "")), int(f.get("sink_line") or 0),
                            str(f.get("pii_field", "")), str(f.get("source_program", ""))))
    return rel


def render_facts(facts: list[dict], pid: str, limit: int = MAX_FACTS_PER_PROGRAM,
                 max_chars: int = MAX_FACT_CHARS) -> tuple[str, int]:
    """(text block, number of facts left out)."""
    yn = lambda b: "yes" if b else "no"
    body: list[str] = []
    used = 0
    for n, f in enumerate(facts[:limit], start=1):
        path = f.get("flow_path") or []
        sink_stmt = _stmt_text(path[-1].get("stmt", "")) if path else ""
        hops = "; ".join(
            f"{b.get('from')} line {b.get('line', '?')} -{b.get('transfer') or b.get('edge')}-> {b.get('to')}"
            for b in f.get("boundaries") or [])
        line = (
            f"F{n}: field {f.get('pii_field')} ({str(f.get('pii_category', '')).lower()}) "
            f"from {f.get('source_program')} -> {f.get('sink_kind')} sink in "
            f"{f.get('sink_program')} line {f.get('sink_line')}"
            + (f" [{sink_stmt}]" if sink_stmt else "")
            + f"; {f.get('locality', '')}"
            + (f"; boundaries: {hops}" if hops else "")
            + f"; sanitised={yn(f.get('sanitised'))} consent_checked={yn(f.get('consent_checked'))}"
              f" retention_checked={yn(f.get('retention_checked'))}")
        if body and used + len(line) > max_chars:
            break
        body.append(line)
        used += len(line) + 1
    shown = len(body)
    lines = [f"===== FLOW FACTS touching {pid} ({len(facts)} recovered"
             + (f", first {shown} shown" if len(facts) > shown else "") + ") ====="]
    if not facts:
        lines.append("(none: the static analysis found no personal-data flow touching this program)")
    lines += body
    lines.append("===== END FLOW FACTS =====")
    return "\n".join(lines), len(facts) - shown


def run_hybrid_arm(
    src_dirs: list[str],
    copybook_dirs: list[str],
    flow_facts: str,
    rules: Optional[list[str]] = None,
    api_key: Optional[str] = None,
    model: Optional[str] = None,
    workers: int = 1,
    cache_dir: Path = CACHE_DIR,
    max_facts: int = MAX_FACTS_PER_PROGRAM,
    skip_programs: Optional[list[str]] = None,
) -> dict:
    flows, sha = load_flow_facts(flow_facts)
    per_program: dict[str, dict] = {}

    def context_for(pid: str) -> str:
        facts = facts_for_program(flows, pid)
        text, left_out = render_facts(facts, pid, max_facts)
        per_program[pid] = {"facts": len(facts), "left_out": left_out}
        return text

    extra = {
        "flow_facts": {"file": Path(flow_facts).as_posix(), "sha256": sha,
                       "total_flows": len(flows), "max_facts_per_program": max_facts,
                       "max_fact_chars": MAX_FACT_CHARS,
                       "per_program": per_program},
    }
    return run_rule_arm(
        "hybrid", src_dirs, copybook_dirs, rules=rules, api_key=api_key, model=model,
        workers=workers, cache_dir=cache_dir, system_prompt=HYBRID_SYSTEM_PROMPT,
        prompt_version=HYBRID_PROMPT_VERSION, context_for=context_for, extra_metadata=extra,
        skip_programs=skip_programs,
    )
