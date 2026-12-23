#!/usr/bin/env python3
"""
evaluation/checks.py  --  the brief's four automated checks (task 1.4)
=====================================================================

Each check returns a CheckResult (ok, summary, problems, details); the CLI
prints PASS/FAIL per check and exits non-zero if any check fails.

(a) parsed      Every injected program (every program_id named by a manifest
                site, primary or companion) appears in the arm output's
                `parse` report, is not empty, did not fail, and has
                statements. Syntax-error counts are reported per program.
(b) ranges      The injected lines are recomputed INDEPENDENTLY of the
                injector, by diffing every file of injected/ against
                control/ (difflib), and must equal the union of the
                manifest's recorded ranges (body + declaration ranges;
                companion programs = new files, all lines). Any edit that is
                not a pure insertion, any changed file the manifest does not
                name, and any recorded range the diff does not confirm fails.
                (The GenApp injector writes no *INJ-BEGIN/END comment
                markers -- deliberately, so LLM arms are not shown where the
                injections are -- so the diff takes the markers' place; if a
                tree does carry markers, their ranges are checked too.)
(c) full<=flow  Every Arm 3 (full) finding except R9 corresponds to an Arm 2
                (deterministic-flow-only) flow with the same PII field, sink
                program and sink line.
(d) articles    Every finding's gdpr_article equals RULE_TO_ARTICLE[rule_id]
                (decision D1), and the table itself has R1/R4 -> Art. 5(1)(f)
                and R1B/R4B -> Art. 32.

USAGE
    python evaluation/checks.py --run-dir runs/genapp-eval \
        --full runs/genapp-eval/full.json --flow runs/genapp-eval/deterministic-flow-only.json
"""
from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cobcheck.gdpr.rules import RULE_TO_ARTICLE  # noqa: E402

MARK_BEGIN = re.compile(r"^.{6}\*\s*INJ-BEGIN\b(.*)$", re.I)
MARK_END = re.compile(r"^.{6}\*\s*INJ-END\b", re.I)


@dataclass
class CheckResult:
    name: str
    ok: bool
    summary: str
    problems: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)


def _load_json(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_manifest(path) -> list[dict]:
    return [json.loads(l) for l in Path(path).read_text(encoding="utf-8").splitlines() if l.strip()]


def _lines(path: Path) -> list[str]:
    return path.read_bytes().decode("latin-1").splitlines()


# ─── (a) every injected program parsed ──────────────────────────────────────

def check_parsed(manifest: list[dict], arm_output: dict) -> CheckResult:
    parse = arm_output.get("parse")
    if parse is None:
        return CheckResult("a_parsed", False, "arm output has no 'parse' report (rerun with the current CLI)",
                           ["no parse report"])
    by_pid: dict[str, list[dict]] = {}
    for p in parse:
        if p.get("program_id"):
            by_pid.setdefault(p["program_id"].upper(), []).append(p)
    failed_files = [p["file"] for p in parse if p.get("failed")]

    wanted = sorted({s["program_id"].upper() for m in manifest for s in m.get("sites", [])})
    problems, errors = [], {}
    for pid in wanted:
        entries = by_pid.get(pid)
        if not entries:
            problems.append(f"{pid}: not in the parse report (failed or not analysed)")
            continue
        for e in entries:
            if e.get("failed") or e.get("empty") or not e.get("statements"):
                problems.append(f"{pid}: parsed empty ({e.get('statements', 0)} statements) [{e['file']}]")
            if e.get("syntax_errors"):
                errors[pid] = errors.get(pid, 0) + e["syntax_errors"]
    total_err = sum(p.get("syntax_errors") or 0 for p in parse)
    return CheckResult(
        "a_parsed", not problems,
        f"{len(wanted) - len({p.split(':')[0] for p in problems})}/{len(wanted)} injected programs parsed; "
        f"syntax errors: {sum(errors.values())} in injected programs, {total_err} in all "
        f"{len(parse)} files; {len(failed_files)} files failed",
        problems, dict(injected_programs=wanted, syntax_errors_injected=errors,
                       syntax_errors_all=total_err, failed_files=failed_files))


# ─── (b) recorded ranges = recomputed insertions ────────────────────────────

def _inserted_lines(ctl: list[str], inj: list[str]) -> tuple[set[int], list[str]]:
    """1-based injected line numbers that are pure insertions; plus non-insert edits."""
    sm = difflib.SequenceMatcher(a=ctl, b=inj, autojunk=False)
    inserted, other = set(), []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "insert":
            inserted |= set(range(j1 + 1, j2 + 1))
        elif tag != "equal":
            other.append(f"{tag} control {i1 + 1}-{i2} / injected {j1 + 1}-{j2}")
    return inserted, other


def _removal_reproduces(ctl: list[str], inj: list[str], recorded: set[int]) -> bool:
    return [l for n, l in enumerate(inj, 1) if n not in recorded] == ctl


def _marker_ranges(inj: list[str]) -> list[tuple[int, int]]:
    out, start = [], None
    for n, l in enumerate(inj, 1):
        if MARK_BEGIN.match(l):
            start = n
        elif MARK_END.match(l) and start is not None:
            out.append((start, n))
            start = None
    return out


def check_ranges(run_dir: Path, manifest: list[dict]) -> CheckResult:
    inj_root, ctl_root = run_dir / "injected", run_dir / "control"
    recorded: dict[str, set[int]] = {}
    new_files: set[str] = set()
    for m in manifest:
        for s in m.get("sites", []):
            if s.get("role") == "companion":
                new_files.add(s["file"])
            recorded.setdefault(s["file"], set()).update(range(s["line_start"], s["line_end"] + 1))
        d = m.get("declaration_range")
        if d:
            recorded.setdefault(d["file"], set()).update(range(d["line_start"], d["line_end"] + 1))

    problems, aligned_by_removal = [], []
    inj_files = {p.relative_to(inj_root).as_posix() for p in inj_root.rglob("*") if p.is_file()}
    ctl_files = {p.relative_to(ctl_root).as_posix() for p in ctl_root.rglob("*") if p.is_file()}
    for rel in sorted(ctl_files - inj_files):
        problems.append(f"{rel}: in control/ but missing from injected/")
    for rel in sorted(inj_files - ctl_files):
        if rel not in new_files:
            problems.append(f"{rel}: new file not recorded as a companion")
    n_lines = 0
    for rel in sorted(inj_files):
        inj = _lines(inj_root / rel)
        if rel in new_files:
            want = set(range(1, len(inj) + 1))
            if recorded.get(rel) != want:
                problems.append(f"{rel}: companion range does not cover the whole new file")
            n_lines += len(want)
            continue
        if rel not in ctl_files:
            continue
        ctl_bytes, inj_bytes = (ctl_root / rel).read_bytes(), (inj_root / rel).read_bytes()
        rec = recorded.get(rel, set())
        if ctl_bytes == inj_bytes:
            if rec:
                problems.append(f"{rel}: manifest records ranges but the file is unchanged")
            continue
        ctl = ctl_bytes.decode("latin-1").splitlines()
        inserted, other = _inserted_lines(ctl, inj)
        n_lines += len(rec)
        if other:
            problems.append(f"{rel}: non-insertion edits: {other[:3]}")
            continue
        if not rec:
            problems.append(f"{rel}: changed but not in the manifest ({len(inserted)} inserted lines)")
            continue
        if inserted != rec:
            # difflib may align a repeated line (e.g. a blank) one line off;
            # accept only if the counts agree and removing the recorded lines
            # reproduces control exactly.
            if len(inserted) == len(rec) and _removal_reproduces(ctl, inj, rec):
                aligned_by_removal.append(rel)
            else:
                problems.append(f"{rel}: recorded {len(rec)} lines, diff finds {len(inserted)}; "
                                f"only recorded: {sorted(rec - inserted)[:5]}, "
                                f"only in diff: {sorted(inserted - rec)[:5]}")
        for a, z in _marker_ranges(inj):
            if not set(range(a, z + 1)) <= rec:
                problems.append(f"{rel}: INJ marker range {a}-{z} not inside recorded ranges")
    for rel in sorted(set(recorded) - inj_files):
        problems.append(f"{rel}: recorded in manifest but missing from injected/")
    return CheckResult(
        "b_ranges", not problems,
        f"{len(recorded)} files, {n_lines} injected lines recomputed from control/ vs injected/"
        + (f" ({len(aligned_by_removal)} resolved by exact removal)" if aligned_by_removal else ""),
        problems, dict(files=len(recorded), lines=n_lines, aligned_by_removal=aligned_by_removal))


# ─── (c) every full-arm finding (except R9) has a flow-only flow ────────────

def _site(f: dict) -> tuple[str, str, int]:
    s = f.get("sink")
    prog, line = (s.get("program"), s.get("line")) if isinstance(s, dict) else (f.get("sink_program"), f.get("sink_line"))
    return str(f.get("pii_field", "")).upper(), str(prog or "").upper(), int(line or 0)


def check_full_subset_of_flow(full: dict, flow: dict) -> CheckResult:
    flows = {_site(f) for f in flow.get("flows", [])}
    problems, n = [], 0
    for v in full.get("violations", []):
        if v.get("rule_id") == "R9":
            continue
        n += 1
        if _site(v) not in flows:
            problems.append(f"{v.get('violation_id')} {v.get('rule_id')} {_site(v)}: no matching flow")
    return CheckResult("c_full_subset_flow", not problems,
                       f"{n - len(problems)}/{n} full-arm findings (excl. R9) have a flow-only flow",
                       problems[:50], dict(checked=n, missing=len(problems)))


# ─── (d) rule -> article ────────────────────────────────────────────────────

def check_articles(*outputs: dict) -> CheckResult:
    problems = []
    for rule, art in (("R1", "Art. 5(1)(f)"), ("R4", "Art. 5(1)(f)"), ("R1B", "Art. 32"), ("R4B", "Art. 32")):
        if RULE_TO_ARTICLE.get(rule) != art:
            problems.append(f"RULE_TO_ARTICLE[{rule}] = {RULE_TO_ARTICLE.get(rule)}, D1 requires {art}")
    n = 0
    for out in outputs:
        for v in out.get("violations", []):
            n += 1
            want = RULE_TO_ARTICLE.get(v.get("rule_id"))
            if want is None:
                problems.append(f"{v.get('violation_id')}: unknown rule {v.get('rule_id')}")
            elif v.get("gdpr_article") != want:
                problems.append(f"{v.get('violation_id')} {v['rule_id']}: {v.get('gdpr_article')} != {want}")
    return CheckResult("d_articles", not problems, f"{n} findings checked against RULE_TO_ARTICLE",
                       problems[:50], dict(checked=n))


# ─── CLI ────────────────────────────────────────────────────────────────────

def run_all(run_dir: Path, full_path=None, flow_path=None) -> list[CheckResult]:
    manifest = load_manifest(run_dir / "manifest.jsonl")
    full = _load_json(full_path) if full_path else None
    flow = _load_json(flow_path) if flow_path else None
    results = []
    for out in (o for o in (full, flow) if o is not None):
        r = check_parsed(manifest, out)
        r.name += f"[{out.get('arm', 'full')}]"
        results.append(r)
    results.append(check_ranges(run_dir, manifest))
    if full is not None and flow is not None:
        results.append(check_full_subset_of_flow(full, flow))
    if full is not None:
        results.append(check_articles(full))
    return results


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="COBCheck benchmark checks (task 1.4)")
    ap.add_argument("--run-dir", required=True, help="folder with manifest.jsonl, injected/, control/")
    ap.add_argument("--full", help="full-arm output JSON")
    ap.add_argument("--flow", help="deterministic-flow-only output JSON")
    ap.add_argument("--out", help="write results as JSON")
    a = ap.parse_args(argv)
    results = run_all(Path(a.run_dir), a.full, a.flow)
    for r in results:
        print(f"{'PASS' if r.ok else 'FAIL'}  {r.name:<36} {r.summary}")
        for p in r.problems[:10]:
            print(f"        - {p}")
    if a.out:
        Path(a.out).write_text(json.dumps([r.__dict__ for r in results], indent=2), encoding="utf-8")
    return 0 if all(r.ok for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
