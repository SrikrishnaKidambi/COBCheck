"""
tables/tolerance.py  (task 5.3)
───────────────────────────────
Rescore every saved arm output at line tolerance 3, 5 and 10 (score.py,
same tolerance for every arm) and check the conclusions do not depend on it.

Conclusions checked, per system and pooled:
  1. the ranking of the rule arms by overall recall and by overall precision;
  2. the ranking of the flow arms by recall;
  3. for every arm, cross-program recall below / not below intra-program
     recall (the locality gap's sign).
`stable` is true when each holds unchanged at every tolerance.

Usage: python tables/tolerance.py [--runs runs] [--out tables/out] [--tols 3 5 10]
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path

from common import (ARM_LABEL, D1_NOTE, FLOW_ARMS, OUT_DIR, ROOT, RULE_ARMS, available, fmt,
                    md_table, ratio, run_dir, sc, write)
from locality import LOCS, locality_counts


def rescore(runs: Path, tols: list[int]) -> dict:
    """{(system, arm, tol): score dict} for every saved output."""
    out = {}
    manifests = {}
    for system, arm in available(runs):
        d = run_dir(runs, system)
        if system not in manifests:
            manifests[system] = sc.load_manifest(d / "manifest.jsonl")
        detected, findings = sc.load_findings(d / f"{arm}.json")
        for tol in tols:
            out[(system, arm, tol)] = sc.score(manifests[system], findings, detected, tol)
    return out


def _rank(values: dict) -> list[str]:
    """Arms ordered best first (ties broken by name, so equal values keep a fixed order)."""
    return [a for a, v in sorted(values.items(), key=lambda kv: (-(kv[1] if kv[1] is not None else -1), kv[0]))]


def conclusions(scores: dict, system: str, tol: int) -> dict:
    get = lambda arm: scores.get((system, arm, tol))
    rule = {a: get(a) for a in RULE_ARMS if get(a)}
    flow = {a: get(a) for a in FLOW_ARMS if get(a)}
    gap = {}
    for a, s in {**rule, **flow}.items():
        c = locality_counts(s)
        cr, ir = ratio(c["cross_program"]["tp"], c["cross_program"]["n"]), ratio(c["intra_program"]["tp"], c["intra_program"]["n"])
        gap[a] = None if cr is None or ir is None else ("cross<intra" if cr < ir else "cross>=intra")
    return {"rule_recall_rank": _rank({a: s["overall"]["recall"] for a, s in rule.items()}),
            "rule_precision_rank": _rank({a: s["overall"]["precision"] for a, s in rule.items()}),
            "flow_recall_rank": _rank({a: s["overall"]["recall"] for a, s in flow.items()}),
            "locality_gap_sign": gap}


def pooled_scores(scores: dict, systems: list[str], tols: list[int]) -> dict:
    """Pool slots over systems into score-like dicts under system 'all'."""
    out = {}
    for tol in tols:
        for arm in {a for (_, a, t) in scores if t == tol}:
            parts = [scores[(s, arm, tol)] for s in systems if (s, arm, tol) in scores]
            if len(parts) != len(systems):
                continue
            tot = defaultdict(int)
            loc = defaultdict(lambda: defaultdict(lambda: {"n": 0, "tp": 0}))
            for p in parts:
                for k in ("n", "tp", "fn", "fp"):
                    tot[k] += p["overall"].get(k, 0)
                for art, per in (p.get("locality") or {}).items():
                    for l, c in per.items():
                        loc[art][l]["n"] += c["n"]
                        loc[art][l]["tp"] += c["tp"]
            out[("all", arm, tol)] = {
                "overall": {**tot, "recall": ratio(tot["tp"], tot["n"]),
                            "precision": ratio(tot["tp"], tot["tp"] + tot["fp"])},
                "locality": {a: dict(v) for a, v in loc.items()}}
    return out


def build(runs: Path, tols: list[int]) -> dict:
    scores = rescore(runs, tols)
    systems = sorted({s for (s, _, _) in scores})
    scores.update(pooled_scores(scores, systems, tols))
    rows, checks = [], {}
    for system in systems + ["all"]:
        per_tol = {t: conclusions(scores, system, t) for t in tols}
        if not any(per_tol[t]["rule_recall_rank"] or per_tol[t]["flow_recall_rank"] for t in tols):
            continue
        first = per_tol[tols[0]]
        checks[system] = {"stable": all(per_tol[t] == first for t in tols), "per_tolerance": per_tol}
        for arm in sorted({a for (s, a, _) in scores if s == system}, key=list(ARM_LABEL).index):
            row = {"system": system, "arm": arm}
            for t in tols:
                s = scores.get((system, arm, t))
                if s:
                    c = locality_counts(s)
                    row[str(t)] = {"recall": s["overall"]["recall"], "precision": s["overall"]["precision"],
                                   "cross_recall": ratio(c["cross_program"]["tp"], c["cross_program"]["n"]),
                                   "intra_recall": ratio(c["intra_program"]["tp"], c["intra_program"]["n"])}
            rows.append(row)
    return {"tolerances": tols, "rows": rows, "conclusions": checks, "note": D1_NOTE}


def render(data: dict) -> str:
    tols = data["tolerances"]
    header = ["System", "Arm"] + [f"tol {t}: R / P / cross R" for t in tols]
    rows = []
    for r in data["rows"]:
        cells = []
        for t in tols:
            m = r.get(str(t))
            cells.append("–" if not m else f"{fmt(m['recall'])} / {fmt(m['precision'])} / {fmt(m['cross_recall'])}")
        rows.append([r["system"], ARM_LABEL[r["arm"]]] + cells)
    stab = md_table(["System", "Conclusions unchanged across tolerances"],
                    [[s, "yes" if c["stable"] else "NO (see JSON)"] for s, c in data["conclusions"].items()])
    return "\n".join(["# Table 5.3: tolerance sensitivity", "",
                      f"Every saved output rescored at tolerance {tols} (lines; same for all arms). "
                      "R = recall, P = precision (overall slots). " + data["note"], "",
                      md_table(header, rows), "",
                      "Conclusions checked: rule-arm ranking by recall and by precision, flow-arm "
                      "ranking by recall, and the sign of the cross/intra recall gap per arm.", "",
                      stab])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Table 5.3 tolerance")
    ap.add_argument("--runs", default=str(ROOT / "runs"))
    ap.add_argument("--out", default=str(OUT_DIR))
    ap.add_argument("--tols", type=int, nargs="+", default=[3, 5, 10])
    args = ap.parse_args(argv)
    data = build(Path(args.runs), args.tols)
    md = render(data)
    write("tolerance", md, data, Path(args.out))
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
