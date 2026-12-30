"""
tables/locality.py  (task 5.1)
──────────────────────────────
Cross-program vs intra-program recall for every arm and system, from the
saved scores (runs/<system>-eval/<arm>.score.json, written by
evaluation/score.py at the same tolerance for every arm).

Recall is counted over slots, exactly as score.py counts it: one slot per
(injection, expected article) for rule arms, one FLOW slot per injection for
flow arms; an injection's locality comes from the manifest. "All" pools the
three systems (sums of slots, not a mean of recalls).

Usage: python tables/locality.py [--runs runs] [--out tables/out]
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path

from common import (ARM_LABEL, D1_NOTE, OUT_DIR, ROOT, available, fmt, load_json, md_table,
                    ratio, run_dir, write)

LOCS = ("cross_program", "intra_program")


def locality_counts(score: dict) -> dict:
    """{locality: {"n", "tp"}} summed over articles (slots)."""
    out = {l: {"n": 0, "tp": 0} for l in LOCS}
    for per_loc in (score.get("locality") or {}).values():
        for loc, c in per_loc.items():
            if loc in out:
                out[loc]["n"] += c.get("n", 0)
                out[loc]["tp"] += c.get("tp", 0)
    return out


def build(runs: Path) -> dict:
    rows, pooled, missing = [], defaultdict(lambda: {l: {"n": 0, "tp": 0} for l in LOCS}), []
    tols = set()
    for system, arm in available(runs):
        sp = run_dir(runs, system) / f"{arm}.score.json"
        if not sp.exists():
            missing.append(f"{system}/{arm}.score.json")
            continue
        score = load_json(sp)
        tols.add(score.get("tol"))
        c = locality_counts(score)
        rows.append({"system": system, "arm": arm, **{
            l: {**c[l], "recall": ratio(c[l]["tp"], c[l]["n"])} for l in LOCS}})
        for l in LOCS:
            pooled[arm][l]["n"] += c[l]["n"]
            pooled[arm][l]["tp"] += c[l]["tp"]
    for arm, c in pooled.items():
        rows.append({"system": "all", "arm": arm, **{
            l: {**c[l], "recall": ratio(c[l]["tp"], c[l]["n"])} for l in LOCS}})
    return {"rows": rows, "tolerance": sorted(t for t in tols if t is not None),
            "missing_scores": missing, "note": D1_NOTE}


def render(data: dict) -> str:
    header = ["System", "Arm", "Cross recall", "Cross tp/n", "Intra recall", "Intra tp/n", "Gap (intra−cross)"]
    rows = []
    for r in data["rows"]:
        cr, ir = r["cross_program"]["recall"], r["intra_program"]["recall"]
        gap = ir - cr if cr is not None and ir is not None else None
        rows.append([r["system"], ARM_LABEL[r["arm"]], fmt(cr),
                     f"{r['cross_program']['tp']}/{r['cross_program']['n']}", fmt(ir),
                     f"{r['intra_program']['tp']}/{r['intra_program']['n']}", fmt(gap)])
    md = ["# Table 5.1: cross-program vs intra-program recall", "",
          f"Held-out seed 2; tolerance {data['tolerance']} lines; slot-level recall from the saved scores. "
          + data["note"], "", md_table(header, rows)]
    if data["missing_scores"]:
        md += ["", "Missing scores: " + ", ".join(data["missing_scores"])]
    return "\n".join(md)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Table 5.1 locality")
    ap.add_argument("--runs", default=str(ROOT / "runs"))
    ap.add_argument("--out", default=str(OUT_DIR))
    args = ap.parse_args(argv)
    data = build(Path(args.runs))
    md = render(data)
    write("locality", md, data, Path(args.out))
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
