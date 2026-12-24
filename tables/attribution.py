"""
tables/attribution.py  (task 5.2)
─────────────────────────────────
Attribution accuracy given a detected flow: when an injected violation's
flow is found, does the arm name the right GDPR article(s)? Reported apart
from detection, so a mapping failure shows as such.

For each rule arm (Arm 1 llm-only, Arm 3 full, Arm 4 hybrid) and system, two
conditions decide which injections count as "flow detected":
  own   the arm itself has at least one finding placed on the injection
        (any article; score.py's `assign`, same tolerance);
  arm2  Arm 2 (deterministic-flow-only) recovered the injection's flow (its
        FLOW slot is filled in the saved Arm 2 score); this is the same set
        of injections for every arm, so the arms are compared on equal terms.
Over the injections with at least one expected article that meet the
condition:
  article recall    expected (injection, article) slots named / expected slots
  article precision named expected slots / all distinct articles the arm
                    named there (expected + cured-article traps + off-label)
  exact             injections with every expected article named and no
                    trap or off-label article
D1: R1/R4 count for Art. 5(1)(f), R1B/R4B for Art. 32.

Usage: python tables/attribution.py [--runs runs] [--out tables/out] [--tol 5]
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path

from common import (ARM_LABEL, D1_NOTE, OUT_DIR, ROOT, RULE_ARMS, SYSTEMS, fmt, load_json,
                    md_table, ratio, run_dir, sc, write)


def articles_per_injection(manifest: list[dict], findings: list[dict], tol: int) -> dict:
    """injection_id -> set of D1 articles the arm's findings name there."""
    named = defaultdict(set)
    for f in findings:
        art = sc.finding_article(f, flow_arm=False)
        if art is None or sc._sink(f)[1] <= 0:
            continue
        iid = sc.assign(f, manifest, tol)
        if iid is not None:
            named[iid].add(art)
    return named


def arm2_detected(score_path: Path) -> set | None:
    if not score_path.exists():
        return None
    return {i["injection_id"] for i in load_json(score_path).get("injections", []) if i.get("filled")}


def measure(manifest: list[dict], named: dict, condition: set) -> dict:
    slots = tp = named_total = named_expected = exact = n_inj = 0
    for m in manifest:
        iid = m["injection_id"]
        expected, _ = sc._slots(m, flow_arm=False)
        if not expected or iid not in condition:
            continue
        n_inj += 1
        got = named.get(iid, set())
        hit = set(expected) & got
        slots += len(expected)
        tp += len(hit)
        named_total += len(got)
        named_expected += len(hit)
        exact += int(hit == set(expected) and got <= set(expected))
    return {"injections": n_inj, "slots": slots, "tp": tp,
            "named": named_total, "named_expected": named_expected,
            "article_recall": ratio(tp, slots),
            "article_precision": ratio(named_expected, named_total),
            "exact": exact, "exact_rate": ratio(exact, n_inj)}


def build(runs: Path, tol: int) -> dict:
    rows, missing = [], []
    pooled = defaultdict(lambda: defaultdict(lambda: defaultdict(int)))
    for system in SYSTEMS:
        d = run_dir(runs, system)
        if not (d / "manifest.jsonl").exists():
            continue
        manifest = sc.load_manifest(d / "manifest.jsonl")
        det = arm2_detected(d / "deterministic-flow-only.score.json")
        for arm in RULE_ARMS:
            p = d / f"{arm}.json"
            if not p.exists():
                missing.append(f"{system}/{arm}")
                continue
            _, findings = sc.load_findings(p)
            named = articles_per_injection(manifest, findings, tol)
            row = {"system": system, "arm": arm,
                   "own": measure(manifest, named, set(named)),
                   "arm2": measure(manifest, named, det) if det is not None else None}
            rows.append(row)
            for cond in ("own", "arm2"):
                if row[cond]:
                    for k in ("injections", "slots", "tp", "exact", "named", "named_expected"):
                        pooled[arm][cond][k] += row[cond][k]
    for arm, conds in pooled.items():
        row = {"system": "all", "arm": arm}
        for cond, c in conds.items():
            row[cond] = {"injections": c["injections"], "slots": c["slots"], "tp": c["tp"],
                         "named": c["named"], "named_expected": c["named_expected"],
                         "article_recall": ratio(c["tp"], c["slots"]),
                         "article_precision": ratio(c["named_expected"], c["named"]),
                         "exact": c["exact"], "exact_rate": ratio(c["exact"], c["injections"])}
        row.setdefault("arm2", None)
        rows.append(row)
    return {"rows": rows, "tolerance": tol, "missing": missing, "note": D1_NOTE}


def render(data: dict) -> str:
    header = ["System", "Arm", "Condition", "Injections", "Article recall", "Article precision", "Exact"]
    rows = []
    for r in data["rows"]:
        for cond, label in (("own", "own detection"), ("arm2", "flow found by Arm 2")):
            m = r.get(cond)
            if not m:
                continue
            rows.append([r["system"], ARM_LABEL[r["arm"]], label, m["injections"],
                         f"{fmt(m['article_recall'])} ({m['tp']}/{m['slots']})",
                         fmt(m["article_precision"]),
                         f"{fmt(m['exact_rate'])} ({m['exact']}/{m['injections']})"])
    md = ["# Table 5.2: attribution accuracy given a detected flow", "",
          f"Held-out seed 2; tolerance {data['tolerance']} lines. " + data["note"], "",
          md_table(header, rows)]
    if data["missing"]:
        md += ["", "Not yet run: " + ", ".join(data["missing"])]
    return "\n".join(md)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Table 5.2 attribution")
    ap.add_argument("--runs", default=str(ROOT / "runs"))
    ap.add_argument("--out", default=str(OUT_DIR))
    ap.add_argument("--tol", type=int, default=5)
    args = ap.parse_args(argv)
    data = build(Path(args.runs), args.tol)
    md = render(data)
    write("attribution", md, data, Path(args.out))
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
