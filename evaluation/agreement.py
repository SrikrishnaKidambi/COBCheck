"""
evaluation/agreement.py  (task 4.3)
───────────────────────────────────
Inter-rater agreement on the precision sample, computed from the two raters'
INDEPENDENT labels (before any discussion, decision D4), and precision after
adjudication.

Agreement (3 labels: violation / not_a_violation / insufficient_evidence):
  raw agreement p_o, each rater's label marginals, Cohen's kappa
  (p_e = sum_k p1_k * p2_k), Gwet's AC1 (p_e = 1/(q-1) * sum_k pi_k (1 - pi_k),
  pi_k = (p1_k + p2_k) / 2, q = 3), the confusion table, and the items the
  raters disagree on (the adjudication list). Items unlabelled by either
  rater are listed and left out.

Precision (only with --adjudicated, the agreed label per item, and the
sample key): per arm, and per arm x rule / system / locality, unweighted and
weighted by the stratum weights from sample.py, in two readings:
  strict  = violation / all labelled items (insufficient evidence counts against)
  lenient = violation / (violation + not_a_violation) (insufficient evidence left out)

Usage:
  python evaluation/agreement.py --rater1 evaluation/precision/labels_rater1.csv \
      --rater2 evaluation/precision/labels_rater2.csv --out evaluation/precision/agreement.json
  python evaluation/agreement.py ... --adjudicated evaluation/precision/adjudicated.csv \
      --key evaluation/precision/sample_key.csv
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

LABELS = ("violation", "not_a_violation", "insufficient_evidence")
_SYNONYMS = {
    "v": "violation", "yes": "violation", "violation": "violation",
    "n": "not_a_violation", "no": "not_a_violation", "not a violation": "not_a_violation",
    "not_a_violation": "not_a_violation", "nav": "not_a_violation",
    "i": "insufficient_evidence", "ie": "insufficient_evidence",
    "insufficient evidence": "insufficient_evidence", "insufficient_evidence": "insufficient_evidence",
}


def norm_label(raw: str) -> str | None:
    s = " ".join(str(raw or "").strip().lower().replace("-", " ").split())
    if not s:
        return None
    if s in _SYNONYMS:
        return _SYNONYMS[s]
    if s.replace(" ", "_") in _SYNONYMS:
        return _SYNONYMS[s.replace(" ", "_")]
    raise ValueError(f"unknown label {raw!r}; use one of {LABELS}")


def read_labels(path: str | Path) -> dict[str, str | None]:
    if str(path).lower().endswith(".xlsx"):
        from openpyxl import load_workbook
        ws = load_workbook(path, read_only=True).active
        it = ws.iter_rows(values_only=True)
        head = [str(h) for h in next(it)]
        rows = [dict(zip(head, r)) for r in it if any(v is not None for v in r)]
        return {str(r["item_id"]).strip(): norm_label(r.get("label") or "") for r in rows}
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return {row["item_id"].strip(): norm_label(row.get("label", "")) for row in csv.DictReader(fh)}


# ─── Agreement ─────────────────────────────────────────────────────────────

def agreement(r1: dict, r2: dict, categories=LABELS) -> dict:
    ids = sorted(set(r1) | set(r2))
    missing = [i for i in ids if not r1.get(i) or not r2.get(i)]
    both = [i for i in ids if r1.get(i) and r2.get(i)]
    n = len(both)
    out = {"items": len(ids), "labelled_by_both": n, "unlabelled": missing,
           "categories": list(categories)}
    if n == 0:
        return {**out, "raw_agreement": None, "cohen_kappa": None, "gwet_ac1": None}
    q = len(categories)
    c1 = Counter(r1[i] for i in both)
    c2 = Counter(r2[i] for i in both)
    p1 = {k: c1[k] / n for k in categories}
    p2 = {k: c2[k] / n for k in categories}
    po = sum(r1[i] == r2[i] for i in both) / n
    pe_k = sum(p1[k] * p2[k] for k in categories)
    pi = {k: (p1[k] + p2[k]) / 2 for k in categories}
    pe_g = sum(pi[k] * (1 - pi[k]) for k in categories) / (q - 1)
    kappa = (po - pe_k) / (1 - pe_k) if pe_k < 1 else (1.0 if po == 1 else None)
    ac1 = (po - pe_g) / (1 - pe_g) if pe_g < 1 else None
    confusion = {a: {b: sum(1 for i in both if r1[i] == a and r2[i] == b) for b in categories}
                 for a in categories}
    return {**out, "raw_agreement": po, "cohen_kappa": kappa, "gwet_ac1": ac1,
            "expected_agreement": {"cohen": pe_k, "gwet": pe_g},
            "marginals": {"rater1": {k: c1[k] for k in categories},
                          "rater2": {k: c2[k] for k in categories}},
            "confusion_rater1_rows": confusion,
            "disagreements": [{"item_id": i, "rater1": r1[i], "rater2": r2[i]}
                              for i in both if r1[i] != r2[i]]}


# ─── Precision after adjudication ──────────────────────────────────────────

def _prec(items: list[tuple[str, float]]) -> dict:
    """items: (label, weight)."""
    def ratio(num, den):
        return num / den if den else None
    v = [w for lab, w in items if lab == "violation"]
    nv = [w for lab, w in items if lab == "not_a_violation"]
    ie = [w for lab, w in items if lab == "insufficient_evidence"]
    return {
        "n": len(items), "violation": len(v), "not_a_violation": len(nv),
        "insufficient_evidence": len(ie),
        "strict": ratio(len(v), len(items)), "lenient": ratio(len(v), len(v) + len(nv)),
        "strict_weighted": ratio(sum(v), sum(v) + sum(nv) + sum(ie)),
        "lenient_weighted": ratio(sum(v), sum(v) + sum(nv)),
    }


def precision(adjudicated: dict, key_rows: list[dict]) -> dict:
    groups = defaultdict(list)
    missing = []
    for row in key_rows:
        lab = adjudicated.get(row["item_id"])
        if not lab:
            missing.append(row["item_id"])
            continue
        w = float(row.get("weight") or 1.0)
        arm = row["arm"]
        groups[("arm", arm)].append((lab, w))
        for dim in ("rule", "system", "locality"):
            groups[(f"arm_x_{dim}", f"{arm}|{row[dim]}")].append((lab, w))
    out = {"not_adjudicated": missing}
    for (dim, val), items in sorted(groups.items()):
        out.setdefault(dim, {})[val] = _prec(items)
    return out


# ─── Report ────────────────────────────────────────────────────────────────

def _f(x):
    return "n/a" if x is None else f"{x:.3f}"


def render(res: dict) -> str:
    a = res["agreement"]
    lines = [f"items={a['items']} labelled_by_both={a['labelled_by_both']} "
             f"unlabelled={len(a['unlabelled'])}",
             f"raw agreement={_f(a['raw_agreement'])}  Cohen's kappa={_f(a['cohen_kappa'])}  "
             f"Gwet's AC1={_f(a['gwet_ac1'])}"]
    if a.get("marginals"):
        for r in ("rater1", "rater2"):
            lines.append(f"  {r}: " + "  ".join(f"{k}={v}" for k, v in a["marginals"][r].items()))
        lines.append(f"  disagreements to adjudicate: {len(a['disagreements'])}")
    p = res.get("precision")
    if p:
        lines.append("precision after adjudication (strict / lenient; weighted in brackets):")
        for arm, s in p.get("arm", {}).items():
            lines.append(f"  {arm:<10} n={s['n']:<4} strict={_f(s['strict'])} ({_f(s['strict_weighted'])})"
                         f"  lenient={_f(s['lenient'])} ({_f(s['lenient_weighted'])})")
        if p["not_adjudicated"]:
            lines.append(f"  not adjudicated: {len(p['not_adjudicated'])} items")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Inter-rater agreement and adjudicated precision")
    ap.add_argument("--rater1", required=True)
    ap.add_argument("--rater2", required=True)
    ap.add_argument("--adjudicated")
    ap.add_argument("--key", help="sample_key.csv (needed with --adjudicated)")
    ap.add_argument("--out")
    args = ap.parse_args(argv)
    res = {"rater1_file": args.rater1, "rater2_file": args.rater2,
           "agreement": agreement(read_labels(args.rater1), read_labels(args.rater2))}
    if args.adjudicated:
        if not args.key:
            ap.error("--adjudicated needs --key")
        with open(args.key, newline="", encoding="utf-8") as fh:
            key_rows = list(csv.DictReader(fh))
        res["precision"] = precision(read_labels(args.adjudicated), key_rows)
    if args.out:
        Path(args.out).write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(render(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
