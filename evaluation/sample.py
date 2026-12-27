"""
evaluation/sample.py  (task 4.1 + 4.2)
──────────────────────────────────────
Stratified sample of UNSCORED findings for the real-code precision study,
plus one blank label sheet per rater.

Unscored findings = findings that no injection explains:
  - every finding on the wild set (runs/wild/<repo>/<arm>.json, uninjected);
  - findings on GenApp / CardDemo / CBSA (runs/<system>-eval/<arm>.json)
    that score.py's `assign` places on NO injection site (they sit in the
    systems' original code).
Findings without a usable sink line (line 0) cannot be shown to a rater and
are counted, not sampled.

Design
──────
- Rule arms only (full, llm-only, hybrid): the labels judge a GDPR finding.
- Equal share per arm present (so arm precisions are comparable); within an
  arm, strata = (system, rule, locality) with system = genapp | carddemo |
  cbsa | wild. The arm's share is spread over its strata in proportion to
  sqrt(stratum size) (largest remainder, at least 1 while budget lasts), so
  rare rules are seen without the big strata swamping the sample. Each item
  carries its stratum weight (population / sampled) for weighted precision.
- Fixed seed; pool sorted before sampling; same inputs -> same sample.
- Raters are BLIND to the arm: rater sheets hold no arm, no finding id and
  no tool rationale (its wording would reveal the arm), items are shuffled; the arm and the link back to the finding
  are only in sample_key.csv (do not open it before labelling).

Outputs (default evaluation/precision/):
  sample_key.csv          item_id -> system, arm, rule, locality, weight, finding
  labels_<rater>.csv      one per rater (D4: two raters), label column blank
  sample_summary.json     seed, inputs (+sha256), pool and sample per stratum

Usage:
  python evaluation/sample.py                       # defaults: N=100, seed 4401
  python evaluation/sample.py --n 100 --seed 4401 --raters srikrishna rater2
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import random
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "evaluation"))

import score as sc                                         # noqa: E402
from cobcheck.sources import find_cobol_files              # noqa: E402

RULE_ARMS = ("full", "llm-only", "hybrid")
EVAL_SYSTEMS = ("genapp", "carddemo", "cbsa")
LABELS = ("violation", "not_a_violation", "insufficient_evidence")
DEFAULT_SEED = 4401
EXCERPT_RADIUS = 6

WILD_SRC = {   # runs/wild/<name> -> source folder (testbeds/, gitignored)
    "pratikdastw_hlasm_cics_cobol_sample": "testbeds/wild/pratikdastw_hlasm_cics_cobol_sample",
    "Nantero1_zBANK": "testbeds/wild/Nantero1_zBANK",
    "NSEvent_cobol-banking-system": "testbeds/wild/NSEvent_cobol-banking-system",
    "ajaywal_Claims_Processing_Insurance_App_Cobol": "testbeds/wild/ajaywal_Claims_Processing_Insurance_App_Cobol",
}


def _wild_src(name: str) -> Path:
    return ROOT / WILD_SRC.get(name, f"testbeds/wild/xcobol/{name}")


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


# ─── Pool ──────────────────────────────────────────────────────────────────

def _finding_fields(f: dict) -> dict:
    prog, line = sc._sink(f)
    src = f.get("source") if isinstance(f.get("source"), dict) else {}
    return {
        "rule": str(f.get("rule_id", "")).upper(),
        "article": f.get("gdpr_article", ""),
        "locality": f.get("locality") or "unknown",
        "field": f.get("pii_field", ""),
        "category": f.get("pii_category", ""),
        "source_program": src.get("program", f.get("source_program", "")),
        "source_line": src.get("line", f.get("source_line", 0)),
        "source_copybook": src.get("copybook", f.get("source_copybook", "")),
        "sink_program": prog,
        "sink_line": line,
        "sink_kind": (f.get("sink") or {}).get("kind", "") if isinstance(f.get("sink"), dict)
                     else f.get("sink_kind", ""),
        "boundaries": "; ".join(f.get("boundary_crossings") or []),
        "rationale": f.get("rationale", ""),
        "finding_id": f.get("violation_id", ""),
    }


def build_pool(runs_dir: Path, arms=RULE_ARMS, tol: int = 5):
    """(pool items, inputs, counts). Each item: system, unit (repo or system),
    src_root, arm + _finding_fields."""
    pool, inputs = [], []
    counts = defaultdict(lambda: defaultdict(int))
    units = [(s, s, runs_dir / f"{s}-eval", runs_dir / f"{s}-eval" / "injected") for s in EVAL_SYSTEMS]
    wild_root = runs_dir / "wild"
    if wild_root.is_dir():
        units += [("wild", d.name, d, _wild_src(d.name)) for d in sorted(wild_root.iterdir()) if d.is_dir()]
    for system, unit, d, src_root in units:
        manifest = sc.load_manifest(d / "manifest.jsonl") if (d / "manifest.jsonl").exists() else []
        for arm in arms:
            p = d / f"{arm}.json"
            if not p.exists():
                continue
            detected, findings = sc.load_findings(p)
            if detected not in RULE_ARMS:
                continue
            inputs.append({"file": p.relative_to(ROOT).as_posix() if p.is_relative_to(ROOT) else str(p),
                           "sha256": _sha(p), "findings": len(findings)})
            c = counts[f"{system}/{arm}"]
            for f in findings:
                c["findings"] += 1
                if sc._sink(f)[1] <= 0:
                    c["line0"] += 1
                    continue
                if manifest and sc.assign(f, manifest, tol) is not None:
                    c["on_injection"] += 1
                    continue
                c["pool"] += 1
                pool.append({"system": system, "unit": unit, "src_root": str(src_root),
                             "arm": arm, **_finding_fields(f)})
    return pool, inputs, {k: dict(v) for k, v in counts.items()}


# ─── Allocation and sampling ───────────────────────────────────────────────

def allocate(sizes: dict, n: int) -> dict:
    """Spread n over strata in proportion to sqrt(size), largest remainder,
    never more than a stratum holds; at least 1 per stratum while n lasts."""
    keys = sorted(k for k, v in sizes.items() if v > 0)
    if not keys or n <= 0:
        return {k: 0 for k in sizes}
    n = min(n, sum(sizes[k] for k in keys))
    alloc = {k: 0 for k in sizes}
    if n < len(keys):                      # fewer slots than strata: largest strata first
        for k in sorted(keys, key=lambda k: (-sizes[k], k))[:n]:
            alloc[k] = 1
        return alloc
    for k in keys:
        alloc[k] = 1
    left = n - len(keys)
    while left > 0:
        open_keys = [k for k in keys if alloc[k] < sizes[k]]
        w = {k: math.sqrt(sizes[k]) for k in open_keys}
        tot = sum(w.values())
        quota = {k: left * w[k] / tot for k in open_keys}
        add = {k: min(int(quota[k]), sizes[k] - alloc[k]) for k in open_keys}
        given = sum(add.values())
        if given == 0:                     # hand out by largest remainder
            for k in sorted(open_keys, key=lambda k: (-(quota[k] - int(quota[k])), -sizes[k], k)):
                if left == 0:
                    break
                if alloc[k] < sizes[k]:
                    alloc[k] += 1
                    left -= 1
            continue
        for k, a in add.items():
            alloc[k] += a
        left -= given
    return alloc


def _item_key(it: dict) -> tuple:
    return (it["system"], it["unit"], it["arm"], it["rule"], it["sink_program"],
            int(it["sink_line"]), it["field"], str(it["source_program"]), it["finding_id"])


def draw(pool: list[dict], n: int, seed: int):
    """(sample items with weights, per-stratum table)."""
    rng = random.Random(seed)
    arms = sorted({it["arm"] for it in pool})
    per_arm = {a: n // len(arms) + (1 if i < n % len(arms) else 0) for i, a in enumerate(arms)} if arms else {}
    strata = defaultdict(list)
    for it in sorted(pool, key=_item_key):
        strata[(it["arm"], it["system"], it["rule"], it["locality"])].append(it)
    sample, table = [], []
    for arm in arms:
        sizes = {k: len(v) for k, v in strata.items() if k[0] == arm}
        alloc = allocate(sizes, per_arm[arm])
        for k in sorted(sizes):
            m = alloc[k]
            chosen = rng.sample(strata[k], m) if m else []
            weight = sizes[k] / m if m else None
            for it in chosen:
                sample.append({**it, "weight": round(weight, 4)})
            table.append({"arm": k[0], "system": k[1], "rule": k[2], "locality": k[3],
                          "population": sizes[k], "sampled": m})
    return sample, table


# ─── Sheets ────────────────────────────────────────────────────────────────

def excerpt(src_root: str, program: str, line: int, radius: int = EXCERPT_RADIUS,
            _cache: dict = {}) -> tuple[str, str]:
    """(file path, numbered lines around `line`) of `program` under src_root."""
    root = Path(src_root)
    if root not in _cache:
        _cache[root] = {p.stem.upper(): p for p in find_cobol_files([str(root)])} if root.is_dir() else {}
    path = _cache[root].get(str(program).upper())
    if path is None:
        return "", "(source not found on this machine)"
    lines = path.read_text(encoding="latin-1").splitlines()
    if line > len(lines):
        rel = path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else path.as_posix()
        return rel, f"(the reported line {line} does not exist: the file has {len(lines)} lines)"
    a, z = max(1, line - radius), min(len(lines), line + radius)
    body = "\n".join(f"{'>' if i == line else ' '}{i:>5}| {lines[i - 1].rstrip()}" for i in range(a, z + 1))
    try:
        rel = path.relative_to(ROOT).as_posix()
    except ValueError:
        rel = path.as_posix()
    return rel, body


RATER_COLUMNS = ["item_id", "system", "rule", "gdpr_article", "pii_field", "pii_category",
                 "source", "sink", "sink_kind", "path", "file", "excerpt",
                 "label", "notes"]
KEY_COLUMNS = ["item_id", "system", "unit", "arm", "rule", "gdpr_article", "locality",
               "weight", "finding_id", "sink_program", "sink_line", "pii_field"]


def write_xlsx(path: Path, rows: list[dict]) -> None:
    """Excel copy of a rater sheet: label is a dropdown, the excerpt is wrapped
    in a monospaced font. Same columns and rows as the CSV."""
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Alignment, Font, PatternFill
        from openpyxl.worksheet.datavalidation import DataValidation
    except ImportError:
        print("openpyxl not installed: Excel sheet skipped (CSV written)", file=sys.stderr)
        return
    wb = Workbook()
    ws = wb.active
    ws.title = "labels"
    ws.append(RATER_COLUMNS)
    for r in rows:
        ws.append([r[c] for c in RATER_COLUMNS])
    widths = {"item_id": 7, "system": 14, "rule": 6, "gdpr_article": 11, "pii_field": 20,
              "pii_category": 14, "source": 24, "sink": 18, "sink_kind": 14, "path": 28,
              "file": 30, "excerpt": 90, "label": 22, "notes": 40}
    top = Alignment(vertical="top", wrap_text=True)
    for i, col in enumerate(RATER_COLUMNS, 1):
        letter = ws.cell(row=1, column=i).column_letter
        ws.column_dimensions[letter].width = widths[col]
        ws.cell(row=1, column=i).font = Font(bold=True)
        for row in range(2, len(rows) + 2):
            cell = ws.cell(row=row, column=i)
            cell.alignment = top
            if col == "excerpt":
                cell.font = Font(name="Consolas", size=9)
            if col in ("label", "notes"):
                cell.fill = PatternFill("solid", fgColor="FFF2CC")
    lab = RATER_COLUMNS.index("label") + 1
    letter = ws.cell(row=1, column=lab).column_letter
    dv = DataValidation(type="list", formula1='"' + ",".join(LABELS) + '"', allow_blank=True)
    dv.add(f"{letter}2:{letter}{len(rows) + 1}")
    ws.add_data_validation(dv)
    ws.freeze_panes = "B2"
    wb.save(path)


def write_outputs(sample: list[dict], table: list[dict], counts: dict, inputs: list[dict],
                  out_dir: Path, raters: list[str], n: int, seed: int, tol: int) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed + 1)
    order = list(range(len(sample)))
    rng.shuffle(order)                                  # rater order hides arm/strata
    rows, key_rows = [], []
    for pos, idx in enumerate(order, start=1):
        it = sample[idx]
        item_id = f"P{pos:03d}"
        file, ex = excerpt(it["src_root"], it["sink_program"], int(it["sink_line"]))
        src = f"{it['source_program']}" + (f" ({it['source_copybook']})" if it["source_copybook"] else "") \
              + f" line {it['source_line']}"
        rows.append({"item_id": item_id, "system": it["unit"], "rule": it["rule"],
                     "gdpr_article": it["article"], "pii_field": it["field"],
                     "pii_category": it["category"], "source": src,
                     "sink": f"{it['sink_program']} line {it['sink_line']}",
                     "sink_kind": it["sink_kind"], "path": it["boundaries"],
                     "file": file, "excerpt": ex,
                     "label": "", "notes": ""})
        key_rows.append({"item_id": item_id, "system": it["system"], "unit": it["unit"],
                         "arm": it["arm"], "rule": it["rule"], "gdpr_article": it["article"],
                         "locality": it["locality"], "weight": it["weight"],
                         "finding_id": it["finding_id"], "sink_program": it["sink_program"],
                         "sink_line": it["sink_line"], "pii_field": it["field"]})
    rows.sort(key=lambda r: r["item_id"])
    key_rows.sort(key=lambda r: r["item_id"])
    for rater in raters:
        with open(out_dir / f"labels_{rater}.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=RATER_COLUMNS)
            w.writeheader()
            w.writerows(rows)
        write_xlsx(out_dir / f"labels_{rater}.xlsx", rows)
    with open(out_dir / "sample_key.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=KEY_COLUMNS)
        w.writeheader()
        w.writerows(key_rows)
    summary = {"n_requested": n, "n_sampled": len(sample), "seed": seed, "tolerance": tol,
               "labels": list(LABELS), "raters": raters, "inputs": inputs,
               "counts": counts, "strata": table,
               "instructions": ("Label each item independently: violation / not_a_violation / "
                                "insufficient_evidence. Do not open sample_key.csv and do not "
                                "discuss items before both sheets are complete (D4).")}
    (out_dir / "sample_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--runs", default=str(ROOT / "runs"))
    ap.add_argument("--out", default=str(ROOT / "evaluation" / "precision"))
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ap.add_argument("--tol", type=int, default=5)
    ap.add_argument("--arms", nargs="+", default=list(RULE_ARMS))
    ap.add_argument("--raters", nargs="+", default=["rater1", "rater2"])
    args = ap.parse_args(argv)
    pool, inputs, counts = build_pool(Path(args.runs), tuple(args.arms), args.tol)
    if not pool:
        print("no unscored findings found", file=sys.stderr)
        return 1
    sample, table = draw(pool, args.n, args.seed)
    write_outputs(sample, table, counts, inputs, Path(args.out), args.raters, args.n,
                  args.seed, args.tol)
    arms = sorted({s["arm"] for s in sample})
    print(f"pool={len(pool)} sampled={len(sample)} arms={arms} -> {args.out}")
    for a in arms:
        print(f"  {a}: {sum(s['arm'] == a for s in sample)} items")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
