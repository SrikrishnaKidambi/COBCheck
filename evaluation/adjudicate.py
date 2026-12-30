"""
evaluation/adjudicate.py  (Phase 4, after task 4.3)
───────────────────────────────────────────────────
Adjudication of the precision sample. The two raters' independent sheets are
never edited (their agreement is computed from them, D4); the agreed label
for each disagreement goes into a separate sheet.

  make   adjudication.xlsx: one row per item the raters disagree on, with both
         labels and notes, the code excerpt, and a blank final_label (dropdown)
         and reason, for the raters to fill in together.
  merge  adjudicated.csv: one label per item for all items (the shared label
         where the raters agreed, final_label where they did not), the input of
         `agreement.py --adjudicated`. Fails if any final_label is missing.

Usage:
  python evaluation/adjudicate.py make
  python evaluation/adjudicate.py merge
"""

from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))

from agreement import LABELS, norm_label  # noqa: E402

PREC = ROOT / "evaluation" / "precision"
COLUMNS = ["item_id", "system", "rule", "gdpr_article", "pii_field", "source", "sink",
           "sink_kind", "path", "file", "excerpt",
           "label_srikrishna", "notes_srikrishna", "label_saikrishna", "notes_saikrishna",
           "final_label", "reason"]


def _rows(path: Path) -> dict[str, dict]:
    from openpyxl import load_workbook
    ws = load_workbook(path, read_only=True).active
    it = ws.iter_rows(values_only=True)
    head = [str(h) for h in next(it)]
    out = {}
    for r in it:
        if r and r[0]:
            d = {h: ("" if v is None else str(v)) for h, v in zip(head, r)}
            out[d["item_id"].strip()] = d
    return out


def make(r1: Path, r2: Path, out: Path) -> int:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.worksheet.datavalidation import DataValidation
    a, b = _rows(r1), _rows(r2)
    items = [i for i in sorted(a) if norm_label(a[i]["label"]) != norm_label(b[i]["label"])]
    wb = Workbook()
    ws = wb.active
    ws.title = "adjudication"
    ws.append(COLUMNS)
    for i in items:
        x, y = a[i], b[i]
        ws.append([x["item_id"], x["system"], x["rule"], x["gdpr_article"], x["pii_field"],
                   x["source"], x["sink"], x["sink_kind"], x["path"], x["file"], x["excerpt"],
                   norm_label(x["label"]), x["notes"], norm_label(y["label"]), y["notes"], "", ""])
    widths = dict(zip(COLUMNS, [7, 14, 6, 11, 20, 22, 18, 14, 24, 28, 80, 18, 40, 18, 40, 22, 40]))
    top = Alignment(vertical="top", wrap_text=True)
    for c, col in enumerate(COLUMNS, 1):
        letter = ws.cell(row=1, column=c).column_letter
        ws.column_dimensions[letter].width = widths[col]
        ws.cell(row=1, column=c).font = Font(bold=True)
        for r in range(2, len(items) + 2):
            cell = ws.cell(row=r, column=c)
            cell.alignment = top
            if col == "excerpt":
                cell.font = Font(name="Consolas", size=9)
            if col in ("final_label", "reason"):
                cell.fill = PatternFill("solid", fgColor="FFF2CC")
    letter = ws.cell(row=1, column=COLUMNS.index("final_label") + 1).column_letter
    dv = DataValidation(type="list", formula1='"' + ",".join(LABELS) + '"', allow_blank=True)
    dv.add(f"{letter}2:{letter}{len(items) + 1}")
    ws.add_data_validation(dv)
    ws.freeze_panes = "B2"
    wb.save(out)
    print(f"{len(items)} disagreements -> {out}")
    return 0


def merge(r1: Path, r2: Path, adj: Path, out: Path) -> int:
    a, b, d = _rows(r1), _rows(r2), _rows(adj)
    rows, missing = [], []
    for i in sorted(a):
        la, lb = norm_label(a[i]["label"]), norm_label(b[i]["label"])
        if la == lb and la:
            rows.append({"item_id": i, "label": la, "source": "agreed"})
            continue
        fin = norm_label(d.get(i, {}).get("final_label", ""))
        if not fin:
            missing.append(i)
            continue
        rows.append({"item_id": i, "label": fin, "source": "adjudicated"})
    if missing:
        print(f"final_label missing for {len(missing)} items: {', '.join(missing)}", file=sys.stderr)
        return 1
    with open(out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["item_id", "label", "source"])
        w.writeheader()
        w.writerows(rows)
    n_adj = sum(r["source"] == "adjudicated" for r in rows)
    print(f"{len(rows)} items ({len(rows) - n_adj} agreed, {n_adj} adjudicated) -> {out}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Adjudication sheet and merged final labels")
    ap.add_argument("step", choices=["make", "merge"])
    ap.add_argument("--rater1", default=str(PREC / "labels_srikrishna.xlsx"))
    ap.add_argument("--rater2", default=str(PREC / "labels_saikrishna.xlsx"))
    ap.add_argument("--sheet", default=str(PREC / "adjudication.xlsx"))
    ap.add_argument("--out", default=str(PREC / "adjudicated.csv"))
    args = ap.parse_args(argv)
    if args.step == "make":
        if Path(args.sheet).exists():
            print(f"{args.sheet} exists; not overwritten", file=sys.stderr)
            return 1
        return make(Path(args.rater1), Path(args.rater2), Path(args.sheet))
    return merge(Path(args.rater1), Path(args.rater2), Path(args.sheet), Path(args.out))


if __name__ == "__main__":
    raise SystemExit(main())
