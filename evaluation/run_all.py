"""
evaluation/run_all.py  (task 5.4)
─────────────────────────────────
One command that regenerates every score and table from SAVED outputs. It
never reruns an arm (those take hours and, for LLM arms, a model server);
it rescores and re-tabulates what runs/ holds, so the same inputs always
give the same files.

Steps (each is skipped, with a note, when its inputs are missing):
  1. score.py for every runs/<system>-eval/<arm>.json
     -> <arm>.score.json and <arm>.score.txt (tolerance 5, all arms)
  2. checks.py (brief checks a-d) per system with full + flow-only outputs
     and the injected/control trees -> checks.txt   [--skip-checks to omit]
  3. wild-set coverage -> evaluation/baselines/wild_coverage.md
  4. tables 5.1 locality, 5.2 attribution, 5.3 tolerance -> tables/out/
  5. agreement.py when both rater sheets hold labels, and adjudicated
     precision when evaluation/precision/adjudicated.csv exists
     -> evaluation/precision/agreement.json / .txt

Usage:
  python evaluation/run_all.py              # everything
  python evaluation/run_all.py --skip-checks
"""

from __future__ import annotations

import argparse
import csv
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable
SYSTEMS = ("genapp", "carddemo", "cbsa")
ARMS = ("llm-only", "deterministic-flow-only", "full", "hybrid", "llm-flow-only")


def run(cmd: list[str], out_file: Path | None = None) -> int:
    res = subprocess.run([PY, *cmd], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                         env={**__import__("os").environ, "PYTHONIOENCODING": "utf-8"})
    if out_file is not None:
        out_file.write_text(res.stdout, encoding="utf-8")
    if res.returncode != 0:
        print(f"    FAILED ({res.returncode}): {' '.join(cmd)}\n{res.stderr[-1500:]}")
    return res.returncode


def _rel(p: Path) -> str:
    return p.relative_to(ROOT).as_posix()


def _has_labels(p: Path) -> bool:
    if not p.exists():
        return False
    if p.suffix.lower() == ".xlsx":
        sys.path.insert(0, str(ROOT / "evaluation"))
        from agreement import read_labels
        return any(read_labels(p).values())
    with open(p, newline="", encoding="utf-8-sig") as fh:
        return any((row.get("label") or "").strip() for row in csv.DictReader(fh))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Regenerate every score and table from saved outputs")
    ap.add_argument("--skip-checks", action="store_true", help="omit checks.py (needs injected trees)")
    args = ap.parse_args(argv)
    runs = ROOT / "runs"
    failures = 0

    print("1. scores")
    for s in SYSTEMS:
        d = runs / f"{s}-eval"
        for arm in ARMS:
            out = d / f"{arm}.json"
            if not out.exists():
                continue
            rc = run(["evaluation/score.py", "--manifest", _rel(d / "manifest.jsonl"),
                      "--findings", _rel(out), "--out", _rel(d / f"{arm}.score.json")],
                     d / f"{arm}.score.txt")
            failures += rc != 0
            print(f"   {s}/{arm}: {'ok' if rc == 0 else 'FAILED'}")

    print("2. checks (a)-(d)")
    for s in SYSTEMS:
        d = runs / f"{s}-eval"
        if args.skip_checks:
            print("   skipped (--skip-checks)")
            break
        if not ((d / "full.json").exists() and (d / "deterministic-flow-only.json").exists()):
            print(f"   {s}: skipped (needs full and flow-only outputs)")
            continue
        if not ((d / "injected").is_dir() and (d / "control").is_dir()):
            print(f"   {s}: skipped (injected/control trees missing; scripts/lab/fetch_corpora.sh)")
            continue
        rc = run(["evaluation/checks.py", "--run-dir", _rel(d), "--full", _rel(d / "full.json"),
                  "--flow", _rel(d / "deterministic-flow-only.json")], d / "checks.txt")
        failures += rc != 0
        print(f"   {s}: {'PASS' if rc == 0 else 'FAIL (see checks.txt)'}")

    print("3. wild-set coverage")
    if (runs / "wild").is_dir():
        rc = run(["evaluation/tools/wild_coverage.py", "--out", "evaluation/baselines/wild_coverage.md"])
        failures += rc != 0
        print(f"   {'ok' if rc == 0 else 'FAILED'}")
    else:
        print("   skipped (no runs/wild)")

    print("4. tables")
    for t in ("locality", "attribution", "tolerance"):
        rc = run([f"tables/{t}.py"])
        failures += rc != 0
        print(f"   tables/out/{t}.md: {'ok' if rc == 0 else 'FAILED'}")

    print("5. agreement / precision")
    prec = ROOT / "evaluation" / "precision"
    # the raters fill the .xlsx sheets; the .csv copies are the blank originals
    sheets = sorted(prec.glob("labels_*.xlsx")) if prec.is_dir() else []
    if len(sheets) != 2:
        sheets = sorted(prec.glob("labels_*.csv")) if prec.is_dir() else []
    sheets.sort(key=lambda p: (p.stem != "labels_srikrishna", p.stem))   # D4 order: rater 1 first
    if len(sheets) == 2 and all(_has_labels(p) for p in sheets):
        cmd = ["evaluation/agreement.py", "--rater1", _rel(sheets[0]), "--rater2", _rel(sheets[1]),
               "--out", _rel(prec / "agreement.json")]
        if (prec / "adjudicated.csv").exists():
            cmd += ["--adjudicated", _rel(prec / "adjudicated.csv"), "--key", _rel(prec / "sample_key.csv")]
        rc = run(cmd, prec / "agreement.txt")
        failures += rc != 0
        print(f"   {'ok' if rc == 0 else 'FAILED'}")
    else:
        print("   skipped (needs two labelled rater sheets in evaluation/precision/)")

    print("DONE" if not failures else f"DONE WITH {failures} FAILURE(S)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
