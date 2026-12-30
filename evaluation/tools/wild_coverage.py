"""Parse coverage and output summary for the wild set (task 2.2).

Reads only saved arm outputs: runs/wild/<repo>/{deterministic-flow-only,full}.json
and prints a Markdown table (one row per repository).

Usage:
  python evaluation/tools/wild_coverage.py [--root runs/wild] [--out evaluation/baselines/wild_coverage.md]
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path


def summarise(repo_dir: Path) -> dict | None:
    full_p, flow_p = repo_dir / "full.json", repo_dir / "deterministic-flow-only.json"
    if not full_p.exists() or not flow_p.exists():
        return None
    full = json.loads(full_p.read_text(encoding="utf-8"))
    flow = json.loads(flow_p.read_text(encoding="utf-8"))
    parse = full.get("parse", [])
    files = len(parse)
    ok = sum(1 for p in parse if not p["empty"] and not p["failed"])
    clean = sum(1 for p in parse if not p["empty"] and not p["failed"] and not p["syntax_errors"])
    rules = Counter(v["rule_id"] for v in full.get("violations", []))
    flows = flow.get("flows", [])
    cross = sum(1 for f in flows if f.get("locality") == "cross_program")
    return {
        "repo": repo_dir.name,
        "files": files,
        "parsed": ok,
        "clean": clean,
        "syntax_errors": sum(p["syntax_errors"] for p in parse),
        "pii": flow.get("pii_fields_found", 0),
        "flows": len(flows),
        "cross": cross,
        "findings": len(full.get("violations", [])),
        "rules": " ".join(f"{r}:{n}" for r, n in sorted(rules.items())),
        "empty_files": [p["file"].split("/")[-1] for p in parse if p["empty"] or p["failed"]],
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="runs/wild")
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    rows = [r for d in sorted(Path(a.root).iterdir(), key=lambda p: p.name.lower()) if d.is_dir()
            for r in [summarise(d)] if r]
    out = ["| Repository | Files | Parsed (non-empty) | Without syntax errors | Syntax errors | PII fields | Flows (cross) | Full findings | Findings per rule |",
           "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        out.append(f"| {r['repo']} | {r['files']} | {r['parsed']} | {r['clean']} | {r['syntax_errors']} | {r['pii']} | "
                   f"{r['flows']} ({r['cross']}) | {r['findings']} | {r['rules']} |")
    t = {k: sum(r[k] for r in rows) for k in ("files", "parsed", "clean", "syntax_errors", "pii", "flows", "cross", "findings")}
    out.append(f"| **Total** | {t['files']} | {t['parsed']} | {t['clean']} | {t['syntax_errors']} | {t['pii']} | "
               f"{t['flows']} ({t['cross']}) | {t['findings']} | |")
    out.append("")
    for r in rows:
        if r["empty_files"]:
            out.append(f"- {r['repo']}: empty/failed: {', '.join(r['empty_files'])}")
    text = "\n".join(out) + "\n"
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
