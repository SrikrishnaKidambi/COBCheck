#!/usr/bin/env python3
"""
evaluate.py
===========
Research-grade scoring of COBCheck arms against injected ground truth.

Design contract (per the paper's evaluation brief):
  - Recall          = injected sites detected / injected sites
  - Precision (FP)  = twin-site detections, per cured article
  - F1              = harmonic mean of the above
  - Native findings = reported separately, never scored as FP
  - Article-level   = reported per GDPR article, not pooled
  - Locality split  = intra vs. cross-program recall reported separately

Matching is location-based on (program, line) of the finding's source OR
sink, with a configurable tolerance in lines.

Arms:
  full      -- the full COBCheck pipeline (taint + rules)
  llm-only  -- the LLM-only baseline
  flow-only -- taint engine with the rule layer disabled (ablation)

Usage
-----
  python evaluate.py \\
      --repo carddemo \\
      --injected runs/carddemo-eval/injected \\
      --manifest runs/carddemo-eval/manifest.jsonl \\
      --out-dir  runs/carddemo-eval/scores \\
      --arms full llm-only \\
      --tolerance 5
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path


# ─── Tool rule -> article map (from cobcheck/gdpr/rules.py) ──────────────────
RULE_TO_ARTICLE = {
    "R1":  "Art. 5(1)(f)", "R1B": "Art. 32",
    "R2":  "Art. 6(1)",
    "R3":  "Art. 44",
    "R4":  "Art. 5(1)(f)", "R4B": "Art. 32",
    "R5":  "Art. 9",
    "R6":  "Art. 10",
    "R7":  "Art. 5(1)(e)",
    "R8":  "Art. 6(4)",
    "R9":  "Art. 5(1)(c)",
}

# Violation family <-> compliant twin. A twin detection = FP for the cured article.
TWIN_PAIRS = {
    "ART5F_32_LOG_UNMASKED":            "ART5F_32_LOG_MASKED",
    "ART5F_32_ATREST_UNMASKED":         "ART5F_32_ATREST_MASKED",
    "ART6_1_NO_BASIS":                  "ART6_1_WITH_BASIS",
    "ART5E_NO_RETENTION":               "ART5E_WITH_RETENTION",
    "ART9_SPECIAL_CATEGORY_NO_CONSENT": "ART9_SPECIAL_CATEGORY_WITH_CONSENT",
}


# ─── IO ─────────────────────────────────────────────────────────────────────
def load_manifest(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def load_findings(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "violations" in data:
        return data["violations"]
    if isinstance(data, list):
        return data
    raise ValueError(f"Unrecognised findings format in {path}")


def run_arm(arm: str, src: Path, out_json: Path, groq_key: str | None) -> None:
    out_json.parent.mkdir(parents=True, exist_ok=True)

    # --copybooks now expands recursively inside the CLI, so a single
    # top-level path is enough. See cobcheck/cli.py::_expand_copybook_dirs.
    common = ["--src", str(src), "--copybooks", str(src)]

    if arm == "full":
        cmd = [sys.executable, "-m", "cobcheck.cli",
               *common, "--output", str(out_json)]
    elif arm == "llm-only":
        if not groq_key:
            raise SystemExit("--groq-key required for llm-only arm")
        cmd = [sys.executable, "-m", "cobcheck.cli",
               "--arm", "llm-only",
               *common, "--output", str(out_json),
               "--groq-key", groq_key]
    elif arm == "flow-only":
        cmd = [sys.executable, "-m", "cobcheck.cli",
               *common, "--output", str(out_json), "--rules", "none"]
    else:
        raise ValueError(f"Unknown arm: {arm}")

    print(f"[run] {' '.join(cmd)}")
    r = subprocess.run(cmd)
    if r.returncode != 0:
        raise SystemExit(f"Arm '{arm}' exited with code {r.returncode}")


# ─── Matching ───────────────────────────────────────────────────────────────
def finding_locs(f: dict) -> list[tuple[str, int]]:
    locs = []
    for side in ("source", "sink"):
        b = f.get(side) or {}
        prog = (b.get("program") or "").strip().upper()
        line = int(b.get("line") or 0)
        if prog:
            locs.append((prog, line))
    return locs


def finding_matches(finding: dict, inj: dict, tol: int) -> bool:
    for site in inj["sites"]:
        sp = str(site["program_id"]).upper()
        ls, le = int(site["line_start"]), int(site["line_end"])
        for fp, fl in finding_locs(finding):
            if fp == sp and (ls - tol) <= fl <= (le + tol):
                return True
    return False


# ─── Scoring ────────────────────────────────────────────────────────────────
def score(manifest: list[dict], findings: list[dict], tol: int) -> dict:
    # Map: injection_id -> [findings that land on it]
    hits = defaultdict(list)
    matched_idx = set()
    for idx, f in enumerate(findings):
        for inj in manifest:
            if finding_matches(f, inj, tol):
                hits[inj["injection_id"]].append(f)
                matched_idx.add(idx)
                break
    natives = [f for i, f in enumerate(findings) if i not in matched_idx]

    # ── Family-level ────────────────────────────────────────────────────
    fam = defaultdict(lambda: {"injected": 0, "detected": 0, "locality": ""})
    for inj in manifest:
        s = fam[inj["scenario_id"]]
        s["injected"] += 1
        s["locality"] = inj["locality_mechanism"]
        if inj["injection_id"] in hits:
            s["detected"] += 1
    for s in fam.values():
        s["recall"] = s["detected"] / s["injected"] if s["injected"] else 0.0

    # ── Article-level: recall + FP from twins ───────────────────────────
    fam_arts = {}
    for inj in manifest:
        if inj["predicted_articles"]:
            fam_arts[inj["scenario_id"]] = set(inj["predicted_articles"])

    art = defaultdict(lambda: {"n_viol": 0, "tp": 0, "fp": 0, "n_twin": 0})
    for f_id, arts in fam_arts.items():
        s = fam[f_id]
        for a in arts:
            art[a]["n_viol"] += s["injected"]
            art[a]["tp"]     += s["detected"]

    for viol_fam, twin_fam in TWIN_PAIRS.items():
        if twin_fam not in fam:
            continue
        twin = fam[twin_fam]
        for a in fam_arts.get(viol_fam, set()):
            art[a]["fp"]     += twin["detected"]
            art[a]["n_twin"] += twin["injected"]

    for a, s in art.items():
        s["recall"]    = s["tp"] / s["n_viol"] if s["n_viol"] else 0.0
        s["precision"] = (s["tp"] / (s["tp"] + s["fp"])) if (s["tp"] + s["fp"]) else None
        p, r = s["precision"], s["recall"]
        s["f1"] = (2 * p * r / (p + r)) if (p is not None and (p + r) > 0) else None

    # ── Rule-level: which tool rules fired on injected sites ────────────
    rule = defaultdict(lambda: {"tp": 0, "fp": 0, "n_viol": 0})
    rule_arts = dict(RULE_TO_ARTICLE)
    for inj in manifest:
        for r, a in rule_arts.items():
            if a in inj["predicted_articles"]:
                rule[r]["n_viol"] += 1
    for inj in manifest:
        if not inj["predicted_articles"]:
            continue
        fired = {f.get("rule_id") for f in hits.get(inj["injection_id"], [])}
        for r in fired:
            if r in rule_arts and rule_arts[r] in inj["predicted_articles"]:
                rule[r]["tp"] += 1
    for viol_fam, twin_fam in TWIN_PAIRS.items():
        cured = fam_arts.get(viol_fam, set())
        for inj in manifest:
            if inj["scenario_id"] != twin_fam:
                continue
            fired = {f.get("rule_id") for f in hits.get(inj["injection_id"], [])}
            for r in fired:
                if r in rule_arts and rule_arts[r] in cured:
                    rule[r]["fp"] += 1
    for r, s in rule.items():
        s["recall"]    = s["tp"] / s["n_viol"] if s["n_viol"] else 0.0
        s["precision"] = (s["tp"] / (s["tp"] + s["fp"])) if (s["tp"] + s["fp"]) else None
        p, rec = s["precision"], s["recall"]
        s["f1"] = (2 * p * rec / (p + rec)) if (p is not None and (p + rec) > 0) else None

    # ── Locality split ──────────────────────────────────────────────────
    loc = defaultdict(lambda: {"injected": 0, "detected": 0})
    for f_id, s in fam.items():
        l = s["locality"] or "intra"
        loc[l]["injected"] += s["injected"]
        loc[l]["detected"] += s["detected"]
    for l, s in loc.items():
        s["recall"] = s["detected"] / s["injected"] if s["injected"] else 0.0

    # ── Overall ─────────────────────────────────────────────────────────
    tot_inj = sum(s["injected"] for s in fam.values())
    tot_det = sum(s["detected"] for s in fam.values())
    overall = {
        "total_injected":     tot_inj,
        "total_detected":     tot_det,
        "overall_recall":     tot_det / tot_inj if tot_inj else 0.0,
        "native_findings":    len(natives),
        "total_findings":     len(findings),
    }

    return {
        "overall":     overall,
        "per_article": {k: dict(v) for k, v in sorted(art.items())},
        "per_rule":    {k: dict(v) for k, v in sorted(rule.items())},
        "per_family":  {k: dict(v) for k, v in sorted(fam.items())},
        "per_locality":{k: dict(v) for k, v in sorted(loc.items())},
    }


# ─── Reporting ──────────────────────────────────────────────────────────────
def print_report(arm: str, s: dict) -> None:
    o = s["overall"]
    print(f"\n{'=' * 80}")
    print(f"ARM: {arm}   ({o['total_detected']}/{o['total_injected']} detected, "
          f"recall={o['overall_recall']:.2%})")
    print(f"{'=' * 80}")

    print(f"\n  Per GDPR article:")
    print(f"    {'article':<18}{'n':>5}{'TP':>5}{'FP':>5}{'recall':>9}{'prec':>8}{'F1':>8}")
    for a, st in s["per_article"].items():
        p = f"{st['precision']:.2f}" if st["precision"] is not None else "n/a"
        f = f"{st['f1']:.2f}"        if st["f1"]        is not None else "n/a"
        print(f"    {a:<18}{st['n_viol']:>5}{st['tp']:>5}{st['fp']:>5}"
              f"{st['recall']:>9.2f}{p:>8}{f:>8}")

    print(f"\n  Per tool rule:")
    print(f"    {'rule':<8}{'n':>5}{'TP':>5}{'FP':>5}{'recall':>9}{'prec':>8}{'F1':>8}")
    for r, st in s["per_rule"].items():
        p = f"{st['precision']:.2f}" if st["precision"] is not None else "n/a"
        f = f"{st['f1']:.2f}"        if st["f1"]        is not None else "n/a"
        print(f"    {r:<8}{st['n_viol']:>5}{st['tp']:>5}{st['fp']:>5}"
              f"{st['recall']:>9.2f}{p:>8}{f:>8}")

    print(f"\n  Per locality mechanism:")
    for l, st in s["per_locality"].items():
        print(f"    {l:<16}  injected={st['injected']:>3}  "
              f"detected={st['detected']:>3}  recall={st['recall']:.2f}")

    print(f"\n  Native findings on injected tree (unscored): {o['native_findings']}"
          f" / {o['total_findings']}")


# ─── Main ───────────────────────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", choices=["carddemo", "genapp"], required=True)
    ap.add_argument("--injected", required=True, type=Path)
    ap.add_argument("--manifest", required=True, type=Path)
    ap.add_argument("--out-dir",  required=True, type=Path)
    ap.add_argument("--arms", nargs="+", default=["full"],
                    choices=["full", "llm-only", "flow-only"])
    ap.add_argument("--groq-key", default=None)
    ap.add_argument("--tolerance", type=int, default=5)
    ap.add_argument("--control", type=Path, default=None,
                    help="Optional: control tree findings JSON for FP baseline")
    args = ap.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)

    manifest = load_manifest(args.manifest)
    print(f"Repo     : {args.repo}")
    print(f"Manifest : {len(manifest)} injections across "
          f"{len({i['scenario_id'] for i in manifest})} families")

    all_results = {}
    for arm in args.arms:
        findings_path = args.out_dir / f"findings_{arm}.json"
        if not findings_path.exists():
            run_arm(arm, args.injected, findings_path, args.groq_key)
        findings = load_findings(findings_path)
        print(f"\nArm '{arm}': {len(findings)} findings")
        stats = score(manifest, findings, args.tolerance)
        all_results[arm] = stats
        print_report(arm, stats)

    # Optional control baseline
    if args.control and args.control.exists():
        ctrl = load_findings(args.control)
        ctrl_hits, _ = score(manifest, ctrl, args.tolerance), None
        # Count control findings that land inside any injection region
        inside = 0
        for f in ctrl:
            for inj in manifest:
                if finding_matches(f, inj, args.tolerance):
                    inside += 1
                    break
        all_results["control"] = {
            "total_findings": len(ctrl),
            "findings_inside_injection_regions": inside,
        }
        print(f"\nControl tree (un-injected): {len(ctrl)} findings, "
              f"{inside} inside would-be injection regions")

    out_path = args.out_dir / "scores.json"
    out_path.write_text(json.dumps(all_results, indent=2, default=str),
                        encoding="utf-8")
    print(f"\nScores written to {out_path}")


if __name__ == "__main__":
    main()