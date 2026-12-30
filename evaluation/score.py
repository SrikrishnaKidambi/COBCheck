#!/usr/bin/env python3
"""
evaluation/score.py  --  the one scorer for every arm (task 1.2)
===============================================================

Replaces score_genapp_arms.py, score_carddemo_arms.py, score_full_arm.py,
score_flow_only.py and evaluate.py (defect 4).

INPUTS
    --manifest  manifest.jsonl written by the injector (one record per injection)
    --findings  an arm's output JSON:
                  rule arms (full, llm-only, hybrid):   {"violations": [...]}
                  flow arms (deterministic-flow-only, llm-flow-only): {"flows": [...]}
    --tol       line tolerance, the same for every arm (default 5)

WHAT IS SCORED (the "slots")
    Every injection lists `expected_articles`: the GDPR articles it violates by
    construction (manifest v2.1, task 1.3). Each (injection, article) is one
    EXPECTED slot. Every article in `cured_articles` is one TRAP slot: a
    finding there is a false positive (twins).
    Rule arms: a finding's article is RULE_TO_ARTICLE[rule_id] (decision D1:
    R1/R4 -> Art. 5(1)(f), R1B/R4B -> Art. 32), so R1 and R1B fill two
    different slots of the same injection.
    Flow arms carry no article: an injection with any expected article has one
    expected "FLOW" slot; only `benign_source` twins (no personal data at all)
    have a FLOW trap slot -- a masked or consent-guarded twin still really
    moves personal data, so a flow there is not wrong.

MATCHING (one-to-one)
    1. Each finding is anchored on its SINK (program, line); its source line is
       usually an original declaration outside the injected lines. If the sink
       is near no site, the program-transfer statements on its path (the
       `boundaries` of deterministic-arm findings: CALL / LINK / XCTL / queue
       or file write, with their line) are tried in path order, so a LINK of
       personal data to another program's logging code is placed at the LINK.
    2. It is assigned to AT MOST ONE injection: the one whose recorded site
       (primary or companion, as line ranges from the manifest -- never "any
       line of the program") is nearest; inside the range = distance 0; beyond
       `tol` lines = no match. Ties go to the lowest injection_id (neutral).
    3. Within that injection the finding fills the slot of its article. A slot
       counts once; further findings for it are reported as duplicates.
       Findings whose article is neither expected nor cured are "off-label"
       (reported, not counted either way). Findings matching no injection are
       "unattributed" (the original code also has findings).
    Findings with sink line 0 (LLM arms: copybook lines, or a sink in another
    program) cannot be placed and are counted separately as `line0`.

OUTPUT
    articles:  per article (or FLOW): n expected, TP, FN, n traps, FP, recall,
               precision = TP/(TP+FP), F1
    primary:   the same, counting only each injection's primary article
    locality:  recall per article split by the injection's locality
               (intra_program vs cross_program, from the manifest)
    rules:     per rule: findings, filled slots, duplicates, trap hits, off-label
    scenarios: per scenario: injections, expected slots filled / total
    injections: per injection detail (filled, missed, trapped articles)
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cobcheck.gdpr.rules import RULE_TO_ARTICLE  # noqa: E402  (D1 source of truth)

FLOW = "FLOW"
FLOW_TRAP_VARIANTS = {"benign_source"}
RULE_ARMS = {"full", "llm-only", "hybrid"}
FLOW_ARMS = {"deterministic-flow-only", "llm-flow-only"}


# ─── Loading ────────────────────────────────────────────────────────────────

def load_manifest(path: str | Path) -> list[dict]:
    return [json.loads(l) for l in Path(path).read_text(encoding="utf-8").splitlines() if l.strip()]


def load_findings(path: str | Path) -> tuple[str, list[dict]]:
    """(arm, findings) from an arm output file."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return detect_arm(data), (data.get("violations") or data.get("flows") or [])


def detect_arm(data: dict) -> str:
    arm = data.get("arm")
    if arm in RULE_ARMS | FLOW_ARMS:
        return arm
    if "violations" in data:
        return "full"
    if "flows" in data:
        return "deterministic-flow-only"
    raise ValueError("unknown arm output: no 'violations' or 'flows'")


def _sink(f: dict) -> tuple[str, int]:
    s = f.get("sink")
    if isinstance(s, dict):
        prog, line = s.get("program"), s.get("line")
    else:
        prog, line = f.get("sink_program"), f.get("sink_line")
    try:
        line = int(line or 0)
    except (TypeError, ValueError):
        line = 0
    return str(prog or "").strip().upper(), line


def _injection_locality(m: dict) -> str:
    if m.get("locality_mechanism") == "call_boundary" or m.get("construction_class") == "cross_program":
        return "cross_program"
    return "intra_program"


def _slots(m: dict, flow_arm: bool) -> tuple[list[str], list[str]]:
    """(expected, trap) slot keys of one injection."""
    expected = list(m.get("expected_articles") or [])
    if not expected and m.get("role") == "violation" and m.get("primary_article"):
        expected = [m["primary_article"]]          # pre-v2.1 manifests
    cured = list(m.get("cured_articles") or [])
    if flow_arm:
        return ([FLOW] if expected else []), ([FLOW] if m.get("variant") in FLOW_TRAP_VARIANTS else [])
    return expected, [a for a in cured if a not in expected]


# ─── Matching ───────────────────────────────────────────────────────────────

def _distance(line: int, site: dict) -> int:
    a, z = site["line_start"], site["line_end"]
    if a <= line <= z:
        return 0
    return a - line if line < a else line - z


def _nearest(prog: str, line: int, manifest: list[dict], tol: int) -> Optional[str]:
    best = None
    for m in manifest:
        for site in m.get("sites", []):
            if str(site.get("program_id", "")).upper() != prog:
                continue
            d = _distance(line, site)
            if d <= tol:
                key = (d, m["injection_id"])
                if best is None or key < best:
                    best = key
    return best[1] if best else None


def _transfer_points(finding: dict) -> list[tuple[str, int]]:
    """(program, line) of each program-transfer statement on the finding's
    path (CALL / LINK / XCTL / queue or file write), from its `boundaries`."""
    pts = []
    for b in finding.get("boundaries") or []:
        try:
            line = int(b.get("line") or 0)
        except (TypeError, ValueError):
            line = 0
        prog = str(b.get("at") or b.get("from") or "").strip().upper()
        if prog and line > 0:
            pts.append((prog, line))
    return pts


def assign(finding: dict, manifest: list[dict], tol: int) -> Optional[str]:
    """injection_id of the nearest injection site within tol of the sink, else
    None. A cross-program finding whose sink lies in another program (e.g. a
    LINK to a logging program) is placed by the transfer statements on its
    path instead, in path order, when the sink matches no site."""
    prog, line = _sink(finding)
    if not prog or line <= 0:
        return None
    hit = _nearest(prog, line, manifest, tol)
    if hit is not None:
        return hit
    for p, l in _transfer_points(finding):
        hit = _nearest(p, l, manifest, tol)
        if hit is not None:
            return hit
    return None


def finding_article(f: dict, flow_arm: bool) -> Optional[str]:
    if flow_arm:
        return FLOW
    return RULE_TO_ARTICLE.get(str(f.get("rule_id", "")).upper())


# ─── Scoring ────────────────────────────────────────────────────────────────

def _prf(tp: int, fn: int, fp: int) -> dict:
    n = tp + fn
    recall = tp / n if n else None
    precision = tp / (tp + fp) if (tp + fp) else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision is not None and recall is not None and (precision + recall) else None)
    return dict(recall=recall, precision=precision, f1=f1)


def score(manifest: list[dict], findings: list[dict], arm: str, tol: int = 5) -> dict:
    flow_arm = arm in FLOW_ARMS
    by_id = {m["injection_id"]: m for m in manifest}
    slots = {iid: _slots(m, flow_arm) for iid, m in by_id.items()}

    filled: dict[tuple[str, str], int] = {}        # (injection, article) -> finding index
    trapped: dict[tuple[str, str], int] = {}
    rules = defaultdict(lambda: dict(findings=0, filled=0, duplicate=0, trap=0, off_label=0,
                                     unattributed=0, line0=0, article_mismatch=0))
    counts = dict(findings=len(findings), on_injections=0, unattributed=0, line0=0,
                  duplicates=0, off_label=0, unknown_rule=0)

    for i, f in enumerate(findings):
        rule = "FLOW" if flow_arm else str(f.get("rule_id", "")).upper()
        r = rules[rule]
        r["findings"] += 1
        art = finding_article(f, flow_arm)
        if art is None:
            counts["unknown_rule"] += 1
            continue
        if not flow_arm and f.get("gdpr_article") and f["gdpr_article"] != art:
            r["article_mismatch"] += 1                 # tool emitted a non-D1 article (check 1.4d)
        if _sink(f)[1] <= 0:
            counts["line0"] += 1
            r["line0"] += 1
            continue
        iid = assign(f, manifest, tol)
        if iid is None:
            counts["unattributed"] += 1
            r["unattributed"] += 1
            continue
        counts["on_injections"] += 1
        expected, trap = slots[iid]
        key = (iid, art)
        if art in expected:
            if key in filled:
                counts["duplicates"] += 1
                r["duplicate"] += 1
            else:
                filled[key] = i
                r["filled"] += 1
        elif art in trap:
            if key in trapped:
                counts["duplicates"] += 1
                r["duplicate"] += 1
            else:
                trapped[key] = i
                r["trap"] += 1
        else:
            counts["off_label"] += 1
            r["off_label"] += 1

    # Aggregate per article, primary-only, locality, scenario.
    articles = defaultdict(lambda: dict(n=0, tp=0, fn=0, n_trap=0, fp=0))
    primary = defaultdict(lambda: dict(n=0, tp=0, fn=0, n_trap=0, fp=0))
    locality = defaultdict(lambda: defaultdict(lambda: dict(n=0, tp=0)))
    scenarios = defaultdict(lambda: dict(injections=0, slots=0, filled=0, traps=0, trapped=0))
    detail = []
    for iid, m in sorted(by_id.items()):
        expected, trap = slots[iid]
        loc = _injection_locality(m)
        sc = scenarios[m.get("scenario_id", "?")]
        sc["injections"] += 1
        prim = FLOW if flow_arm else (m.get("primary_article") if m.get("role") == "violation" else None)
        for a in expected:
            hit = (iid, a) in filled
            articles[a]["n"] += 1
            articles[a]["tp" if hit else "fn"] += 1
            locality[a][loc]["n"] += 1
            locality[a][loc]["tp"] += hit
            sc["slots"] += 1
            sc["filled"] += hit
            if a == prim:
                primary[a]["n"] += 1
                primary[a]["tp" if hit else "fn"] += 1
        for a in trap:
            hit = (iid, a) in trapped
            articles[a]["n_trap"] += 1
            articles[a]["fp"] += hit
            sc["traps"] += 1
            sc["trapped"] += hit
        detail.append(dict(injection_id=iid, scenario_id=m.get("scenario_id"), role=m.get("role"),
                           locality=loc,
                           filled=[a for a in expected if (iid, a) in filled],
                           missed=[a for a in expected if (iid, a) not in filled],
                           trapped=[a for a in trap if (iid, a) in trapped]))
    # Primary-only view: trap slots are the same twins (FP needs no primary label).
    for a, s in articles.items():
        if a in primary:
            primary[a]["n_trap"], primary[a]["fp"] = s["n_trap"], s["fp"]

    def finish(table):
        return {a: dict(s, **_prf(s["tp"], s["fn"], s["fp"])) for a, s in sorted(table.items())}

    tot = dict(n=0, tp=0, fn=0, n_trap=0, fp=0)
    for s in articles.values():
        for k in tot:
            tot[k] += s[k]

    return dict(
        arm=arm, tol=tol, articles=finish(articles), primary=finish(primary),
        overall=dict(tot, **_prf(tot["tp"], tot["fn"], tot["fp"])),
        locality={a: {loc: dict(s, recall=(s["tp"] / s["n"] if s["n"] else None))
                      for loc, s in sorted(v.items())} for a, v in sorted(locality.items())},
        rules=dict(sorted(rules.items())), scenarios=dict(sorted(scenarios.items())),
        counts=counts, injections=detail,
        note=("D1: R1/R4 -> Art. 5(1)(f), R1B/R4B -> Art. 32, each a separate detection."
              if not flow_arm else "Flow arm: one FLOW slot per injection; traps only for benign_source twins."),
    )


# ─── Report ─────────────────────────────────────────────────────────────────

def _f(x) -> str:
    return f"{x:.2f}" if isinstance(x, float) else "n/a"


def render(res: dict) -> str:
    c = res["counts"]
    out = [f"arm={res['arm']}  tol={res['tol']}  findings={c['findings']}  on injections={c['on_injections']}  "
           f"unattributed={c['unattributed']}  line0={c['line0']}  duplicates={c['duplicates']}  "
           f"off-label={c['off_label']}", res["note"], ""]
    hdr = f"{'article':<14}{'n':>5}{'TP':>5}{'FN':>5}{'traps':>7}{'FP':>5}{'recall':>8}{'prec':>7}{'F1':>6}"
    for title, table in (("All expected articles", res["articles"]), ("Primary article only", res["primary"])):
        out += [title, hdr]
        for a, s in table.items():
            out.append(f"{a:<14}{s['n']:>5}{s['tp']:>5}{s['fn']:>5}{s['n_trap']:>7}{s['fp']:>5}"
                       f"{_f(s['recall']):>8}{_f(s['precision']):>7}{_f(s['f1']):>6}")
        out.append("")
    o = res["overall"]
    out += [f"overall: TP={o['tp']} FN={o['fn']} FP={o['fp']} recall={_f(o['recall'])} "
            f"precision={_f(o['precision'])} F1={_f(o['f1'])}", "", "Recall by locality"]
    for a, v in res["locality"].items():
        out.append(f"  {a:<14}" + "  ".join(f"{loc}: {s['tp']}/{s['n']} ({_f(s['recall'])})" for loc, s in v.items()))
    out += ["", "Per scenario (expected slots filled, traps hit)"]
    for s, v in res["scenarios"].items():
        out.append(f"  {s:<26}{v['filled']}/{v['slots']}   traps {v['trapped']}/{v['traps']}")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--findings", required=True)
    ap.add_argument("--arm", choices=sorted(RULE_ARMS | FLOW_ARMS),
                    help="default: read from the output file")
    ap.add_argument("--tol", type=int, default=5)
    ap.add_argument("--out", help="write the full result as JSON")
    a = ap.parse_args(argv)
    arm, findings = load_findings(a.findings)
    res = score(load_manifest(a.manifest), findings, a.arm or arm, a.tol)
    res["manifest"], res["findings_file"] = str(a.manifest), str(a.findings)
    print(render(res))
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps(res, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
