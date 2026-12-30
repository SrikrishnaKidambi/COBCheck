"""
Task 1.4: the four benchmark checks (evaluation/checks.py) on small hand-made
run folders and outputs, each shown to PASS on good input and FAIL on a
planted defect. Plus a rule-level D1 check: every rule, fired on synthetic
flows, emits exactly RULE_TO_ARTICLE[rule].
"""

import importlib.util
import json
import sys
from pathlib import Path

from cobcheck.gdpr.rules import ALL_RULES, RULE_TO_ARTICLE
from cobcheck.pii.tagger import PII_ART9_SPECIAL_CATEGORIES, PII_ART10_CRIMINAL_DATA
from cobcheck.taint.engine import SinkKind, TaintFlow

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("checks", ROOT / "evaluation" / "checks.py")
ck = importlib.util.module_from_spec(_spec)
sys.modules["checks"] = ck
_spec.loader.exec_module(ck)

CTL = ["       IDENTIFICATION DIVISION.", "       PROGRAM-ID. PROGA.", "       PROCEDURE DIVISION.",
       "       MAIN-PARA.", "           GOBACK."]


def make_run(tmp_path, inserted_at=4, extra_edit=False, record_shift=0):
    """control/a.cbl; injected/a.cbl with 2 lines inserted after line `inserted_at`."""
    run = tmp_path / "run"
    (run / "control" / "src").mkdir(parents=True)
    (run / "injected" / "src").mkdir(parents=True)
    (run / "control" / "src" / "a.cbl").write_text("\n".join(CTL) + "\n", encoding="latin-1")
    inj = CTL[:inserted_at] + ["           MOVE CUST-NAME TO WS-INJ-X-BUF", "           DISPLAY WS-INJ-X-BUF."] \
        + CTL[inserted_at:]
    if extra_edit:
        inj[0] = inj[0].replace("IDENTIFICATION", "IDENTIFICATIOM")
    (run / "injected" / "src" / "a.cbl").write_text("\n".join(inj) + "\n", encoding="latin-1")
    s = inserted_at + 1 + record_shift
    rec = dict(injection_id="LOG:1", sites=[dict(program_id="PROGA", file="src/a.cbl",
                                                 line_start=s, line_end=s + 1, role="primary")])
    (run / "manifest.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")
    return run


# ─── (a) ────────────────────────────────────────────────────────────────────

def test_a_parsed_pass_and_fail(tmp_path):
    man = ck.load_manifest(make_run(tmp_path) / "manifest.jsonl")
    good = {"parse": [dict(file="a.cbl", program_id="PROGA", statements=3, syntax_errors=2,
                           empty=False, failed=False)]}
    r = ck.check_parsed(man, good)
    assert r.ok and r.details["syntax_errors_injected"] == {"PROGA": 2}
    empty = {"parse": [dict(good["parse"][0], statements=0, empty=True)]}
    assert not ck.check_parsed(man, empty).ok
    assert not ck.check_parsed(man, {"parse": []}).ok           # program missing
    assert not ck.check_parsed(man, {}).ok                      # no parse report


# ─── (b) ────────────────────────────────────────────────────────────────────

def test_b_ranges_pass(tmp_path):
    run = make_run(tmp_path)
    r = ck.check_ranges(run, ck.load_manifest(run / "manifest.jsonl"))
    assert r.ok, r.problems
    assert r.details["lines"] == 2


def test_b_ranges_wrong_recorded_lines_fail(tmp_path):
    run = make_run(tmp_path, record_shift=1)
    assert not ck.check_ranges(run, ck.load_manifest(run / "manifest.jsonl")).ok


def test_b_ranges_unrecorded_edit_fails(tmp_path):
    run = make_run(tmp_path, extra_edit=True)
    r = ck.check_ranges(run, ck.load_manifest(run / "manifest.jsonl"))
    assert not r.ok and "non-insertion" in r.problems[0]


def test_b_ranges_unrecorded_new_file_fails_and_companion_passes(tmp_path):
    run = make_run(tmp_path)
    (run / "injected" / "src" / "callee.cbl").write_text("a\nb\nc\n", encoding="latin-1")
    man = ck.load_manifest(run / "manifest.jsonl")
    assert not ck.check_ranges(run, man).ok
    man[0]["sites"].append(dict(program_id="CALLEE", file="src/callee.cbl", line_start=1,
                                line_end=3, role="companion"))
    assert ck.check_ranges(run, man).ok


# ─── (c) ────────────────────────────────────────────────────────────────────

def _v(rule, field, prog, line):
    return dict(violation_id="V", rule_id=rule, gdpr_article=RULE_TO_ARTICLE[rule], pii_field=field,
                sink=dict(program=prog, line=line))


def test_c_full_subset_of_flow():
    flow = {"flows": [dict(pii_field="CUST-NAME", sink_program="PROGA", sink_line=6)]}
    ok = {"violations": [_v("R1", "CUST-NAME", "PROGA", 6), _v("R9", "X", "PROGB", 1)]}
    assert ck.check_full_subset_of_flow(ok, flow).ok              # R9 is exempt
    bad = {"violations": [_v("R1", "CUST-NAME", "PROGA", 7)]}
    assert not ck.check_full_subset_of_flow(bad, flow).ok


# ─── (d) ────────────────────────────────────────────────────────────────────

def test_d_articles_pass_and_fail():
    assert ck.check_articles({"violations": [_v("R1B", "A", "P", 1)]}).ok
    wrong = dict(_v("R1B", "A", "P", 1), gdpr_article="Art. 5(1)(f)")
    assert not ck.check_articles({"violations": [wrong]}).ok
    assert not ck.check_articles({"violations": [dict(wrong, rule_id="R99")]}).ok


def test_d_every_rule_emits_its_table_article():
    """Fire R1-R8 on synthetic flows; each must emit exactly its D1 article."""
    art9 = next(iter(PII_ART9_SPECIAL_CATEGORIES)).name
    art10 = next(iter(PII_ART10_CRIMINAL_DATA)).name
    seen = {}
    for kind in SinkKind:
        for cat in ("NAME", art9, art10):
            for src_prog in ("PROGA", "PROGB"):
                flow = TaintFlow(pii_field="F", pii_category=cat, source_nid=1, sink_nid=2,
                                 sink_kind=kind, sink_program="PROGA", sink_file="", sink_line=5,
                                 path=[1, 2], source_program=src_prog)
                for rule in ALL_RULES:
                    v = rule(flow)
                    if v is not None:
                        assert v.gdpr_article == RULE_TO_ARTICLE[v.rule_id], v.rule_id
                        seen[v.rule_id] = v.gdpr_article
    assert set(seen) == {"R1", "R1B", "R2", "R3", "R4", "R4B", "R5", "R6", "R7", "R8"}, sorted(seen)


# ─── CLI ────────────────────────────────────────────────────────────────────

def test_cli_exit_codes(tmp_path):
    run = make_run(tmp_path)
    full = tmp_path / "full.json"
    flow = tmp_path / "flow.json"
    parse = [dict(file="a.cbl", program_id="PROGA", statements=3, syntax_errors=0, empty=False, failed=False)]
    full.write_text(json.dumps({"arm": "full", "parse": parse,
                                "violations": [_v("R1", "CUST-NAME", "PROGA", 6)]}), encoding="utf-8")
    flow.write_text(json.dumps({"arm": "deterministic-flow-only", "parse": parse,
                                "flows": [dict(pii_field="CUST-NAME", sink_program="PROGA", sink_line=6)]}),
                    encoding="utf-8")
    assert ck.main(["--run-dir", str(run), "--full", str(full), "--flow", str(flow)]) == 0
    flow.write_text(json.dumps({"arm": "deterministic-flow-only", "parse": parse, "flows": []}), encoding="utf-8")
    assert ck.main(["--run-dir", str(run), "--full", str(full), "--flow", str(flow)]) == 1
