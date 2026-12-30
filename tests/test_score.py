"""
Scorer unit tests (task 1.5) on small hand-made manifests and findings:
one-to-one matching, the D1 counting rule, twins, companions, tolerance,
flow arms, line-0 findings and locality.
"""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("score", ROOT / "evaluation" / "score.py")
sc = importlib.util.module_from_spec(_spec)
sys.modules["score"] = sc
_spec.loader.exec_module(sc)

F, S32 = "Art. 5(1)(f)", "Art. 32"


def inj(iid, prog, start, end, role="violation", expected=(F, S32), cured=(), primary=F,
        scenario="LOG_DISPLAY", variant="", companion=None, cross=False):
    sites = [dict(program_id=prog, line_start=start, line_end=end, role="primary")]
    if companion:
        cprog, cs, ce = companion
        sites.append(dict(program_id=cprog, line_start=cs, line_end=ce, role="companion"))
    return dict(injection_id=iid, scenario_id=scenario, role=role, variant=variant,
                primary_article=primary if role == "violation" else None,
                expected_articles=list(expected), cured_articles=list(cured), sites=sites,
                construction_class="cross_program" if cross else "in_situ",
                locality_mechanism="call_boundary" if cross else "intra")


def v(rule, prog, line, article=None):
    return dict(rule_id=rule, gdpr_article=article or sc.RULE_TO_ARTICLE[rule],
                sink=dict(program=prog, line=line))


def flow(prog, line):
    return dict(sink_program=prog, sink_line=line)


# ─── D1 ─────────────────────────────────────────────────────────────────────

def test_d1_r1_and_r1b_are_two_detections():
    m = [inj("A", "P", 100, 105)]
    res = sc.score(m, [v("R1", "P", 103), v("R1B", "P", 103)], "full")
    assert res["articles"][F]["tp"] == 1 and res["articles"][S32]["tp"] == 1
    assert res["overall"]["tp"] == 2 and res["overall"]["recall"] == 1.0


def test_d1_r1_alone_misses_art32():
    res = sc.score([inj("A", "P", 100, 105)], [v("R1", "P", 103)], "full")
    assert res["articles"][F]["recall"] == 1.0 and res["articles"][S32]["recall"] == 0.0
    assert res["injections"][0]["missed"] == [S32]


def test_d1_r4_counts_for_art5_1_f_on_any_injection():
    # The scorer maps rules to articles; which rule names the article does not matter.
    res = sc.score([inj("A", "P", 100, 105)], [v("R4", "P", 101), v("R4B", "P", 101)], "full")
    assert res["overall"]["tp"] == 2


def test_primary_only_view():
    m = [inj("A", "P", 100, 105, expected=(S32, F), primary=S32, scenario="ATREST_TS")]
    res = sc.score(m, [v("R4", "P", 101)], "full")            # only 5(1)(f) found
    assert res["primary"] == {S32: res["primary"][S32]} and res["primary"][S32]["tp"] == 0
    assert res["articles"][F]["tp"] == 1


def test_article_mismatch_is_counted():
    res = sc.score([inj("A", "P", 100, 105)], [v("R1", "P", 101, article="Art. 32")], "full")
    assert res["rules"]["R1"]["article_mismatch"] == 1
    assert res["articles"][F]["tp"] == 1                     # scored by the D1 table


# ─── One-to-one ─────────────────────────────────────────────────────────────

def test_slot_counts_once_extra_findings_are_duplicates():
    res = sc.score([inj("A", "P", 100, 105)], [v("R1", "P", 101), v("R1", "P", 104)], "full")
    assert res["articles"][F]["tp"] == 1 and res["counts"]["duplicates"] == 1


def test_one_finding_fills_one_injection_only():
    m = [inj("A", "P", 100, 105), inj("B", "P", 108, 112)]
    res = sc.score(m, [v("R1", "P", 106)], "full")             # near both
    assert res["articles"][F]["tp"] == 1 and res["articles"][F]["n"] == 2


def test_nearest_site_wins():
    m = [inj("A", "P", 100, 105), inj("B", "P", 110, 115)]
    res = sc.score(m, [v("R1", "P", 108)], "full")             # 3 from A, 2 from B
    by = {d["injection_id"]: d for d in res["injections"]}
    assert by["B"]["filled"] == [F] and by["A"]["filled"] == []


# ─── Tolerance ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("line,hit", [(95, True), (94, False), (110, True), (111, False)])
def test_tolerance_edges(line, hit):
    res = sc.score([inj("A", "P", 100, 105)], [v("R1", "P", line)], "full", tol=5)
    assert (res["articles"][F]["tp"] == 1) is hit
    assert res["counts"]["unattributed"] == (0 if hit else 1)


def test_other_program_never_matches():
    res = sc.score([inj("A", "P", 100, 105)], [v("R1", "Q", 101)], "full")
    assert res["overall"]["tp"] == 0 and res["counts"]["unattributed"] == 1


# ─── Twins ──────────────────────────────────────────────────────────────────

def test_finding_on_fully_cured_twin_is_fp():
    m = [inj("A", "P", 100, 105),
         inj("T", "P", 200, 205, role="twin", expected=(), cured=(F, S32), variant="overwrite_mask")]
    res = sc.score(m, [v("R1", "P", 101), v("R1", "P", 202)], "full")
    assert res["articles"][F]["tp"] == 1 and res["articles"][F]["fp"] == 1
    assert res["articles"][F]["precision"] == 0.5


def test_partly_cured_twin_still_expects_its_other_articles():
    # ART9_DISPLAY_GUARDED: Art. 9 cured, unmasked output still violates 5(1)(f)/32
    m = [inj("T", "P", 200, 205, role="twin", expected=(F, S32), cured=("Art. 9",),
             scenario="ART9_DISPLAY_GUARDED", variant="consent_guard")]
    res = sc.score(m, [v("R1", "P", 201), v("R5", "P", 201)], "full")
    assert res["articles"][F]["tp"] == 1 and res["articles"]["Art. 9"]["fp"] == 1


def test_off_label_article_is_neither_tp_nor_fp():
    res = sc.score([inj("A", "P", 100, 105)], [v("R2", "P", 101)], "full")
    assert res["counts"]["off_label"] == 1 and res["overall"]["fp"] == 0 and res["overall"]["tp"] == 0


# ─── Companions ─────────────────────────────────────────────────────────────

def test_companion_matched_on_its_recorded_lines_only():
    m = [inj("C", "CALLER", 50, 60, expected=("Art. 5(1)(c)",), primary="Art. 5(1)(c)",
             scenario="MIN_CALL", companion=("CALLEE", 1, 20), cross=True)]
    inside = sc.score(m, [v("R9", "CALLEE", 12)], "full")
    assert inside["articles"]["Art. 5(1)(c)"]["tp"] == 1
    outside = sc.score(m, [v("R9", "CALLEE", 40)], "full")     # same program, beyond range + tol
    assert outside["overall"]["tp"] == 0 and outside["counts"]["unattributed"] == 1


# ─── Flow arms ──────────────────────────────────────────────────────────────

def test_flow_arm_one_slot_per_injection_and_benign_trap():
    m = [inj("A", "P", 100, 105),
         inj("B", "P", 200, 205, role="twin", expected=(), cured=(F, S32), variant="benign_source"),
         inj("M", "P", 300, 305, role="twin", expected=(), cured=(F, S32), variant="overwrite_mask")]
    res = sc.score(m, [flow("P", 101), flow("P", 102), flow("P", 201), flow("P", 301)],
                   "deterministic-flow-only")
    a = res["articles"][sc.FLOW]
    assert (a["n"], a["tp"], a["n_trap"], a["fp"]) == (1, 1, 1, 1)
    assert res["counts"]["duplicates"] == 1 and res["counts"]["off_label"] == 1   # masked twin: real flow


# ─── Line 0, locality, arm detection, CLI ───────────────────────────────────

def test_sink_in_other_program_is_placed_at_transfer_statement():
    m = [inj("A:1", "PROGA", 30, 34)]
    linked = v("R1", "LOGPGM", 60)
    linked["boundaries"] = [dict(**{"from": "PROGA", "to": "LOGPGM", "at": "PROGA", "line": 32})]
    elsewhere = v("R1B", "LOGPGM", 60)
    elsewhere["boundaries"] = [dict(**{"from": "PROGX", "to": "LOGPGM", "at": "PROGX", "line": 32})]
    r = sc.score(m, [linked, elsewhere], "full")
    assert r["articles"][F]["tp"] == 1
    assert r["articles"][S32]["tp"] == 0
    assert r["counts"]["unattributed"] == 1


def test_sink_on_a_site_wins_over_transfer_points():
    m = [inj("A:1", "PROGA", 30, 34), inj("B:1", "PROGB", 10, 12)]
    f = v("R1", "PROGB", 11)
    f["boundaries"] = [{"from": "PROGA", "to": "PROGB", "at": "PROGA", "line": 31}]
    assert sc.assign(f, m, 5) == "B:1"


def test_line0_findings_counted_separately():
    m = [inj("A", "P", 100, 105)]
    res = sc.score(m, [v("R1", "P", 0), v("R1B", "P", 0)], "full")
    assert res["counts"]["line0"] == 2 and res["overall"]["tp"] == 0
    res = sc.score(m, [flow("P", 0)], "llm-flow-only")
    assert res["counts"]["line0"] == 1 and res["overall"]["tp"] == 0


def test_recall_by_locality():
    m = [inj("A", "P", 100, 105, expected=(F,)),
         inj("C", "Q", 10, 20, expected=(F,), cross=True)]
    res = sc.score(m, [v("R1", "P", 101)], "full")
    assert res["locality"][F]["intra_program"]["recall"] == 1.0
    assert res["locality"][F]["cross_program"]["recall"] == 0.0


def test_pre_v21_manifest_falls_back_to_primary_article():
    m = [inj("A", "P", 100, 105, expected=())]
    res = sc.score(m, [v("R1", "P", 101)], "full")
    assert res["articles"] == {F: res["articles"][F]} and res["articles"][F]["tp"] == 1


def test_detect_arm():
    assert sc.detect_arm({"arm": "llm-flow-only", "flows": []}) == "llm-flow-only"
    assert sc.detect_arm({"violations": []}) == "full"
    assert sc.detect_arm({"flows": []}) == "deterministic-flow-only"
    with pytest.raises(ValueError):
        sc.detect_arm({})


def test_cli_end_to_end(tmp_path, capsys):
    man = tmp_path / "manifest.jsonl"
    man.write_text("\n".join(json.dumps(r) for r in [inj("A", "P", 100, 105)]) + "\n", encoding="utf-8")
    out = tmp_path / "full.json"
    out.write_text(json.dumps({"violations": [v("R1", "P", 101), v("R1B", "P", 101)]}), encoding="utf-8")
    res_file = tmp_path / "score.json"
    assert sc.main(["--manifest", str(man), "--findings", str(out), "--out", str(res_file)]) == 0
    res = json.loads(res_file.read_text(encoding="utf-8"))
    assert res["arm"] == "full" and res["overall"]["recall"] == 1.0
    assert "D1" in capsys.readouterr().out
