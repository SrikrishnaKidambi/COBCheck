"""
Phase 4 tooling: sample.py (stratified, seeded, blind sheets) and
agreement.py (kappa, AC1, adjudicated precision).
"""

import csv
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))

import agreement as ag   # noqa: E402
import sample as sm      # noqa: E402


# ─── agreement.py ──────────────────────────────────────────────────────────

def _labels(pairs):
    r1 = {f"P{i:03d}": a for i, (a, _) in enumerate(pairs)}
    r2 = {f"P{i:03d}": b for i, (_, b) in enumerate(pairs)}
    return r1, r2


def test_kappa_and_ac1_on_a_textbook_table():
    # 2x2 table: both V 20, V/N 5, N/V 10, both N 15 -> p_o .7, kappa .4
    V, N = "violation", "not_a_violation"
    pairs = [(V, V)] * 20 + [(V, N)] * 5 + [(N, V)] * 10 + [(N, N)] * 15
    res = ag.agreement(*_labels(pairs))
    assert res["raw_agreement"] == pytest.approx(0.7)
    assert res["cohen_kappa"] == pytest.approx(0.4)
    # Gwet AC1 with q = 3 categories: p_e = (.2475 + .2475 + 0) / 2
    assert res["gwet_ac1"] == pytest.approx((0.7 - 0.2475) / (1 - 0.2475))
    binary = ag.agreement(*_labels(pairs), categories=(V, N))
    assert binary["gwet_ac1"] == pytest.approx((0.7 - 0.495) / (1 - 0.495))
    assert len(res["disagreements"]) == 15
    assert res["confusion_rater1_rows"][V][N] == 5


def test_perfect_agreement_and_unlabelled_items():
    r1 = {"P1": "violation", "P2": "not_a_violation", "P3": None}
    r2 = {"P1": "violation", "P2": "not_a_violation", "P3": "violation"}
    res = ag.agreement(r1, r2)
    assert res["raw_agreement"] == 1 and res["cohen_kappa"] == 1 and res["gwet_ac1"] == 1
    assert res["unlabelled"] == ["P3"] and res["labelled_by_both"] == 2


@pytest.mark.parametrize("raw,expected", [
    ("Violation", "violation"), ("not a violation", "not_a_violation"), ("IE", "insufficient_evidence"),
    ("insufficient-evidence", "insufficient_evidence"), ("", None), ("  ", None)])
def test_label_normalisation(raw, expected):
    assert ag.norm_label(raw) == expected


def test_unknown_label_is_an_error():
    with pytest.raises(ValueError):
        ag.norm_label("maybe")


def test_adjudicated_precision_strict_lenient_weighted():
    key = [{"item_id": "P1", "arm": "full", "rule": "R1", "system": "wild", "locality": "intra_program", "weight": "10"},
           {"item_id": "P2", "arm": "full", "rule": "R1", "system": "wild", "locality": "intra_program", "weight": "10"},
           {"item_id": "P3", "arm": "full", "rule": "R2", "system": "cbsa", "locality": "cross_program", "weight": "1"},
           {"item_id": "P4", "arm": "hybrid", "rule": "R1", "system": "wild", "locality": "intra_program", "weight": "1"}]
    adj = {"P1": "violation", "P2": "not_a_violation", "P3": "insufficient_evidence"}
    p = ag.precision(adj, key)
    full = p["arm"]["full"]
    assert full["strict"] == pytest.approx(1 / 3) and full["lenient"] == pytest.approx(1 / 2)
    assert full["strict_weighted"] == pytest.approx(10 / 21)
    assert p["arm_x_rule"]["full|R1"]["lenient"] == pytest.approx(0.5)
    assert p["not_adjudicated"] == ["P4"]


def test_agreement_cli(tmp_path):
    for name, labs in (("a", ["violation", "violation"]), ("b", ["violation", "not_a_violation"])):
        with open(tmp_path / f"{name}.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["item_id", "label"])
            w.writeheader()
            w.writerows({"item_id": f"P{i}", "label": l} for i, l in enumerate(labs))
    out = tmp_path / "agr.json"
    assert ag.main(["--rater1", str(tmp_path / "a.csv"), "--rater2", str(tmp_path / "b.csv"),
                    "--out", str(out)]) == 0
    assert json.loads(out.read_text())["agreement"]["raw_agreement"] == 0.5


# ─── sample.py ─────────────────────────────────────────────────────────────

def test_allocate_sqrt_proportional_with_minimum_one():
    alloc = sm.allocate({"a": 100, "b": 25, "c": 1}, 10)
    assert sum(alloc.values()) == 10 and alloc["c"] == 1
    assert alloc["a"] > alloc["b"] > alloc["c"]
    assert sm.allocate({"a": 3, "b": 2}, 10) == {"a": 3, "b": 2}       # capped by population
    assert sum(sm.allocate({"a": 5, "b": 5, "c": 5}, 2).values()) == 2  # fewer slots than strata


def _pool(n_full=60, n_llm=30):
    items = []
    for arm, n in (("full", n_full), ("llm-only", n_llm)):
        for i in range(n):
            items.append({"system": "wild" if i % 2 else "cbsa", "unit": "u", "src_root": "nowhere",
                          "arm": arm, "rule": ["R1", "R2", "R4"][i % 3],
                          "article": "a", "locality": "intra_program", "field": f"F{i}",
                          "category": "c", "source_program": "P", "source_line": 1,
                          "source_copybook": "", "sink_program": "P", "sink_line": i + 1,
                          "sink_kind": "logging", "boundaries": "", "rationale": "r",
                          "finding_id": f"{arm}-{i}"})
    return items


def test_draw_is_seeded_equal_per_arm_and_weighted():
    s1, t1 = sm.draw(_pool(), 20, seed=7)
    s2, _ = sm.draw(list(reversed(_pool())), 20, seed=7)                # input order irrelevant
    assert [x["finding_id"] for x in s1] == [x["finding_id"] for x in s2]
    assert sum(x["arm"] == "full" for x in s1) == 10 == sum(x["arm"] == "llm-only" for x in s1)
    for row in t1:
        picked = [x for x in s1 if (x["arm"], x["system"], x["rule"]) == (row["arm"], row["system"], row["rule"])]
        assert len(picked) == row["sampled"]
        if picked:
            assert picked[0]["weight"] == pytest.approx(row["population"] / row["sampled"])
    s3, _ = sm.draw(_pool(), 20, seed=8)
    assert [x["finding_id"] for x in s3] != [x["finding_id"] for x in s1]


def test_rater_sheets_are_blind_and_identical(tmp_path):
    sample, table = sm.draw(_pool(), 12, seed=1)
    sm.write_outputs(sample, table, {}, [], tmp_path, ["r1", "r2"], 12, 1, 5)
    a = (tmp_path / "labels_r1.csv").read_text(encoding="utf-8")
    assert a == (tmp_path / "labels_r2.csv").read_text(encoding="utf-8")
    header = a.splitlines()[0].split(",")
    assert "arm" not in header and "finding_id" not in header and "tool_rationale" not in header
    assert "full-" not in a and "llm-only-" not in a
    key = list(csv.DictReader(open(tmp_path / "sample_key.csv", encoding="utf-8")))
    assert len(key) == 12 and {r["arm"] for r in key} == {"full", "llm-only"}
    summary = json.loads((tmp_path / "sample_summary.json").read_text())
    assert summary["seed"] == 1 and summary["n_sampled"] == 12


def test_build_pool_excludes_injection_sites_and_line0(tmp_path):
    d = tmp_path / "runs" / "genapp-eval"
    d.mkdir(parents=True)
    (d / "manifest.jsonl").write_text(json.dumps({
        "injection_id": "X", "sites": [{"program_id": "P", "line_start": 10, "line_end": 12}]}) + "\n")
    viol = lambda line: {"rule_id": "R1", "gdpr_article": "Art. 5(1)(f)", "pii_field": "F",
                         "sink": {"program": "P", "line": line, "kind": "logging"},
                         "source": {"program": "P", "line": 1}, "locality": "intra_program"}
    (d / "full.json").write_text(json.dumps({"arm": "full", "violations": [viol(11), viol(200), viol(0)]}))
    pool, inputs, counts = sm.build_pool(tmp_path / "runs")
    assert [p["sink_line"] for p in pool] == [200]
    assert counts["genapp/full"] == {"findings": 3, "line0": 1, "on_injection": 1, "pool": 1}
    assert inputs[0]["findings"] == 3 and len(inputs[0]["sha256"]) == 64
