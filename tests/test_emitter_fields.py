"""
Report fields added in task 1.1 (defect 8): every full-arm violation carries
locality, boundary_crossings, programs_crossed, boundaries, rationale and
retention_checked, with the same locality definition as the flow-only output.
"""

import json
from pathlib import Path

from cobcheck.cli import run_pipeline
from cobcheck.gdpr.rules import Violation
from cobcheck.report.emitter import _violation_to_dict
from cobcheck.taint.engine import TaintFlow

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = str(ROOT / "testbeds" / "sample")
NEW_FIELDS = ("locality", "boundary_crossings", "programs_crossed", "boundaries",
              "rationale", "retention_checked")


def test_violation_dict_has_new_fields():
    d = _violation_to_dict(Violation(rule_id="R1", rationale="why", retention_checked=True,
                                     locality="cross_program",
                                     boundary_crossings=["A -> B (LINK)"],
                                     programs_crossed=["A", "B"],
                                     boundaries=[{"from": "A", "to": "B", "edge": "PDG",
                                                  "transfer": "LINK"}]))
    assert all(k in d for k in NEW_FIELDS)
    assert d["rationale"] == "why" and d["retention_checked"] is True
    assert d["boundary_crossings"] == ["A -> B (LINK)"]


def test_taintflow_locality_round_trip_is_cross():
    base = dict(pii_field="X", pii_category="NAME", source_nid=1, sink_nid=2,
                sink_kind=None, sink_program="A", sink_file="", sink_line=1, path=[1, 2],
                source_program="A")
    assert TaintFlow(**base, programs_crossed=["A", "B", "A"]).locality == "cross_program"
    assert TaintFlow(**base, programs_crossed=["A"]).locality == "intra_program"
    assert TaintFlow(**base).locality == "intra_program"                 # no path metadata


def test_full_arm_fields_match_flow_only(tmp_path):
    full_out, flow_out = tmp_path / "full.json", tmp_path / "flow.json"
    run_pipeline([SAMPLE], [SAMPLE], output_path=str(full_out))
    run_pipeline([SAMPLE], [SAMPLE], output_path=str(flow_out), flow_only=True)
    violations = json.loads(full_out.read_text(encoding="utf-8"))["violations"]
    flows = json.loads(flow_out.read_text(encoding="utf-8"))["flows"]
    assert all("retention_checked" in f for f in flows)

    by_site = {}
    for f in flows:
        by_site.setdefault((f["pii_field"], f["sink_program"], f["sink_line"]), set()).add(f["locality"])

    assert any(v["locality"] == "cross_program" for v in violations)
    for v in violations:
        assert all(k in v for k in NEW_FIELDS), v["rule_id"]
        assert v["rationale"], v["rule_id"]
        assert v["locality"] in ("intra_program", "cross_program")
        if v["locality"] == "cross_program":
            assert v["boundary_crossings"] and len(set(v["programs_crossed"])) > 1
        else:
            assert v["boundary_crossings"] == []
        if v["rule_id"] != "R9":                         # R9 is structural, not from a flow
            site = (v["pii_field"], v["sink"]["program"], v["sink"]["line"])
            assert v["locality"] in by_site[site], site
