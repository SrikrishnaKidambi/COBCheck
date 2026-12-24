"""
Task 3.1: hybrid arm (Arm 4) = LLM-only inputs + Arm 2 flow facts. LLM mocked.
"""

import json
import sys
from pathlib import Path

import pytest

from cobcheck import cli
from cobcheck.cli import run_pipeline
from cobcheck.gdpr.rules import RULE_TO_ARTICLE
from cobcheck.llm_arm import hybrid_runner, runner
from cobcheck.llm_arm.codebook import ALL_RULES

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = str(ROOT / "testbeds" / "sample")


@pytest.fixture(scope="module")
def flow_json(tmp_path_factory):
    out = tmp_path_factory.mktemp("flow") / "flow.json"
    run_pipeline(src_dirs=[SAMPLE], copybook_dirs=[SAMPLE], output_path=str(out),
                 groq_api_key=None, flow_only=True)
    return out


@pytest.fixture(autouse=True)
def _cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


def test_facts_touch_the_program_by_source_sink_or_path():
    flows = [
        {"pii_field": "A", "source_program": "P", "sink_program": "P", "sink_line": 5},
        {"pii_field": "B", "source_program": "Q", "sink_program": "R", "sink_line": 9,
         "programs_crossed": ["Q", "P", "R"]},
        {"pii_field": "C", "source_program": "Q", "sink_program": "Q", "sink_line": 1},
    ]
    assert [f["pii_field"] for f in hybrid_runner.facts_for_program(flows, "p")] == ["A", "B"]


def test_render_facts_shows_flags_boundaries_and_counts_left_out():
    f = {"pii_field": "CA-DOB", "pii_category": "DATE_OF_BIRTH", "source_program": "A",
         "sink_program": "B", "sink_line": 235, "sink_kind": "file_storage",
         "locality": "cross_program", "sanitised": False, "consent_checked": True,
         "retention_checked": False,
         "boundaries": [{"from": "A", "to": "B", "line": 135, "transfer": "LINK"}],
         "flow_path": [{"stmt": "ExecCicsStmt(operation='WRITEQ', raw_text=\"EXEC CICS WRITEQ TS\\n QUEUE('Q')\", loc=X)"}]}
    text, left_out = hybrid_runner.render_facts([f, f, f], "B", limit=2)
    assert left_out == 1 and "first 2 shown" in text
    assert "F1: field CA-DOB (date_of_birth) from A -> file_storage sink in B line 235" in text
    assert "[EXEC CICS WRITEQ TS QUEUE('Q')]" in text
    assert "A line 135 -LINK-> B" in text
    assert "sanitised=no consent_checked=yes retention_checked=no" in text
    assert "F3" not in text
    empty, _ = hybrid_runner.render_facts([], "B")
    assert "(none" in empty


def test_load_flow_facts_rejects_other_arm_outputs(tmp_path):
    p = tmp_path / "full.json"
    p.write_text(json.dumps({"arm": "full", "violations": []}), encoding="utf-8")
    with pytest.raises(ValueError):
        hybrid_runner.load_flow_facts(p)


def test_hybrid_gets_source_and_facts_and_keeps_schema(flow_json, monkeypatch):
    seen = []

    def fake(entry, bundle, api_key, model, system_prompt=None, **kw):
        seen.append((entry.rule_id, bundle, system_prompt))
        return [{"verdict": "VIOLATION", "pii_field": "CUST-SSN", "pii_category": "x",
                 "source_line": 21, "sink_line": 62, "sink_kind": "logging",
                 "rationale": "r", "fact_ids": ["F1", "F2"]}]
    monkeypatch.setattr(runner, "call_groq_for_rule", fake)
    rep = hybrid_runner.run_hybrid_arm([SAMPLE], [SAMPLE], str(flow_json), api_key="k")
    md = rep["metadata"]
    assert md["arm"] == "hybrid" and md["complete"] and md["rules_evaluated"] == ALL_RULES
    assert md["prompt_version"] == hybrid_runner.HYBRID_PROMPT_VERSION
    assert len(md["flow_facts"]["sha256"]) == 64 and md["flow_facts"]["total_flows"] > 0
    assert set(md["flow_facts"]["per_program"]) == {"PROGA", "PROGB"}
    assert len(seen) == 22
    rule, bundle, sp = seen[0]
    assert bundle.index("===== PROGRAM:") < bundle.index("===== FLOW FACTS")
    assert "FLOW FACTS" in sp and "fact_ids" in sp
    v = rep["violations"][0]
    assert v.violation_id.startswith("HYB-") and v.gdpr_article == RULE_TO_ARTICLE[v.rule_id]
    assert v.rationale.endswith("[flow facts: F1, F2]")


def test_hybrid_and_llm_only_caches_are_separate(flow_json, monkeypatch):
    calls = []
    monkeypatch.setattr(runner, "call_groq_for_rule", lambda *a, **k: calls.append(1) or [])
    runner.run_llm_only_arm([SAMPLE], [SAMPLE], rules=["R1"], api_key="k")
    hybrid_runner.run_hybrid_arm([SAMPLE], [SAMPLE], str(flow_json), rules=["R1"], api_key="k")
    assert len(calls) == 4                              # no cross-arm cache hits


def test_cli_hybrid_needs_flow_facts(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["cobcheck", "--src", SAMPLE, "--copybooks", SAMPLE,
                                      "--arm", "hybrid", "--groq-key", "k"])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 1


def test_cli_hybrid_writes_output(flow_json, tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "call_groq_for_rule", lambda *a, **k: [])
    out = tmp_path / "hyb.json"
    monkeypatch.setattr(sys, "argv", ["cobcheck", "--src", SAMPLE, "--copybooks", SAMPLE,
                                      "--arm", "hybrid", "--groq-key", "k", "--rules", "R1",
                                      "--flow-facts", str(flow_json), "--output", str(out)])
    cli.main()
    rep = json.loads(out.read_text(encoding="utf-8"))
    assert rep["arm"] == "hybrid" and rep["complete"] and rep["flow_facts"]["sha256"]


def test_render_facts_respects_character_budget():
    f = {"pii_field": "X" * 50, "source_program": "A", "sink_program": "A", "sink_line": 1}
    text, left_out = hybrid_runner.render_facts([f] * 100, "A", limit=200, max_chars=1000)
    shown = text.count("\nF")
    assert 1 <= shown < 100 and left_out == 100 - shown


def test_skip_programs_are_listed_not_silent(flow_json, monkeypatch):
    calls = []
    monkeypatch.setattr(runner, "call_groq_for_rule", lambda *a, **k: calls.append(1) or [])
    rep = hybrid_runner.run_hybrid_arm([SAMPLE], [SAMPLE], str(flow_json), rules=["R1"],
                                       api_key="k", skip_programs=["progb"])
    md = rep["metadata"]
    assert md["programs_analysed"] == ["PROGA"] and len(calls) == 1
    assert md["skipped_programs"][0]["program"] == "PROGB" and md["complete"]
