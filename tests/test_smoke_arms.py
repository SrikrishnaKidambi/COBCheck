"""
Smoke tests (task 0.6): every arm runs on testbeds/sample, with Groq mocked
for the two LLM arms, plus unit tests for _build_bundle line prefixes and
export_cpg.
"""

import json
import re
from pathlib import Path

import pytest

from cobcheck.cli import run_pipeline
from cobcheck.cpg.builder import CPGBuilder
from cobcheck.cpg.exporter import export_cpg
from cobcheck.llm_arm import flow_runner, runner
from cobcheck.llm_arm.client import LlmArmCallError
from cobcheck.llm_arm.codebook import CODEBOOK
from cobcheck.parser.copybook_resolver import CopybookResolver, load_program_resolved
from cobcheck.sources import expand_search_paths, find_cobol_files

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = str(ROOT / "testbeds" / "sample")

# Rule -> article, as fixed in gdpr/rules.py and CLAUDE.md decision D1.
ARTICLE = {
    "R1": "Art. 5(1)(f)", "R1B": "Art. 32", "R2": "Art. 6(1)", "R3": "Art. 44",
    "R4": "Art. 5(1)(f)", "R4B": "Art. 32", "R5": "Art. 9", "R6": "Art. 10",
    "R7": "Art. 5(1)(e)", "R8": "Art. 6(4)", "R9": "Art. 5(1)(c)",
}


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(runner.time, "sleep", lambda s: None)


# ─── Deterministic arms ─────────────────────────────────────────────────────

def test_full_arm(tmp_path):
    out = tmp_path / "full.json"
    violations = run_pipeline([SAMPLE], [SAMPLE], output_path=str(out))
    report = json.loads(out.read_text(encoding="utf-8"))
    assert violations and report["total_violations"] == len(violations)
    assert report["programs_analysed"] == ["PROGA", "PROGB"]
    for v in report["violations"]:
        assert v["gdpr_article"] == ARTICLE[v["rule_id"]], v["rule_id"]
    rules = {v["rule_id"] for v in report["violations"]}
    # D1: R1/R1B and R4/R4B are separate detections, always reported in pairs
    assert ("R1" in rules) == ("R1B" in rules) and ("R4" in rules) == ("R4B" in rules)


def test_deterministic_flow_only_arm(tmp_path):
    out = tmp_path / "flow.json"
    run_pipeline([SAMPLE], [SAMPLE], output_path=str(out), flow_only=True)
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["arm"] == "deterministic-flow-only"
    assert report["flows"] and report["total_flows"] == len(report["flows"])
    for f in report["flows"]:
        assert f["source_program"] in ("PROGA", "PROGB")
        assert f["sink_line"] > 0 and f["flow_path"]


# ─── LLM arms, Groq mocked ──────────────────────────────────────────────────

def test_llm_only_arm_mocked(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)                      # cache dir is cwd-relative
    calls = []

    def fake(entry, bundle, api_key, model, **kw):
        calls.append(entry.rule_id)
        return [{"verdict": "VIOLATION", "pii_field": "CUST-SSN", "pii_category": "GOVERNMENT_ID",
                 "source_line": 21, "sink_line": 62, "sink_kind": "logging", "rationale": "mock"}]

    monkeypatch.setattr(runner, "call_groq_for_rule", fake)
    rules = list(ARTICLE)                            # all 11 detections
    rep = runner.run_llm_only_arm([SAMPLE], [SAMPLE], rules=rules, api_key="test-key")
    vs = rep["violations"]
    assert sorted(calls) == sorted(rules * 2)        # 2 programs x 11 rules
    assert len(vs) == 22
    assert rep["metadata"]["complete"] and rep["metadata"]["requests"]["sent"] == 22
    for v in vs:
        assert v.gdpr_article == CODEBOOK[v.rule_id].article == ARTICLE[v.rule_id]
        assert v.sink_line == 62


def test_llm_flow_only_arm_mocked(tmp_path, monkeypatch):
    def fake(system, bundle, api_key, model, tag="", **kw):
        if tag == "PROGB":
            raise LlmArmCallError("mock outage")
        return [{"pii_field": "CUST-SSN", "pii_category": "GOVERNMENT_ID", "source_line": 21,
                 "sink_line": 62, "sink_kind": "logging", "flow_path": [], "evidence": "mock"}]

    monkeypatch.setattr(flow_runner, "call_groq_json", fake)
    rep = flow_runner.run_llm_flow_only_arm([SAMPLE], [SAMPLE], api_key="k", model="m",
                                            cache_dir=tmp_path / "cache", pause_s=0)
    assert rep["arm"] == "llm-flow-only" and rep["model"] == "m" and rep["settings"]
    assert rep["total_flows"] == 1 and rep["flows"][0]["source_program"] == "PROGA"
    # a failed call is reported, never counted as "no flows"
    assert rep["failed"] == ["PROGB.cbl"] and rep["complete"] is False


# ─── _build_bundle and export_cpg ───────────────────────────────────────────

def test_build_bundle_line_prefixes(tmp_path):
    resolver = CopybookResolver(expand_search_paths([SAMPLE], [SAMPLE]))
    path = tmp_path / "PROGC.cbl"
    code = ["IDENTIFICATION DIVISION.", "PROGRAM-ID. PROGC.", "DATA DIVISION.",
            "WORKING-STORAGE SECTION.", "    COPY CVCUS01Y.", "01  WS-X PIC X.",
            "PROCEDURE DIVISION.", "P1.", "    DISPLAY CUST-SSN", "    GOBACK."]
    path.write_text("".join(f"000000     {c}\n" for c in code), encoding="latin-1")
    bundle, members = flow_runner._build_bundle(path, resolver)
    assert members == ["CVCUS01Y"]
    src = path.read_text(encoding="latin-1").splitlines()
    cpy = (Path(SAMPLE) / "copybooks" / "CVCUS01Y.cpy").read_text(encoding="latin-1").splitlines()
    own = cb = 0
    for line in bundle.splitlines()[1:-1]:
        m = re.match(r"^\s*(\d+)\| (.*)$", line)
        if m:
            n, text = int(m.group(1)), m.group(2).strip()
            assert n > 0 and text in src[n - 1], line
            own += 1
            continue
        m = re.match(r"^\[CVCUS01Y:(\d+)\] (.*)$", line)
        assert m, f"unprefixed bundle line: {line!r}"
        assert m.group(2).strip() in cpy[int(m.group(1)) - 1]
        cb += 1
    assert own == 9 and cb > 3     # 10 program lines minus the COPY line


def test_export_cpg(tmp_path):
    resolver = CopybookResolver(expand_search_paths([SAMPLE], [SAMPLE]))
    programs = [load_program_resolved(str(p), resolver) for p in find_cobol_files([SAMPLE])]
    cpg = CPGBuilder(resolver).build(programs)
    paths = export_cpg(cpg, tmp_path / "cpg")
    data = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    assert len(data["nodes"]) == cpg.G.number_of_nodes()
    assert len(data["edges"]) == cpg.G.number_of_edges()
    ids = {n["id"] for n in data["nodes"]}
    assert all("attributes" in n for n in data["nodes"])
    assert all(e["source"] in ids and e["target"] in ids and e["attributes"].get("kind")
               for e in data["edges"])
    assert Path(paths["html"]).read_text(encoding="utf-8").lstrip().lower().startswith("<!doctype html")
