"""
Task 2.3: LLM-only arm (Arm 1) completeness, metadata, codebook and line
mapping. Groq is always mocked.
"""

import json
import sys
from pathlib import Path

import pytest

from cobcheck import cli
from cobcheck.gdpr.rules import RULE_TO_ARTICLE
from cobcheck.llm_arm import client, runner
from cobcheck.llm_arm.client import LlmArmCallError
from cobcheck.llm_arm.codebook import ALL_RULES, CODEBOOK, DEFAULT_RULES, SYSTEM_PROMPT

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = str(ROOT / "testbeds" / "sample")


@pytest.fixture(autouse=True)
def _cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)                       # cache dir is cwd-relative
    monkeypatch.setattr(runner.time, "sleep", lambda s: None)


def _answer(**kw):
    a = {"verdict": "VIOLATION", "pii_field": "CUST-NAME", "pii_category": "name",
         "source_line": 20, "sink_line": 40, "sink_kind": "logging", "rationale": "r"}
    a.update(kw)
    return a


# ─── Codebook ──────────────────────────────────────────────────────────────

def test_codebook_covers_all_eleven_detections_with_rule_articles():
    assert ALL_RULES == ["R1", "R1B", "R2", "R3", "R4", "R4B", "R5", "R6", "R7", "R8", "R9"]
    assert set(CODEBOOK) == set(RULE_TO_ARTICLE) and DEFAULT_RULES == ALL_RULES
    for rid, e in CODEBOOK.items():
        assert e.rule_id == rid and e.article == RULE_TO_ARTICLE[rid]
        assert e.fires_when and e.neutralised_by


def test_rule_text_comes_after_the_program_in_the_user_message():
    msg = client.build_rule_user_message(CODEBOOK["R7"], "BUNDLE-TEXT")
    assert msg.index("BUNDLE-TEXT") < msg.index("R7 (Art. 5(1)(e))")
    # same prefix for every rule of one program (prompt caching)
    other = client.build_rule_user_message(CODEBOOK["R1"], "BUNDLE-TEXT")
    assert msg.split("Obligation to decide")[0] == other.split("Obligation to decide")[0]


# ─── Completeness and caching ──────────────────────────────────────────────

def test_failed_pair_makes_run_incomplete_and_rerun_retries_only_it(monkeypatch):
    sent = []

    def flaky(entry, bundle, api_key, model, **kw):
        sent.append(entry.rule_id)
        if entry.rule_id == "R5" and bundle.startswith("===== PROGRAM: PROGB "):
            raise LlmArmCallError("R5: gave up")
        return []

    monkeypatch.setattr(runner, "call_groq_for_rule", flaky)
    rep = runner.run_llm_only_arm([SAMPLE], [SAMPLE], api_key="k")
    md = rep["metadata"]
    assert md["complete"] is False and md["failed"] == ["PROGB:R5"]
    assert md["requests"] == {"total": 22, "sent": 21, "cached": 0, "failed": 1}
    assert len(md["request_log"]) == 22

    sent.clear()
    monkeypatch.setattr(runner, "call_groq_for_rule",
                        lambda entry, bundle, *a, **k: sent.append(entry.rule_id) or [])
    rep = runner.run_llm_only_arm([SAMPLE], [SAMPLE], api_key="k")
    assert sent == ["R5"]                              # empty answers were cached
    assert rep["metadata"]["complete"] and rep["metadata"]["requests"]["cached"] == 21


def test_metadata_records_model_settings_versions_and_pairs(monkeypatch):
    monkeypatch.setattr(runner, "call_groq_for_rule", lambda *a, **k: [])
    md = runner.run_llm_only_arm([SAMPLE], [SAMPLE], rules=["R1", "R9"], api_key="k",
                                 model="m-x")["metadata"]
    assert md["arm"] == "llm-only" and md["model"] == "m-x"
    assert {"temperature", "reasoning_effort", "max_tokens"} <= set(md["settings"])
    assert md["prompt_version"] == runner.PROMPT_VERSION and md["codebook_version"]
    assert md["programs_analysed"] == ["PROGA", "PROGB"]
    assert [(r["program"], r["rule"]) for r in md["request_log"]] == [
        ("PROGA", "R1"), ("PROGA", "R9"), ("PROGB", "R1"), ("PROGB", "R9")]


def test_cache_key_changes_with_prompt_or_codebook_version(monkeypatch):
    e = CODEBOOK["R1"]
    k0 = runner.cache_key("m", e, "B")
    monkeypatch.setattr(runner, "PROMPT_VERSION", "llm-only-vX")
    k1 = runner.cache_key("m", e, "B")
    monkeypatch.setattr(runner, "CODEBOOK_VERSION", "codebook-vX")
    k2 = runner.cache_key("m", e, "B")
    assert len({k0, k1, k2}) == 3
    assert runner.cache_key("m", CODEBOOK["R1B"], "B") != k2


def test_workers_give_the_same_output_as_sequential(monkeypatch):
    def fake(entry, bundle, *a, **k):
        return [_answer(pii_field=f"F-{entry.rule_id}", sink_line=len(bundle) % 97)]
    monkeypatch.setattr(runner, "call_groq_for_rule", fake)
    seq = runner.run_llm_only_arm([SAMPLE], [SAMPLE], api_key="k", cache_dir=Path("c1"))
    par = runner.run_llm_only_arm([SAMPLE], [SAMPLE], api_key="k", workers=4, cache_dir=Path("c2"))
    key = lambda r: [(v.violation_id, v.rule_id, v.pii_field, v.sink_program, v.sink_line)
                     for v in r["violations"]]
    assert key(seq) == key(par) and len(seq["violations"]) == 22


# ─── Verdicts and line references ──────────────────────────────────────────

def test_insufficient_evidence_kept_apart_and_malformed_counted(monkeypatch):
    monkeypatch.setattr(runner, "call_groq_for_rule", lambda *a, **k: [
        _answer(), _answer(verdict="INSUFFICIENT_EVIDENCE"),
        _answer(verdict="NOT_A_VIOLATION"), {"verdict": "VIOLATION"}, "junk"])
    rep = runner.run_llm_only_arm([SAMPLE], [SAMPLE], rules=["R1"], api_key="k")
    assert len(rep["violations"]) == 2                 # one per program
    assert len(rep["insufficient_evidence"]) == 2
    assert rep["metadata"]["malformed_answers"] == 6   # 3 per program


@pytest.mark.parametrize("value,expected", [
    (12, ("", 12)), ("12", ("", 12)), ("CVCUS01Y:7", ("CVCUS01Y", 7)),
    ("[cvcus01y:7]", ("CVCUS01Y", 7)), (None, ("", 0)), ("n/a", ("", 0)), (True, ("", 0)),
])
def test_parse_line_ref(value, expected):
    assert runner.parse_line_ref(value) == expected


def test_copybook_lines_map_to_copybook_file_and_line(tmp_path, monkeypatch):
    src = tmp_path / "sys"
    src.mkdir()
    (src / "CUSTREC.cpy").write_text(
        "       01  CUST-REC.\n           05  CUST-NAME   PIC X(30).\n", encoding="latin-1")
    (src / "PROGC.cbl").write_text(
        "       IDENTIFICATION DIVISION.\n       PROGRAM-ID. PROGC.\n"
        "       DATA DIVISION.\n       WORKING-STORAGE SECTION.\n       COPY CUSTREC.\n"
        "       PROCEDURE DIVISION.\n           DISPLAY CUST-NAME.\n           GOBACK.\n",
        encoding="latin-1")
    seen = {}

    def fake(entry, bundle, *a, **k):
        seen["bundle"] = bundle
        return [_answer(source_line="CUSTREC:2", sink_line=7),
                _answer(source_line="CUSTREC:2", sink_line="CUSTREC:1")]
    monkeypatch.setattr(runner, "call_groq_for_rule", fake)
    rep = runner.run_llm_only_arm([str(src)], [str(src)], rules=["R1"], api_key="k")
    assert "[CUSTREC:2]" in seen["bundle"]
    v1, v2 = rep["violations"]
    assert (v1.source_copybook, v1.source_line, v1.sink_line) == ("CUSTREC", 2, 7)
    assert v1.flow_path[0]["copybook_path"].endswith("CUSTREC.cpy")
    assert v2.sink_line == 0                           # sink in a copybook: no program line
    assert v2.flow_path[1]["copybook"] == "CUSTREC" and v2.flow_path[1]["copybook_line"] == 1


# ─── CLI ───────────────────────────────────────────────────────────────────

def test_cli_writes_metadata_and_exits_1_when_incomplete(tmp_path, monkeypatch):
    def fake(entry, bundle, *a, **k):
        if entry.rule_id == "R9":
            raise LlmArmCallError("down")
        return [_answer()]
    monkeypatch.setattr(runner, "call_groq_for_rule", fake)
    out = tmp_path / "o" / "llm.json"
    monkeypatch.setattr(sys, "argv", ["cobcheck", "--src", SAMPLE, "--copybooks", SAMPLE,
                                      "--arm", "llm-only", "--groq-key", "k",
                                      "--output", str(out)])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 1
    rep = json.loads(out.read_text(encoding="utf-8"))
    assert rep["arm"] == "llm-only" and rep["complete"] is False
    assert sorted(rep["failed"]) == ["PROGA:R9", "PROGB:R9"]
    assert rep["rules_evaluated"] == ALL_RULES and len(rep["violations"]) == 20
    assert "insufficient_evidence" in rep and rep["settings"]
