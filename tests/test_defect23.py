"""
Defect 23 fixes (dev seed 1 observations), each on a small hand-made case:
(a) CICS WRITEQ TS is storage at rest, WRITEQ TD an output/log channel;
(b) customer numbers and house numbers are personal data;
(c) a 10-character date is not a date of birth unless named so;
(d) criminal-offence / special-category names get their Art. 10 / Art. 9
    category ahead of the broader Privado taxonomy.
Plus what the same diagnosis uncovered:
- a transfer-fed field is an origin when no upstream personal data reaches it;
- a written record that carries its own expiry field is retention-checked;
- a CALL handed an http(s) endpoint is a network transfer;
- boundaries carry the transferring statement's line (the scorer places a
  cross-program finding there when its sink is in another program).
"""

import json
from pathlib import Path

import pytest

from cobcheck.cli import run_pipeline
from cobcheck.pii.tagger import PiiCategory, PiiTagger
from tests.test_cross_program import CUST_CPY, fixed, program, run_flows


def run_full(tmp_path: Path, programs: dict[str, str]) -> list[dict]:
    src = tmp_path / "src"
    src.mkdir()
    for pid, text in programs.items():
        (src / f"{pid}.cbl").write_text(text, encoding="latin-1")
    out = tmp_path / "full.json"
    run_pipeline([str(src)], [str(src)], output_path=str(out))
    return json.loads(out.read_text(encoding="utf-8"))["violations"]


# ─── tagger (b), (c), (d) ───────────────────────────────────────────────────

@pytest.mark.parametrize("name,pic,category", [
    ("CA-CUSTOMER-NUM", "9(10)", PiiCategory.IDENTIFIER),
    ("DB2-CUSTOMERNUM-INT", "S9(9)", PiiCategory.IDENTIFIER),
    ("CUST-ID", "9(9)", PiiCategory.IDENTIFIER),
    ("CA-HOUSE-NUM", "X(4)", PiiCategory.CONTACT),
    ("DB2-HOUSENUMBER", "X(4)", PiiCategory.CONTACT),
    ("WS-OFFENCE-CODE", "X(8)", PiiCategory.CRIMINAL_OFFENCE_DATA),
    ("WS-CONVICTION-REC", "X(40)", PiiCategory.CRIMINAL_OFFENCE_DATA),
    ("WS-CRIMINAL-RECORD", "X(40)", PiiCategory.CRIMINAL_OFFENCE_DATA),
    ("WS-RACE-CODE", "X", PiiCategory.RACIAL_ETHNIC_ORIGIN),
    ("WS-HEALTH-STATUS", "X", PiiCategory.HEALTH),
    ("CA-DOB", "X(10)", PiiCategory.DATE_OF_BIRTH),
])
def test_tagger_categories(name, pic, category):
    assert PiiTagger()._classify(name, pic, [])[0] == category


@pytest.mark.parametrize("name,pic", [
    ("CUSTOMER-VALID-FLAG", "X"),       # not '%CUST%ID%'
    ("CUST-IDX", "9"),
    ("WS-TRACE-FLAG", "X"),             # not RACE
    ("BRACE", "X"),
    ("REC-EXPIRY-DATE", "X(10)"),       # (c) a date, not a date of birth
    ("CA-ISSUE-DATE", "X(10)"),
])
def test_tagger_non_personal(name, pic):
    assert PiiTagger()._classify(name, pic, [])[0] is None


# ─── sinks (a) and endpoint CALL ────────────────────────────────────────────

def _sink_kinds(flows, prog):
    return {f["sink_kind"] for f in flows if f["sink_program"] == prog}


def test_writeq_ts_is_at_rest_and_td_is_log(tmp_path):
    flows = run_flows(tmp_path, {
        "PROGA": program("PROGA", ["    COPY CUSTCPY."], [], [
            "EXEC CICS WRITEQ TS QUEUE('Q1') FROM(CUST-REC) END-EXEC",
        ]),
        "PROGB": program("PROGB", ["    COPY CUSTCPY."], [], [
            "EXEC CICS WRITEQ TD QUEUE('CSMT') FROM(CUST-REC) END-EXEC",
        ]),
    }, {"CUSTCPY": CUST_CPY})
    assert _sink_kinds(flows, "PROGA") == {"file_storage"}
    assert _sink_kinds(flows, "PROGB") == {"logging"}


def test_call_with_url_endpoint_is_network_transfer(tmp_path):
    flows = run_flows(tmp_path, {
        "PROGA": program("PROGA", ["    COPY CUSTCPY.",
                                   "01  WS-ENDPOINT PIC X(40) VALUE 'https://api.example.com/x'."], [], [
            "CALL 'SYNCPGM' USING WS-ENDPOINT CUST-EMAIL",
        ]),
        "PROGB": program("PROGB", ["    COPY CUSTCPY.", "01  WS-OTHER PIC X(40) VALUE 'PLAIN'."], [], [
            "CALL 'SYNCPGM' USING WS-OTHER CUST-EMAIL",
        ]),
    }, {"CUSTCPY": CUST_CPY})
    assert _sink_kinds(flows, "PROGA") == {"network_transfer"}
    assert _sink_kinds(flows, "PROGB") == set()


# ─── retention through a record's own expiry field ──────────────────────────

def test_record_with_expiry_field_is_retention_checked(tmp_path):
    rec = ["01  WS-REC.", "    05  WS-REC-DATA PIC X(50).",
           "    05  WS-REC-EXPIRY-DATE PIC 9(8) VALUE 20301231."]
    bare = ["01  WS-REC.", "    05  WS-REC-DATA PIC X(50)."]
    proc = ["MOVE CUST-EMAIL TO WS-REC-DATA",
            "EXEC CICS WRITEQ TS QUEUE('Q1') FROM(WS-REC) END-EXEC"]
    v = run_full(tmp_path, {
        "PROGA": program("PROGA", ["01  CUST-EMAIL PIC X(50)."] + rec, [], proc),
        "PROGB": program("PROGB", ["01  CUST-EMAIL PIC X(50)."] + bare, [], proc),
    })
    r7 = {x["sink"]["program"] for x in v if x["rule_id"] == "R7"}
    r4 = {x["sink"]["program"] for x in v if x["rule_id"] == "R4"}
    assert r4 == {"PROGA", "PROGB"}
    assert r7 == {"PROGB"}


# ─── transfer-fed origins ───────────────────────────────────────────────────

COMMAREA = ["01  DFHCOMMAREA.", "    05  CUST-SSN PIC 9(09).",
            "    05  FILLER   PIC X(10).", "    05  CUST-EMAIL PIC X(50)."]


def test_fed_field_with_no_personal_upstream_is_an_origin(tmp_path):
    # PROGA links a COMMAREA whose fields are not personal data (as when it
    # is filled from an unresolved BMS map); PROGB's CUST-SSN is then the origin.
    flows = run_flows(tmp_path, {
        "PROGA": program("PROGA", ["01  WS-AREA.", "    05  WS-A PIC X(9).", "    05  WS-B PIC X(60)."], [],
                         ["EXEC CICS LINK PROGRAM('PROGB') COMMAREA(WS-AREA) END-EXEC"]),
        "PROGB": program("PROGB", [], COMMAREA, ["DISPLAY CUST-SSN"]),
    })
    assert any(f["source_program"] == "PROGB" and f["sink_program"] == "PROGB"
               and f["pii_field"] == "CUST-SSN" for f in flows), flows


def test_fed_field_reached_from_caller_is_not_a_second_origin(tmp_path):
    flows = run_flows(tmp_path, {
        "PROGA": program("PROGA", ["    COPY CUSTCPY."], [],
                         ["EXEC CICS LINK PROGRAM('PROGB') COMMAREA(CUST-REC) END-EXEC"]),
        "PROGB": program("PROGB", [], COMMAREA, ["DISPLAY CUST-SSN"]),
    }, {"CUSTCPY": CUST_CPY})
    ssn_to_b = [f for f in flows if f["sink_program"] == "PROGB" and f["pii_field"] == "CUST-SSN"]
    assert ssn_to_b and all(f["source_program"] == "PROGA" for f in ssn_to_b), flows


def test_boundary_carries_transfer_statement_line(tmp_path):
    flows = run_flows(tmp_path, {
        "PROGA": program("PROGA", ["    COPY CUSTCPY."], [],
                         ["EXEC CICS LINK PROGRAM('PROGB') COMMAREA(CUST-REC) END-EXEC"]),
        "PROGB": program("PROGB", [], COMMAREA, ["DISPLAY CUST-SSN"]),
    }, {"CUSTCPY": CUST_CPY})
    f = next(f for f in flows if f["source_program"] == "PROGA" and f["sink_program"] == "PROGB")
    b = f["boundaries"][0]
    assert b["at"] == "PROGA" and b["line"] > 0
    src = (tmp_path / "src" / "PROGA.cbl").read_text(encoding="latin-1").splitlines()
    assert "LINK" in src[b["line"] - 1]


def test_elementary_buffer_linked_overlays_callee_commarea_children(tmp_path):
    # GenApp LOG_CICS_LINK shape: a plain buffer LINKed to a logging program
    # whose COMMAREA has one child it reads.
    flows = run_flows(tmp_path, {
        "PROGA": program("PROGA", ["01  CUST-EMAIL PIC X(50).", "01  WS-BUF PIC X(90)."], [],
                         ["MOVE CUST-EMAIL TO WS-BUF",
                          "EXEC CICS LINK PROGRAM('LOGPGM') COMMAREA(WS-BUF) END-EXEC"]),
        "LOGPGM": program("LOGPGM", ["01  WS-MSG PIC X(90)."],
                          ["01  DFHCOMMAREA.", "    02  COMMA-DATA PIC X(90)."],
                          ["MOVE COMMA-DATA TO WS-MSG",
                           "EXEC CICS WRITEQ TD QUEUE('CSMT') FROM(WS-MSG) END-EXEC"]),
    })
    f = [f for f in flows if f["source_program"] == "PROGA" and f["sink_program"] == "LOGPGM"]
    assert f and f[0]["sink_kind"] == "logging", flows
    assert f[0]["boundaries"][0]["at"] == "PROGA" and f[0]["boundaries"][0]["line"] > 0
