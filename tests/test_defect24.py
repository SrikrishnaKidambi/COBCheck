"""
Defect 24 fixes (dev seed 1 observations), each on a small hand-made case:
(a)/(b) CALL ... USING overlays the caller's record on the callee's LINKAGE
        record, so children pair by position when the layouts are identical
        (names differ in practice); R9 then sees an unused personal field and
        R8 sees data forwarded to an external endpoint;
(c) a consent IF that encloses the sink (or the MOVE on the path) marks the
    flow consent-checked; a buffer fully overwritten with a literal before
    the sink no longer carries the personal data there;
(d) bare MESSAGE / TEXT names are not "User Content" personal data.
"""

import json

import pytest

from cobcheck.cli import run_pipeline
from cobcheck.pii.tagger import PiiTagger
from cobcheck.taint.engine import _is_literal_operand
from tests.test_cross_program import CUST_CPY, fixed, program, run_flows
from tests.test_defect23 import run_full

CALLER_GRP = ["    COPY CUSTCPY.", "01  WS-GRP.", "    05  WS-GRP-USED PIC X(10).",
              "    05  WS-GRP-SURPLUS PIC X(100)."]
CALLEE_LK = ["01  LK-SHARED.", "    05  LK-USED-FIELD PIC X(10).",
             "    05  LK-OTHER-FIELD PIC X(100)."]


def _rules(v):
    return {x["rule_id"] for x in v}


def run_full_cb(tmp_path, programs: dict[str, str]) -> list[dict]:
    """Full arm on hand-made programs plus the CUSTCPY copybook."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "CUSTCPY.cpy").write_text(fixed(CUST_CPY), encoding="latin-1")
    for pid, text in programs.items():
        (src / f"{pid}.cbl").write_text(text, encoding="latin-1")
    out = tmp_path / "full.json"
    run_pipeline([str(src)], [str(src)], output_path=str(out))
    return json.loads(out.read_text(encoding="utf-8"))["violations"]


# ─── (a) R9 via positional CALL USING pairing ──────────────────────────────

def _min_call(tmp_path, used_by_callee: bool):
    proc_b = ["MOVE LK-USED-FIELD TO WS-LOCAL"]
    if used_by_callee:
        proc_b.append("MOVE LK-OTHER-FIELD TO WS-LOCAL2")
    return run_full_cb(tmp_path, {
        "PROGA": program("PROGA", CALLER_GRP, [],
                         ["MOVE 'LOOKUP' TO WS-GRP-USED", "MOVE CUST-EMAIL TO WS-GRP-SURPLUS",
                          "CALL 'PROGB' USING WS-GRP"]),
        "PROGB": program("PROGB", ["01  WS-LOCAL PIC X(10).", "01  WS-LOCAL2 PIC X(100)."],
                         CALLEE_LK, proc_b),
    })


def test_r9_unused_overlaid_field(tmp_path):
    v = _min_call(tmp_path, used_by_callee=False)
    r9 = [x for x in v if x["rule_id"] == "R9"]
    assert [x["pii_field"] for x in r9] == ["LK-OTHER-FIELD"], v


def test_r9_silent_when_callee_uses_the_field(tmp_path):
    v = _min_call(tmp_path, used_by_callee=True)
    assert not [x for x in v if x["rule_id"] == "R9"], v


def test_different_layout_falls_back_to_names(tmp_path):
    flows = run_flows(tmp_path, {
        "PROGA": program("PROGA", CALLER_GRP, [],
                         ["MOVE CUST-EMAIL TO WS-GRP-SURPLUS", "CALL 'PROGB' USING WS-GRP"]),
        "PROGB": program("PROGB", [], ["01  LK-SHARED.", "    05  LK-A PIC X(10).",
                                       "    05  LK-B PIC X(50)."],   # different PIC: no pairing
                         ["DISPLAY LK-B"]),
    }, {"CUSTCPY": CUST_CPY})
    assert not [f for f in flows if f["source_program"] == "PROGA" and f["sink_program"] == "PROGB"
                and f["pii_field"] == "CUST-EMAIL"], flows


# ─── (b) R8 through the forwarding callee ──────────────────────────────────

def test_r8_on_data_forwarded_to_external_endpoint(tmp_path):
    v = run_full_cb(tmp_path, {
        "PROGA": program("PROGA", CALLER_GRP, [],
                         ["MOVE 'ORDER' TO WS-GRP-USED", "MOVE CUST-EMAIL TO WS-GRP-SURPLUS",
                          "CALL 'PROGB' USING WS-GRP"]),
        "PROGB": program("PROGB", ["01  WS-OUT PIC X(100).",
                                   "01  WS-URL PIC X(40) VALUE 'https://api.example.com/x'."],
                         CALLEE_LK, ["MOVE LK-OTHER-FIELD TO WS-OUT",
                                     "CALL 'EXTSEND' USING WS-URL WS-OUT"]),
    })
    r8 = [x for x in v if x["rule_id"] == "R8"]
    assert any(x["source"]["program"] == "PROGA" and x["sink"]["program"] == "PROGB" for x in r8), v


# ─── (c) consent guard and literal overwrite ───────────────────────────────

ART9 = ["01  WS-HEALTH-STATUS PIC X(30) VALUE 'UNSPECIFIED'.", "01  WS-EXPL-CONSENT PIC X VALUE 'N'."]


def test_consent_if_around_sink_cures_art9(tmp_path):
    v = run_full(tmp_path, {"PROGA": program("PROGA", ART9, [], [
        "IF WS-EXPL-CONSENT = 'Y'", "    DISPLAY WS-HEALTH-STATUS", "END-IF"])})
    rules = _rules(v)
    assert "R5" not in rules and "R2" not in rules
    assert {"R1", "R1B"} <= rules          # unmasked output: still 5(1)(f)/32


def test_unguarded_art9_still_fires(tmp_path):
    v = run_full(tmp_path, {"PROGA": program("PROGA", ART9, [], ["DISPLAY WS-HEALTH-STATUS"])})
    assert "R5" in _rules(v)


def test_consent_if_does_not_cure_art10(tmp_path):
    v = run_full(tmp_path, {"PROGA": program("PROGA", [
        "01  WS-OFFENCE-CODE PIC X(30) VALUE 'UNSPECIFIED'.", "01  WS-EXPL-CONSENT PIC X VALUE 'N'."], [], [
        "IF WS-EXPL-CONSENT = 'Y'", "    DISPLAY WS-OFFENCE-CODE", "END-IF"])})
    assert "R6" in _rules(v)


def test_consent_if_around_move_marks_path(tmp_path):
    flows = run_flows(tmp_path, {"PROGA": program("PROGA", [
        "    COPY CUSTCPY.", "01  WS-TGT PIC X(50).", "01  WS-MKTG-CONSENT PIC X VALUE 'N'."], [], [
        "IF WS-MKTG-CONSENT = 'Y'", "    MOVE CUST-EMAIL TO WS-TGT", "END-IF",
        "DISPLAY WS-TGT"])}, {"CUSTCPY": CUST_CPY})
    f = [f for f in flows if f["pii_field"] == "CUST-EMAIL"]
    assert f and all(x["consent_checked"] for x in f), flows


def test_else_branch_is_not_guarded(tmp_path):
    v = run_full(tmp_path, {"PROGA": program("PROGA", ART9, [], [
        "IF WS-EXPL-CONSENT = 'Y'", "    CONTINUE", "ELSE", "    DISPLAY WS-HEALTH-STATUS", "END-IF"])})
    assert "R5" in _rules(v)


MASK = ["    COPY CUSTCPY.", "01  WS-BUF PIC X(100)."]


def test_buffer_overwritten_with_literal_has_no_flow(tmp_path):
    flows = run_flows(tmp_path, {"PROGA": program("PROGA", MASK, [], [
        "MOVE CUST-EMAIL TO WS-BUF", "MOVE ALL '*' TO WS-BUF", "DISPLAY WS-BUF"])}, {"CUSTCPY": CUST_CPY})
    assert not [f for f in flows if f["pii_field"] == "CUST-EMAIL"], flows


def test_partial_overwrite_keeps_flow(tmp_path):
    flows = run_flows(tmp_path, {"PROGA": program("PROGA", MASK, [], [
        "MOVE CUST-EMAIL TO WS-BUF", "MOVE ALL '*' TO WS-BUF(1:4)", "DISPLAY WS-BUF"])},
        {"CUSTCPY": CUST_CPY})
    assert [f for f in flows if f["pii_field"] == "CUST-EMAIL"], flows


def test_overwrite_before_the_data_move_keeps_flow(tmp_path):
    flows = run_flows(tmp_path, {"PROGA": program("PROGA", MASK, [], [
        "MOVE ALL '*' TO WS-BUF", "MOVE CUST-EMAIL TO WS-BUF", "DISPLAY WS-BUF"])},
        {"CUSTCPY": CUST_CPY})
    assert [f for f in flows if f["pii_field"] == "CUST-EMAIL"], flows


@pytest.mark.parametrize("src,lit", [("ALL'*'", True), ("SPACES", True), ("'ABC'", True),
                                     ("123", True), ("WS-X", False), ("ALLOWANCE", False)])
def test_literal_operand(src, lit):
    assert _is_literal_operand(src) is lit


# ─── (d) MESSAGE / TEXT buffers ────────────────────────────────────────────

@pytest.mark.parametrize("name", ["WRITE-MSG-TEXT", "WS-MESSAGE", "ERR-TEXT", "WS-OUT-TEXT-1"])
def test_message_text_buffers_not_personal(name):
    assert PiiTagger()._classify(name, "X(80)", [])[0] is None


def test_comment_still_user_content():
    assert PiiTagger()._classify("CUST-COMMENT", "X(80)", [])[0] is not None
