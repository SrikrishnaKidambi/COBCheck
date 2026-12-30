"""
Cross-program edges (task 0.7, defect 12).

Cross-program taint must follow a real transfer (CALL USING, CICS LINK /
XCTL / RETURN TRANSID with a COMMAREA, TS/TD queues, files), never a
shared copybook alone, and never a FILLER.
"""

import json
from pathlib import Path

import pytest

from cobcheck.cli import run_pipeline
from cobcheck.cpg.builder import CPGBuilder
from cobcheck.cpg.cics_transfers import ValueResolver, cics_commands, load_transaction_map
from cobcheck.cpg.graph_model import EdgeKind
from cobcheck.parser.copybook_resolver import CopybookResolver, load_program_resolved


def fixed(lines: list[str]) -> str:
    """Fixed format: 6-col sequence area + blank indicator, code from column 8."""
    return "".join(f"000000 {ln}\n" for ln in lines)


def program(pid: str, working: list[str], linkage: list[str], procedure: list[str]) -> str:
    lines = ["IDENTIFICATION DIVISION.", f"PROGRAM-ID. {pid}.", "DATA DIVISION.",
             "WORKING-STORAGE SECTION."] + working
    if linkage:
        lines += ["LINKAGE SECTION."] + linkage
    lines += ["PROCEDURE DIVISION.", "MAIN-PARA."] + [f"    {p}" for p in procedure] + ["    GOBACK."]
    return fixed(lines)


CUST_CPY = ["01  CUST-REC.", "    05  CUST-SSN      PIC 9(09).", "    05  FILLER        PIC X(10).",
            "    05  CUST-EMAIL    PIC X(50)."]


def run_flows(tmp_path: Path, programs: dict[str, str], copybooks: dict[str, list[str]] = None,
              csd: str = "") -> list[dict]:
    src = tmp_path / "src"
    src.mkdir()
    for pid, text in programs.items():
        (src / f"{pid}.cbl").write_text(text, encoding="latin-1")
    for name, lines in (copybooks or {}).items():
        (src / f"{name}.cpy").write_text(fixed(lines), encoding="latin-1")
    if csd:
        (src / "defs.csd").write_text(csd, encoding="latin-1")
    out = tmp_path / "flows.json"
    run_pipeline([str(src)], [str(src)], output_path=str(out), flow_only=True)
    return json.loads(out.read_text(encoding="utf-8"))["flows"]


def cross(flows, a, b):
    return [f for f in flows if f["source_program"] == a and f["sink_program"] == b]


def test_shared_copybook_without_transfer_gives_no_cross_flow(tmp_path):
    flows = run_flows(tmp_path, {
        "PROGA": program("PROGA", ["    COPY CUSTCPY."], [], ["DISPLAY 'NOTHING'"]),
        "PROGB": program("PROGB", ["    COPY CUSTCPY."], [], ["DISPLAY CUST-SSN"]),
    }, {"CUSTCPY": CUST_CPY})
    assert cross(flows, "PROGA", "PROGB") == []
    assert all(f["locality"] == "intra_program" for f in flows)
    assert any(f["sink_program"] == "PROGB" for f in flows)   # B's own disclosure is still found


def test_link_with_commarea_gives_cross_flow(tmp_path):
    flows = run_flows(tmp_path, {
        "PROGA": program("PROGA", ["    COPY CUSTCPY."], [],
                         ["EXEC CICS LINK PROGRAM('PROGB') COMMAREA(CUST-REC) END-EXEC"]),
        "PROGB": program("PROGB", [], ["01  DFHCOMMAREA.", "    05  CUST-SSN PIC 9(09).",
                                       "    05  FILLER   PIC X(10).", "    05  CUST-EMAIL PIC X(50)."],
                         ["DISPLAY CUST-SSN"]),
    }, {"CUSTCPY": CUST_CPY})
    ab = cross(flows, "PROGA", "PROGB")
    assert ab, flows
    f = ab[0]
    assert f["locality"] == "cross_program" and f["programs_crossed"] == ["PROGA", "PROGB"]
    assert f["boundaries"][0]["transfer"] == "LINK"


def test_link_return_goes_back_to_its_own_caller_only(tmp_path):
    # PROGA and PROGC both LINK to PROGB. Data PROGA sends must not "return"
    # into PROGC (an unrealizable path); PROGC's own disclosure stays intra.
    callee = program("PROGB", [], ["01  DFHCOMMAREA.", "    05  CUST-SSN PIC 9(09).",
                                   "    05  FILLER   PIC X(10).", "    05  CUST-EMAIL PIC X(50)."],
                     ["MOVE 1 TO CUST-SSN"])
    flows = run_flows(tmp_path, {
        "PROGA": program("PROGA", ["    COPY CUSTCPY."], [],
                         ["EXEC CICS LINK PROGRAM('PROGB') COMMAREA(CUST-REC) END-EXEC"]),
        "PROGB": callee,
        "PROGC": program("PROGC", ["    COPY CUSTCPY."], [],
                         ["EXEC CICS LINK PROGRAM('PROGB') COMMAREA(CUST-REC) END-EXEC",
                          "DISPLAY CUST-SSN"]),
    }, {"CUSTCPY": CUST_CPY})
    assert cross(flows, "PROGA", "PROGC") == [], flows
    assert any(f["source_program"] == "PROGC" and f["sink_program"] == "PROGC" for f in flows)


def test_xctl_target_moved_inside_evaluate_is_resolved(tmp_path):
    # The MOVE and the XCTL both sit inside an EVALUATE (recovered statements)
    flows = run_flows(tmp_path, {
        "PROGA": program("PROGA", ["    COPY CUSTCPY.", "01  WS-NEXT PIC X(8)."], [], [
            "EVALUATE TRUE",
            "  WHEN CUST-SSN > 0",
            "    MOVE 'PROGB' TO WS-NEXT",
            "    EXEC CICS XCTL PROGRAM(WS-NEXT) COMMAREA(CUST-REC) END-EXEC",
            "END-EVALUATE"]),
        "PROGB": program("PROGB", [], ["01  DFHCOMMAREA.", "    05  CUST-SSN PIC 9(09)."],
                         ["DISPLAY CUST-SSN"]),
    }, {"CUSTCPY": CUST_CPY})
    ab = cross(flows, "PROGA", "PROGB")
    assert ab and ab[0]["boundaries"][0]["transfer"] == "XCTL"


def test_dynamic_target_is_skipped(tmp_path):
    flows = run_flows(tmp_path, {
        "PROGA": program("PROGA", ["    COPY CUSTCPY.", "01  WS-NEXT PIC X(8)."], [], [
            "ACCEPT WS-NEXT",
            "EXEC CICS XCTL PROGRAM(WS-NEXT) COMMAREA(CUST-REC) END-EXEC"]),
        "PROGB": program("PROGB", [], ["01  DFHCOMMAREA.", "    05  CUST-SSN PIC 9(09)."],
                         ["DISPLAY CUST-SSN"]),
    }, {"CUSTCPY": CUST_CPY})
    assert cross(flows, "PROGA", "PROGB") == []


def test_ts_queue_write_read_gives_cross_flow(tmp_path):
    flows = run_flows(tmp_path, {
        "PROGA": program("PROGA", ["    COPY CUSTCPY.", "01  WS-Q PIC X(8) VALUE 'CUSTQ'."], [],
                         ["EXEC CICS WRITEQ TS QUEUE(WS-Q) FROM(CUST-SSN) END-EXEC"]),
        "PROGB": program("PROGB", ["01  WS-BUF PIC X(9)."], [],
                         ["EXEC CICS READQ TS QUEUE('CUSTQ') INTO(WS-BUF) END-EXEC",
                          "DISPLAY WS-BUF"]),
    }, {"CUSTCPY": CUST_CPY})
    ab = [f for f in cross(flows, "PROGA", "PROGB")]
    assert ab and ab[0]["boundaries"][0]["transfer"] == "CICS queue"


def test_return_transid_follows_csd(tmp_path):
    csd = "DEFINE TRANSACTION(TRNB) GROUP(G)\n  PROGRAM(PROGB) TWASIZE(0)\n"
    flows = run_flows(tmp_path, {
        "PROGA": program("PROGA", ["    COPY CUSTCPY."], [],
                         ["EXEC CICS RETURN TRANSID('TRNB') COMMAREA(CUST-REC) END-EXEC"]),
        "PROGB": program("PROGB", [], ["01  DFHCOMMAREA.", "    05  CUST-SSN PIC 9(09)."],
                         ["DISPLAY CUST-SSN"]),
    }, {"CUSTCPY": CUST_CPY}, csd=csd)
    ab = cross(flows, "PROGA", "PROGB")
    assert ab and ab[0]["boundaries"][0]["transfer"] == "RETURN TRANSID"


def test_no_copybook_edges_between_fillers(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "CUSTCPY.cpy").write_text(fixed(CUST_CPY), encoding="latin-1")
    for pid in ("PROGA", "PROGB"):
        (src / f"{pid}.cbl").write_text(program(pid, ["    COPY CUSTCPY."], [], ["DISPLAY 'X'"]))
    resolver = CopybookResolver([src])
    progs = [load_program_resolved(str(src / f"{p}.cbl"), resolver) for p in ("PROGA", "PROGB")]
    cpg = CPGBuilder(resolver).build(progs)
    fields = [d.get("field_name") for _, _, d in cpg.edges_of_kind(EdgeKind.COPYBOOK)]
    assert "CUSTSSN" in fields and "FILLER" not in fields     # names are stored normalised


# ─── unit tests of the helpers ──────────────────────────────────────────────

def test_cics_commands_splits_merged_blocks():
    cmds = cics_commands("EXEC CICS SEND MAP('M') END-EXEC EXEC CICS RETURN TRANSID ('T1') "
                         "COMMAREA (CA) END-EXEC")
    assert [c.verb for c in cmds] == ["SEND", "RETURN"]
    assert cmds[1].options == {"TRANSID": "'T1'", "COMMAREA": "CA"}
    assert cics_commands("EXEC CICS WRITEQ TD QUEUE('CSSL') FROM(X) END-EXEC")[0].qualifier == "TD"


def test_value_resolver_kinds(tmp_path):
    p = tmp_path / "PROGV.cbl"
    p.write_text(program("PROGV", [
        "77  K-CONST PIC X(8) VALUE 'LGACVS01'.",
        "77  K-LIT   PIC X(8) VALUE 'PGMLIT01'.",
        "01  T-MAY   PIC X(8).",
        "01  T-PART  PIC X(8).",
        "01  T-DYN   PIC X(8).",
        "01  T-OTHER PIC X(8)."], [], [
        "MOVE 'PGM00001' TO T-MAY",
        "MOVE K-LIT TO T-MAY",
        "MOVE 'PGM00002' TO T-PART",
        "MOVE T-OTHER TO T-PART",
        "ACCEPT T-DYN"]))
    prog = load_program_resolved(str(p), CopybookResolver([tmp_path]))
    r = ValueResolver(prog)
    assert r.resolve("'X1'") == ({"X1"}, "literal")
    assert r.resolve("K-CONST") == ({"LGACVS01"}, "constant")
    assert r.resolve("T-MAY") == ({"PGM00001", "PGMLIT01"}, "may")
    assert r.resolve("T-PART") == ({"PGM00002"}, "partial")
    assert r.resolve("T-DYN") == (set(), "dynamic")


def test_load_transaction_map(tmp_path):
    (tmp_path / "a.csd").write_text(" DEFINE TRANSACTION(CAUP) GROUP(CARDDEMO)\n"
                                    " DESCRIPTION(X)\n        PROGRAM(COACTUPC) TWASIZE(0)\n"
                                    " DEFINE PROGRAM(COACTUPC) GROUP(CARDDEMO)\n")
    (tmp_path / "b.jcl").write_text("Define Transaction(SSC1) Group(GENASAT)\n       Program(LGTESTC1)\n")
    assert load_transaction_map([str(tmp_path)]) == {"CAUP": "COACTUPC", "SSC1": "LGTESTC1"}
