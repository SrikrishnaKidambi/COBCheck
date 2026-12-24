"""Per-file source format (parser/ast_builder.py detect_source_format, normalize_source).

Found on the wild set (2.2): free-format GnuCOBOL programs (code from column 1)
lost their first 7 characters and parsed EMPTY; '*' comments in column 1 and a
missing IDENTIFICATION DIVISION header did the same. GenApp, CardDemo, CBSA
and their injected trees normalise byte-identically before and after.
"""

from pathlib import Path

from cobcheck.parser.ast_builder import detect_source_format, normalize_source
from cobcheck.parser.copybook_resolver import CopybookResolver, load_program_resolved

FREE_PROG = """IDENTIFICATION DIVISION.
PROGRAM-ID. FREEP.
*> a free-format comment
DATA DIVISION.
WORKING-STORAGE SECTION.
01  WS-CUST-NAME      PIC X(30).
01  WS-OUT            PIC X(30).
PROCEDURE DIVISION.
    MOVE WS-CUST-NAME TO WS-OUT *> inline comment
    DISPLAY WS-OUT
    GOBACK.
"""

FIXED_PROG = "\n".join("000100 " + l if l else "" for l in [
    "IDENTIFICATION DIVISION.",
    "PROGRAM-ID. FIXP.",
    "DATA DIVISION.",
    "WORKING-STORAGE SECTION.",
    "01  WS-A  PIC X(5).",
    "PROCEDURE DIVISION.",
    "    DISPLAY WS-A.",
]) + "\n"


def parse(tmp_path: Path, name: str, text: str):
    f = tmp_path / name
    f.write_text(text)
    return load_program_resolved(str(f), CopybookResolver([str(tmp_path)]))


def test_free_layout_detected_and_parsed(tmp_path):
    assert detect_source_format(FREE_PROG) == "free"
    prog = parse(tmp_path, "FREEP.cbl", FREE_PROG)
    assert prog.program_id.upper() == "FREEP"
    names = {d.name.upper() for d in prog.data_items}
    assert {"WS-CUST-NAME", "WS-OUT"} <= names
    assert len(list(prog.all_statements)) >= 2


def test_fixed_with_sequence_numbers_stays_fixed():
    assert detect_source_format(FIXED_PROG) == "fixed"
    assert normalize_source(FIXED_PROG).splitlines()[0] == "IDENTIFICATION DIVISION."


def test_directive_wins_over_layout():
    indented = "       >>SOURCE FORMAT IS FREE\n       IDENTIFICATION DIVISION.\n"
    assert detect_source_format(indented) == "free"
    assert detect_source_format("      $SET SOURCEFORMAT\"FIXED\"\nIDENTIFICATION DIVISION.\n") == "fixed"


def test_directive_inside_a_literal_is_ignored():
    src = FIXED_PROG + "000200     INSPECT X TALLYING N FOR ALL \">>SOURCE FORMAT IS FREE\".\n"
    assert detect_source_format(src) == "fixed"


def test_free_copybook_detected():
    assert detect_source_format("*> layout\n01  ACCT-REC.\n    05  ACCT-NO  PIC 9(10).\n") == "free"


def test_free_copybook_with_deep_nesting_detected():
    # NSEvent CPYACCT shape: one 01 in column 1, many deeper levels past
    # column 7. A level number in columns 1-6 cannot occur in fixed format.
    src = "01  ACCT-RECORD.\n    05  ACCT-KEY.\n" + "".join(
        f"        10  ACCT-F{i}   PIC X(4).\n" for i in range(12))
    assert detect_source_format(src) == "free"
    assert normalize_source(src).splitlines()[0].startswith("01  ACCT-RECORD.")


def test_line_numbers_preserved_in_free_format():
    out = normalize_source(FREE_PROG).split("\n")
    assert len(out) == len(FREE_PROG.splitlines())
    assert out[2] == ""                       # '*>' comment line blanked
    assert out[5].startswith("01  WS-CUST-NAME")


def test_column1_star_is_a_comment_in_fixed_format(tmp_path):
    src = "*****************\n* 1. MAIN PROGRAM (COBOL)\n" + FIXED_PROG
    out = normalize_source(src).split("\n")
    assert out[0] == "" and out[1] == ""
    assert parse(tmp_path, "FIXP.cbl", src).program_id.upper() == "FIXP"


def test_missing_identification_division_header(tmp_path):
    src = "\n".join("       " + l for l in [
        "PROGRAM-ID. NOID.",
        "DATA DIVISION.",
        "WORKING-STORAGE SECTION.",
        "01  WS-A  PIC X(5).",
        "PROCEDURE DIVISION.",
        "    DISPLAY WS-A.",
    ]) + "\n"
    out = normalize_source(src).split("\n")
    assert out[0].startswith("IDENTIFICATION DIVISION. PROGRAM-ID. NOID.")
    prog = parse(tmp_path, "NOID.cbl", src)
    assert prog.program_id.upper() == "NOID"
    assert any(d.name.upper() == "WS-A" for d in prog.data_items)
