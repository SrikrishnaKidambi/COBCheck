"""
COPY statement inlining (cobcheck/parser/copybook_resolver.py).

Every form below occurs in the CardDemo / GenApp sources; before the fix
the quoted, split-period and REPLACING forms were left in the text and the
grammar stopped at them (COACTUPC and COTRTUPC parsed to an empty program).
"""

from pathlib import Path

import pytest

from cobcheck.parser.copybook_resolver import (
    CopybookResolver,
    _apply_replacing,
    _inline_copy_statements,
    _parse_copy_text,
    load_program_resolved,
)


def fixed(*code: str) -> str:
    """Fixed-format source: 6-col sequence area + blank indicator + code."""
    return "\n".join(("000000 " + c) if c else "" for c in code) + "\n"


@pytest.fixture
def lib(tmp_path: Path) -> Path:
    d = tmp_path / "cpy"
    d.mkdir()
    (d / "CPYA.cpy").write_text(fixed("       01  A-REC.", "           05  A-NAME  PIC X(10)."))
    (d / "CSSETATY.cpy").write_text(fixed(
        "      IF FLG-(TESTVAR1)-NOT-OK",
        "         MOVE 'X' TO (SCRNVAR2)C OF (MAPNAME3)O",
        "      END-IF",
    ))
    return d


def inline(src: str, lib: Path):
    line_map: list[int] = []
    text, splices, members = _inline_copy_statements(
        src, CopybookResolver([lib]), "PROG", line_map=line_map)
    lines = text.split("\n")
    assert len(lines) == len(line_map)
    return lines, line_map, splices, members


@pytest.mark.parametrize("stmt", [
    ("COPY CPYA.",),
    ("COPY 'CPYA'.",),
    ('COPY "CPYA".',),
    ("COPY CPYA OF MYLIB.",),
    ("COPY CPYA", "    ."),            # period on the next line
    ("COPY 'CPYA'", "    ."),
])
def test_copy_forms_are_inlined(lib, stmt):
    src = fixed("       WORKING-STORAGE SECTION.", *[f"       {s}" for s in stmt],
                "       01  AFTER-INCL PIC X.")
    lines, line_map, splices, members = inline(src, lib)
    assert members == ["CPYA"]
    assert not any("COPY" in ln.upper() for ln in lines)
    assert any("A-NAME" in ln for ln in lines)
    # the line after the COPY statement keeps its original line number
    after = next(i for i, ln in enumerate(lines) if "AFTER-INCL" in ln)
    assert line_map[after] == 2 + len(stmt)
    # copybook lines are mapped to 0 and recorded in the splice
    sp = splices[0]
    assert all(line_map[sp["start_line"] - 1 + k] == 0 for k in range(sp["num_lines"]))


def test_replacing_pseudo_text_inside_words(lib):
    src = fixed(
        "       P1.",
        "           COPY CSSETATY REPLACING",
        "             ==(TESTVAR1)== BY ==ACCT-STATUS==",
        "             ==(SCRNVAR2)== BY ==ACSTTUS==",
        "             ==(MAPNAME3)== BY ==CACTUPA== .",
        "           EXIT.",
    )
    lines, line_map, splices, _ = inline(src, lib)
    body = "\n".join(lines)
    assert "FLG-ACCT-STATUS-NOT-OK" in body
    assert "ACSTTUSC OF CACTUPAO" in body
    assert "(TESTVAR1)" not in body and "REPLACING" not in body
    assert line_map[lines.index(next(l for l in lines if "EXIT" in l))] == 6
    assert splices[0]["replacing"][0] == ("", "(TESTVAR1)", "ACCT-STATUS")


def test_replacing_does_not_touch_literals_or_word_parts():
    pairs = [("", "X", "NEW")]
    assert _apply_replacing("MOVE X TO WS-X-FLAG 'X'", pairs) == "MOVE NEW TO WS-X-FLAG 'X'"
    assert _apply_replacing("MOVE PRE-A TO B", [("LEADING", "==PRE==", "==WS==")]) == "MOVE WS-A TO B"
    # no re-replacement: A->B, B->C applied once each, left to right
    assert _apply_replacing("A B", [("", "A", "B"), ("", "B", "C")]) == "B C"


def test_text_before_and_after_copy_on_same_line(lib):
    src = fixed("       01  X PIC X. COPY CPYA. 01 Y PIC X.")
    lines, line_map, _, members = inline(src, lib)
    assert members == ["CPYA"]
    assert lines[0].strip() == "01  X PIC X." and line_map[0] == 1
    assert lines[-1].strip() == "01 Y PIC X." and line_map[-1] == 1


def test_not_a_copy_statement(lib):
    src = fixed(
        "           PERFORM COPY-LAST-TRAN-DATA",
        "           MOVE REQUEST-MSG-COPY TO X",
        "           DISPLAY 'COPY ME.'",
    )
    lines, line_map, splices, members = inline(src, lib)
    assert members == [] and splices == []
    assert line_map[:3] == [1, 2, 3]
    assert [ln.strip() for ln in lines[:3]] == [
        "PERFORM COPY-LAST-TRAN-DATA", "MOVE REQUEST-MSG-COPY TO X", "DISPLAY 'COPY ME.'"]


def test_unresolved_member_keeps_line_numbers(lib):
    src = fixed("       COPY DFHAID.", "       01  Z PIC X.")
    lines, line_map, splices, members = inline(src, lib)
    assert members == ["DFHAID"] and splices == []
    assert "UNRESOLVED COPY DFHAID" in lines[0] and line_map[0] == 0
    assert line_map[1] == 2


def test_parse_copy_text():
    assert _parse_copy_text("COPY 'CSUTLDWY'") == ("CSUTLDWY", [])
    assert _parse_copy_text("COPY X REPLACING ==A B== BY ==C==\n  D BY E") == (
        "X", [("", "==A B==", "==C=="), ("", "D", "E")])
    assert _parse_copy_text("COPY X REPLACING ==A== ==C==") is None


def test_program_with_quoted_copy_and_replacing_parses(lib, tmp_path):
    prog = tmp_path / "PROGX.cbl"
    prog.write_text(fixed(
        "       IDENTIFICATION DIVISION.",
        "       PROGRAM-ID. PROGX.",
        "       DATA DIVISION.",
        "       WORKING-STORAGE SECTION.",
        "           COPY 'CPYA'.",
        "       01  FLG-ACCT-STATUS PIC X.",
        "           88 FLG-ACCT-STATUS-NOT-OK VALUE 'N'.",
        "       PROCEDURE DIVISION.",
        "       P1.",
        "           COPY CSSETATY REPLACING",
        "             ==(TESTVAR1)== BY ==ACCT-STATUS==",
        "             ==(SCRNVAR2)== BY ==ACSTTUS==",
        "             ==(MAPNAME3)== BY ==CACTUPA==",
        "           .",
        "           GOBACK.",
    ))
    from cobcheck.parser.ast_builder import PARSE_DIAGNOSTICS
    program = load_program_resolved(str(prog), CopybookResolver([lib]))
    assert PARSE_DIAGNOSTICS[str(prog)]["syntax_errors"] == 0
    assert program.paragraphs or program.sections
    names = {d.name for d in program.data_items}
    assert "A-NAME" in names
    a_name = next(d for d in program.data_items if d.name == "A-NAME")
    assert a_name.copybook == "CPYA" and a_name.loc.line == 2
    goback = [s for p in program.paragraphs for s in p.statements][-1]
    assert goback.loc.line == 15


# ─── EXEC SQL INCLUDE (defect 13) ───────────────────────────────────────────

def test_sql_include_multiline_with_period(lib):
    src = fixed(
        "       LINKAGE SECTION.",
        "       01  DFHCOMMAREA.",
        "           EXEC SQL",
        "             INCLUDE CPYA",
        "           END-EXEC.",
        "       01  AFTER-INCL PIC X.",
    )
    lines, line_map, splices, members = inline(src, lib)
    assert members == ["CPYA"] and splices[0]["member"] == "CPYA"
    assert any("A-NAME" in ln for ln in lines)
    assert not any("INCLUDE" in ln.upper() or "END-EXEC" in ln.upper() for ln in lines)
    after = next(i for i, ln in enumerate(lines) if "AFTER-INCL" in ln)
    assert line_map[after] == 6


def test_sql_include_single_line_and_other_sql_untouched(lib):
    src = fixed(
        "           EXEC SQL INCLUDE SQLCA END-EXEC.",
        "           EXEC SQL SELECT A INTO :B FROM T END-EXEC",
        "           EXEC SQL INCLUDE CPYA END-EXEC",
    )
    lines, line_map, splices, members = inline(src, lib)
    assert members == ["CPYA", "SQLCA"]                     # resolved first, then unresolved
    assert "UNRESOLVED COPY SQLCA" in lines[0]
    assert lines[1].strip() == "EXEC SQL SELECT A INTO :B FROM T END-EXEC" and line_map[1] == 2
    assert any("A-NAME" in ln for ln in lines[2:])


def test_sql_include_resolves_dclgen_member_in_dcl_folder(tmp_path):
    # Defect 22: CardDemo keeps DB2 DCLGEN members as app/<sub>/dcl/<NAME>.dcl
    from cobcheck.sources import expand_search_paths
    dcl = tmp_path / "app" / "sub" / "dcl"
    dcl.mkdir(parents=True)
    (dcl / "AUTHFRDS.dcl").write_text(fixed(
        "       01  DCLAUTHFRDS.",
        "           10 CARD-NUM             PIC X(16).",
        "           10 CUST-ID              PIC S9(9)V USAGE COMP-3.",
    ))
    paths = expand_search_paths([str(tmp_path)], [str(tmp_path)])
    assert any(Path(p).resolve() == dcl.resolve() for p in paths)
    line_map: list[int] = []
    text, splices, members = _inline_copy_statements(
        fixed("       WORKING-STORAGE SECTION.",
              "           EXEC SQL INCLUDE AUTHFRDS END-EXEC."),
        CopybookResolver(paths), "PROG", line_map=line_map)
    assert members == ["AUTHFRDS"] and splices[0]["member"] == "AUTHFRDS"
    assert "CARD-NUM" in text and "UNRESOLVED" not in text
