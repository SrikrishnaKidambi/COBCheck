"""
cobcheck/parser/ast_builder.py
──────────────────────────────
Walks the ANTLR COBOL85 parse tree and produces CobolProgram AST nodes.

The builder preserves the COBOL constructs required by COBCheck's
source-to-sink analysis:

    MOVE / COMPUTE / READ
        → ordinary data movement

    WRITE / DISPLAY
        → file, logging, print/output sinks

    CALL
        → inter-program propagation or external service transfer

    EXEC SQL
        → database operations

    EXEC CICS
        → network transfer, messaging, external service operations

    EXEC SQL IMS
        → persistent IMS database operations

Unsupported statements remain GenericStmt nodes so that the AST and CFG
still retain source-code coverage.
"""

from __future__ import annotations

import os
import re
from .grammar_prep import prepare_for_grammar

from .ast_nodes import (
    SourceLocation,
    DataItem,
    DataSection,
    MoveStmt,
    ComputeStmt,
    CallStmt,
    WriteStmt,
    ReadStmt,
    DisplayStmt,
    ExecSqlStmt,
    ExecCicsStmt,
    ExecSqlImsStmt,
    CopyStmt,
    IfStmt,
    PerformStmt,
    GenericStmt,
    Paragraph,
    Section,
    CobolProgram,
)

try:
    from antlr4 import CommonTokenStream, InputStream
    from antlr4.tree.Tree import TerminalNode

    from antlr4.error.ErrorListener import ErrorListener

    class _ErrorCollector(ErrorListener):
        """Collects syntax errors instead of printing them to stderr."""

        def __init__(self):
            super().__init__()
            self.errors = []

        def syntaxError(self, recognizer, offendingSymbol, line, column, msg, e):
            self.errors.append((line, column, msg))

    from .generated.Cobol85Lexer import Cobol85Lexer
    from .generated.Cobol85Parser import Cobol85Parser

    _ANTLR_AVAILABLE = True

except ImportError:
    _ANTLR_AVAILABLE = False


# ─── Helpers ─────────────────────────────────────────────────────────────────

_ID_DIV_RE = re.compile(r"^\s*(?:IDENTIFICATION|ID)\s+DIVISION\s*\.", re.IGNORECASE)
_OTHER_DIV_RE = re.compile(r"^\s*(?:ENVIRONMENT|DATA|PROCEDURE)\s+DIVISION\b", re.IGNORECASE)
_PROGRAM_ID_RE = re.compile(r"^\s*PROGRAM-ID\b", re.IGNORECASE)
_COMMENT_PARA_RE = re.compile(
    r"^(\s*(?:AUTHOR|INSTALLATION|DATE-WRITTEN|DATE-COMPILED|SECURITY|REMARKS))\s*\.",
    re.IGNORECASE,
)


def _blank_comment_entries(lines: list[str]) -> list[str]:
    """
    Inside IDENTIFICATION DIVISION only: keep 'AUTHOR.' style headers but drop
    their free-text comment entries (including continuation lines).
    Line count is preserved (dropped text becomes an empty line), so line
    numbers stay identical to the original file.
    """
    out: list[str] = []
    in_id = False
    in_comment = False
    for ln in lines:
        if _ID_DIV_RE.match(ln):
            in_id, in_comment = True, False
            out.append(ln)
            continue
        if in_id and _OTHER_DIV_RE.match(ln):
            in_id, in_comment = False, False
            out.append(ln)
            continue
        if not in_id:
            out.append(ln)
            continue
        m = _COMMENT_PARA_RE.match(ln)
        if m:
            out.append(m.group(1) + ".")
            in_comment = True
            continue
        if _PROGRAM_ID_RE.match(ln):
            in_comment = False
            out.append(ln)
            continue
        out.append("" if in_comment else ln)
    return out


_CBL_CARD_RE = re.compile(
    r"^\s*(?:CBL|PROCESS)(?![A-Za-z0-9\-])\s+\S",
    re.IGNORECASE,
)
_LISTING_DIRECTIVE_RE = re.compile(
    r"^\s*(?:EJECT|SKIP[123]|TITLE\s+['\"].*)\s*$",
    re.IGNORECASE,
)


_FORMAT_DIRECTIVE_RE = re.compile(
    r"^\s*(?:\S{1,6}\s+)?(?:>>\s*SOURCE\s+(?:FORMAT\s+)?(?:IS\s+)?|\$\s*SET\s+SOURCEFORMAT\s*[\"'(]?\s*)(FREE|FIXED)\b",
    re.IGNORECASE,
)
# A line that can only start in column 1-7 in free format: a division/section
# header, PROGRAM-ID, a level number followed by a name, or a '*>' comment.
_ANCHOR_RE = re.compile(
    r"(?:(?:IDENTIFICATION|ID|ENVIRONMENT|DATA|PROCEDURE)\s+DIVISION\b"
    r"|PROGRAM-ID\b"
    r"|(?:WORKING-STORAGE|LOCAL-STORAGE|LINKAGE|FILE)\s+SECTION\b"
    r"|(?:0?[1-9]|[1-4][0-9]|66|77|88)\s+[A-Z]"
    r"|\*>)",
    re.IGNORECASE,
)


def detect_source_format(source_text: str) -> str:
    """'free' or 'fixed', decided per file.

    1. A format directive (``>>SOURCE FORMAT [IS] FREE|FIXED``,
       ``$SET SOURCEFORMAT"FREE"``) wins; the first one in the file counts.
    2. Otherwise count anchor lines (division/section headers, PROGRAM-ID,
       level-number declarations, ``*>`` comments): starting in columns 1-7
       is free-format evidence, starting in column 8 or later (columns 1-6
       blank or a sequence number) is fixed-format evidence. Free only when
       free evidence outweighs fixed evidence, so ties and files without any
       anchor stay fixed, as before.
    3. A declaration or header (not a ``*>`` comment) starting in columns 1-6
       is decisive: fixed format keeps columns 1-6 for sequence numbers, so it
       cannot happen there. Needed for free-format copybooks whose deeper
       levels are indented past column 7 and would otherwise outvote the
       ``01`` line.
    """
    free = fixed = 0
    strong_free = False
    for raw in source_text.splitlines():
        m = _FORMAT_DIRECTIVE_RE.match(raw)
        if m:
            return m.group(1).lower()
        stripped = raw.lstrip()
        if not stripped:
            continue
        start = len(raw) - len(stripped)
        if start <= 6:
            if _ANCHOR_RE.match(stripped):
                free += 1
                if start <= 5 and not stripped.startswith("*>"):
                    strong_free = True
        elif _ANCHOR_RE.match(stripped) and (raw[:6].strip() == "" or raw[:6].strip().isdigit()):
            fixed += 1
    return "free" if strong_free or free > fixed else "fixed"


def _add_missing_id_division(lines: list[str]) -> list[str]:
    """A program whose first code line is PROGRAM-ID (the IDENTIFICATION
    DIVISION header omitted, which compilers accept) gets the header put in
    front of PROGRAM-ID on the same line, so line numbers do not move."""
    for i, ln in enumerate(lines):
        if not ln.strip():
            continue
        if _PROGRAM_ID_RE.match(ln):
            lines = list(lines)
            lines[i] = "IDENTIFICATION DIVISION. " + ln.lstrip()
        break
    return lines


def normalize_source(source_text: str) -> str:
    """Normalise one COBOL file, fixed or free format (``detect_source_format``)."""
    if detect_source_format(source_text) == "free":
        return normalize_free_format(source_text)
    return normalize_fixed_format(source_text)


def normalize_free_format(source_text: str) -> str:
    """Free-format source: code may start in column 1 and run past column 72.
    Lines starting with ``*>`` (or ``*`` in column 1) and ``>>`` directives
    become empty lines; one output line per input line, as in fixed format."""
    out_lines: list[str] = []
    in_header = True
    for raw_line in source_text.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("*>") or raw_line[:1] == "*" or stripped.startswith(">>"):
            out_lines.append("")
            continue
        if in_header:
            if _CBL_CARD_RE.match(raw_line):
                out_lines.append("")
                continue
            if stripped:
                in_header = False
        if _LISTING_DIRECTIVE_RE.match(raw_line):
            out_lines.append("")
            continue
        out_lines.append(raw_line.rstrip())
    return "\n".join(_blank_comment_entries(_add_missing_id_division(out_lines)))


def normalize_fixed_format(source_text: str) -> str:
    """
    Convert IBM fixed-format COBOL source into free-format text the
    grammar can parse.

    Column layout (1-indexed, per the IBM COBOL fixed-format spec):
        1-6    sequence number   (discarded)
        7      indicator area    ('*' or '/' = comment; '-' = continuation)
        8-11   Area A
        12-72  Area B
        73-80  identification field (discarded)

    One output line is produced per input line (comment lines and compiler
    directives -- CBL/PROCESS cards before the first real line, EJECT, SKIP1-3,
    TITLE -- become an empty line rather than being deleted), so line numbers
    in the normalized text stay identical to line numbers in the original
    file; no downstream location remapping is required.

    Known limitation: continuation lines (indicator '-') are passed
    through as ordinary code rather than joined onto the previous line's
    literal.
    """
    out_lines: list[str] = []
    in_header = True   # CBL/PROCESS cards can only precede the first real line
    for raw_line in source_text.splitlines():
        indicator = raw_line[6:7] if len(raw_line) > 6 else " "
        # '*' in column 1 is a comment card too (a common hand-written slip:
        # the sequence area is never code, so nothing is lost).
        if indicator in ("*", "/") or raw_line[:1] == "*":
            out_lines.append("")
            continue
        content = raw_line[7:72] if len(raw_line) > 7 else ""
        if in_header:
            if _CBL_CARD_RE.match(raw_line) or _CBL_CARD_RE.match(content):
                out_lines.append("")
                continue
            if content.strip():
                in_header = False
        if _LISTING_DIRECTIVE_RE.match(content):
            out_lines.append("")
            continue
        out_lines.append(content.rstrip())
    return "\n".join(_blank_comment_entries(_add_missing_id_division(out_lines)))


def _nested_statement_contexts(ctx) -> list:
    """Outermost StatementContext descendants of *ctx* (not *ctx* itself)."""
    out: list = []
    stack = list(reversed(list(ctx.getChildren()))) if hasattr(ctx, "getChildren") else []
    while stack:
        node = stack.pop()
        if type(node).__name__ == "StatementContext":
            out.append(node)
            continue
        if hasattr(node, "getChildren"):
            stack.extend(reversed(list(node.getChildren())))
    return out


def _header_text(ctx) -> str:
    """Tokens of *ctx* outside its nested statements, space-separated."""
    words: list[str] = []
    stack = list(reversed(list(ctx.getChildren()))) if hasattr(ctx, "getChildren") else []
    while stack:
        node = stack.pop()
        if type(node).__name__ == "StatementContext":
            continue
        children = list(node.getChildren()) if hasattr(node, "getChildren") else []
        if children:
            stack.extend(reversed(children))
        else:
            text = node.getText() if hasattr(node, "getText") else ""
            if text and text != "<EOF>":
                words.append(text)
    return " ".join(words)


def _single_value_literal(ctx) -> Optional[str]:
    """
    The literal of a data entry's VALUE clause when it is exactly one
    non-figurative literal (VALUE 'X', VALUE 12), quotes removed and
    trailing blanks stripped; None otherwise (no VALUE, VALUE SPACES,
    THRU ranges, several values, 88-level lists).
    """
    try:
        clauses = ctx.dataValueClause() if hasattr(ctx, "dataValueClause") else []
        if not clauses:
            return None
        clause = clauses[0] if isinstance(clauses, list) else clauses
        intervals = clause.dataValueInterval()
        if not isinstance(intervals, list):
            intervals = [intervals]
        if len(intervals) != 1 or intervals[0].dataValueIntervalTo() is not None:
            return None
        lit = intervals[0].dataValueIntervalFrom().literal()
        if lit is None or lit.figurativeConstant() is not None:
            return None
        text = lit.getText()
        if len(text) >= 2 and text[0] in "'\"" and text[-1] == text[0]:
            text = text[1:-1].replace(text[0] * 2, text[0])
        return text.rstrip()
    except Exception:
        return None


def _loc(ctx, program_id: str, file_path: str) -> SourceLocation:
    token = ctx.start if hasattr(ctx, "start") and ctx.start else ctx

    line = token.line if hasattr(token, "line") else 0
    column = token.column if hasattr(token, "column") else 0

    return SourceLocation(
        program=program_id,
        file=file_path,
        line=line,
        column=column,
    )


def _text(ctx) -> str:
    if ctx is None:
        return ""

    if isinstance(ctx, list):
        return ctx[0].getText() if ctx else ""

    try:
        return ctx.getText()
    except Exception:
        return ""


def _name(ctx) -> str:
    return _text(ctx).upper()


def _safe(ctx, attr, *args):
    """Safely invoke a generated-parser accessor."""
    try:
        fn = getattr(ctx, attr, None)

        if fn is None or not callable(fn):
            return None

        result = fn(*args)

        if isinstance(result, list):
            return result[0] if result else None

        return result

    except Exception:
        return None


def _all_children(ctx):
    """Yield all direct children safely."""
    if ctx is None:
        return

    try:
        for i in range(ctx.getChildCount()):
            child = ctx.getChild(i)

            if child is not None:
                yield child

    except Exception:
        return


def _collect_identifiers(ctx) -> list[str]:
    """
    Recursively collect COBOL-like identifiers.

    The grammar's getText() on composite nodes removes whitespace, so we
    inspect terminal nodes instead.
    """
    names: list[str] = []

    if ctx is None:
        return names

    try:
        count = ctx.getChildCount()
    except Exception:
        return names

    for i in range(count):
        child = ctx.getChild(i)

        if child is None:
            continue

        if isinstance(child, TerminalNode):
            try:
                value = child.getText().upper()

                if re.match(r"^[A-Z][A-Z0-9\-]*$", value):
                    names.append(value)

            except Exception:
                pass

        else:
            names.extend(_collect_identifiers(child))

    return names


_EXEC_TAG_RE = re.compile(r"\*>EXEC(?:CICS|SQLIMS|SQL)[ \t]?")


def _exec_raw_text(ctx) -> str:
    """Original EXEC ... END-EXEC text, with grammar tags and '}' removed."""
    return _EXEC_TAG_RE.sub("", _text(ctx)).replace("}", " ")


def _extract_exec_operation(raw_text: str, family: str) -> str:
    """
    Extract the primary operation from an EXEC block.

    Examples:

        EXEC SQL
            INSERT INTO CUSTOMER ...
        END-EXEC

            → INSERT

        EXEC CICS
            SEND MAP(...)
        END-EXEC

            → SEND

        EXEC SQL IMS
            INSERT ...
        END-EXEC

            → INSERT
    """
    text = raw_text.upper()

    text = re.sub(r"\s+", " ", text).strip()

    if family == "SQL_IMS":
        match = re.search(
            r"EXEC\s+(?:SQLIMS|SQL\s+IMS|DLI)\s+([A-Z0-9\-]+)",
            text,
        )

    elif family == "SQL":
        match = re.search(
            r"EXEC\s+SQL\s+([A-Z0-9\-]+)",
            text,
        )

    elif family == "CICS":
        match = re.search(
            r"EXEC\s+CICS\s+([A-Z0-9\-]+)",
            text,
        )

    else:
        return "UNKNOWN"

    return match.group(1) if match else "UNKNOWN"


def _normalise_exec_identifiers(raw_text: str) -> list[str]:
    """
    Extract likely COBOL host variables or data references from an EXEC block.

    This is intentionally conservative. Keywords belonging to SQL/CICS/IMS
    are removed so that the CPG receives mostly COBOL identifiers.
    """
    tokens = re.findall(
        r"\b[A-Z][A-Z0-9\-]*\b",
        raw_text.upper(),
    )

    excluded = {
        # EXEC delimiters
        "EXEC",
        "END",
        "END-EXEC",

        # SQL
        "SQL",
        "IMS",
        "SQLIMS",
        "DLI",
        "SELECT",
        "INSERT",
        "UPDATE",
        "DELETE",
        "MERGE",
        "INTO",
        "FROM",
        "WHERE",
        "SET",
        "VALUES",
        "CALL",
        "DECLARE",
        "CURSOR",
        "OPEN",
        "CLOSE",
        "FETCH",
        "COMMIT",
        "ROLLBACK",

        # CICS
        "CICS",
        "SEND",
        "RECEIVE",
        "LINK",
        "XCTL",
        "RETURN",
        "WRITEQ",
        "READQ",
        "DELETEQ",
        "START",
        "SYNCPOINT",

        # Common clauses
        "USING",
        "BY",
        "REFERENCE",
        "VALUE",
        "CONTENT",
        "LENGTH",
        "OF",
        "TO",
        "ON",
        "WITH",
        "IN",
    }

    result: list[str] = []

    for token in tokens:
        if token in excluded:
            continue

        if token not in result:
            result.append(token)

    return result


# ─── Visitor ─────────────────────────────────────────────────────────────────

class _CobolASTVisitor:

    def __init__(self, file_path: str):

        self._file_path = file_path

        self._program_id = os.path.splitext(
            os.path.basename(file_path)
        )[0].upper()

        self._data_items: list[DataItem] = []
        self._sections: list[Section] = []
        self._paragraphs: list[Paragraph] = []
        self._copy_stmts: list[CopyStmt] = []
        self._fd_map: dict[str, str] = {}

        self._current_section = DataSection.UNKNOWN


    def build(self, tree) -> CobolProgram:

        self._walk(tree)

        return CobolProgram(
            file_path=self._file_path,
            program_id=self._program_id,
            data_items=self._data_items,
            sections=self._sections,
            paragraphs=self._paragraphs,
            copy_stmts=self._copy_stmts,
            fd_map=self._fd_map,
        )


    # ─── Tree walker ─────────────────────────────────────────────────────────

    def _walk(self, ctx):

        if ctx is None:
            return

        name = type(ctx).__name__

        if name == "ProgramIdParagraphContext":

            self._on_program_id(ctx)

        elif name == "WorkingStorageSectionContext":

            previous = self._current_section
            self._current_section = DataSection.WORKING_STORAGE
            self._walk_children(ctx)
            self._current_section = previous

        elif name == "LinkageSectionContext":

            previous = self._current_section
            self._current_section = DataSection.LINKAGE
            self._walk_children(ctx)
            self._current_section = previous

        elif name == "FileSectionContext":

            previous = self._current_section
            self._current_section = DataSection.FILE
            self._walk_children(ctx)
            self._current_section = previous

        elif name == "LocalStorageSectionContext":

            previous = self._current_section
            self._current_section = DataSection.LOCAL_STORAGE
            self._walk_children(ctx)
            self._current_section = previous

        elif name == "DataDescriptionEntryFormat1Context":

            self._on_data_item(ctx)

        elif name == "FileDescriptionEntryContext":

            self._on_fd(ctx)

        elif name == "ParagraphsContext":

            self._on_division_paragraphs(ctx)

        elif name == "ParagraphContext":

            self._on_paragraph(ctx)

        elif name == "ProcedureSectionContext":

            self._on_section(ctx)

        else:

            self._walk_children(ctx)


    def _walk_children(self, ctx):

        for child in _all_children(ctx):
            self._walk(child)


    # ─── Identification ──────────────────────────────────────────────────────

    def _on_program_id(self, ctx):

        program_name = _safe(ctx, "programName")

        if program_name:
            self._program_id = _name(program_name)


    # ─── Data Division ───────────────────────────────────────────────────────

    def _on_fd(self, ctx):

        file_name = _safe(ctx, "fileName")

        if file_name:
            name = _name(file_name)
            self._fd_map[name] = name

        self._walk_children(ctx)


    def _on_data_item(self, ctx):

        level = 1

        try:
            integer_literal = _safe(ctx, "INTEGERLITERAL")

            if integer_literal:
                level = int(integer_literal.getText())

            else:
                level_77 = _safe(ctx, "LEVEL_NUMBER_77")

                if level_77:
                    level = 77

        except Exception:
            pass

        name = "FILLER"

        try:
            data_name = _safe(ctx, "dataName")

            if data_name:
                name = _name(data_name)

        except Exception:
            pass

        picture = None

        try:
            clauses = (
                ctx.dataPictureClause()
                if hasattr(ctx, "dataPictureClause")
                else []
            )

            if clauses:

                clause = (
                    clauses[0]
                    if isinstance(clauses, list)
                    else clauses
                )

                picture_string = _safe(
                    clause,
                    "pictureString",
                )

                if picture_string:
                    picture = picture_string.getText().upper()

        except Exception:
            pass

        redefines = None

        try:
            clauses = (
                ctx.dataRedefinesClause()
                if hasattr(ctx, "dataRedefinesClause")
                else []
            )

            if clauses:

                clause = (
                    clauses[0]
                    if isinstance(clauses, list)
                    else clauses
                )

                data_name = _safe(
                    clause,
                    "dataName",
                )

                if data_name:
                    redefines = _name(data_name)

        except Exception:
            pass

        value = _single_value_literal(ctx)

        item = DataItem(
            level=level,
            name=name,
            picture=picture,
            redefines=redefines,
            value=value,
            section=self._current_section,
            loc=_loc(
                ctx,
                self._program_id,
                self._file_path,
            ),
        )

        self._data_items.append(item)


    # ─── Procedure Division ──────────────────────────────────────────────────

    def _on_section(self, ctx):

        header = _safe(
            ctx,
            "procedureSectionHeader",
        )

        name = (
            _name(_safe(header, "sectionName"))
            if header
            else "UNKNOWN"
        )

        section = Section(
            name=name,
            loc=_loc(
                ctx,
                self._program_id,
                self._file_path,
            ),
        )

        paragraphs_context = _safe(ctx, "paragraphs")

        if paragraphs_context:

            # Sentences that sit directly under the SECTION header, before
            # any named paragraph, are not part of a ParagraphContext. They
            # are collected into an implicit first paragraph so they reach
            # the CPG (otherwise that code is invisible to the analysis).
            leading = self._build_leading_paragraph(
                paragraphs_context,
                name,
            )

            if leading is not None:
                section.paragraphs.append(leading)

            paragraphs = (
                paragraphs_context.paragraph()
                if hasattr(paragraphs_context, "paragraph")
                else []
            )

            for paragraph_context in paragraphs:
                section.paragraphs.append(
                    self._build_paragraph(
                        paragraph_context
                    )
                )

        self._sections.append(section)


    def _build_leading_paragraph(self, paragraphs_context, name):
        """
        Build an implicit Paragraph from the sentences of a ParagraphsContext
        that precede its first named paragraph. Returns None if there are none.
        """

        sentences = (
            paragraphs_context.sentence()
            if hasattr(paragraphs_context, "sentence")
            else []
        )

        if not sentences:
            return None

        paragraph = Paragraph(
            name=name,
            loc=_loc(
                sentences[0],
                self._program_id,
                self._file_path,
            ),
        )

        for sentence in sentences:

            statements = (
                sentence.statement()
                if hasattr(sentence, "statement")
                else []
            )

            for statement_context in statements:

                statement = self._build_stmt(
                    statement_context
                )

                if statement is not None:
                    paragraph.statements.append(
                        statement
                    )

        return paragraph


    def _on_division_paragraphs(self, ctx):
        """
        Procedure-division-level ParagraphsContext (code before the first
        SECTION): keep its leading sentences, then its named paragraphs.
        """

        leading = self._build_leading_paragraph(
            ctx,
            "PROCEDURE-DIVISION",
        )

        if leading is not None:
            self._paragraphs.append(leading)

        for paragraph_context in (
            ctx.paragraph()
            if hasattr(ctx, "paragraph")
            else []
        ):
            self._on_paragraph(paragraph_context)


    def _on_paragraph(self, ctx):

        self._paragraphs.append(
            self._build_paragraph(ctx)
        )


    def _build_paragraph(self, ctx) -> Paragraph:

        paragraph_name = _safe(
            ctx,
            "paragraphName",
        )

        name = (
            _name(paragraph_name)
            if paragraph_name
            else "UNKNOWN"
        )

        paragraph = Paragraph(
            name=name,
            loc=_loc(
                ctx,
                self._program_id,
                self._file_path,
            ),
        )

        sentences = (
            ctx.sentence()
            if hasattr(ctx, "sentence")
            else []
        )

        for sentence in sentences:

            statements = (
                sentence.statement()
                if hasattr(sentence, "statement")
                else []
            )

            for statement_context in statements:

                statement = self._build_stmt(
                    statement_context
                )

                if statement is not None:
                    paragraph.statements.append(
                        statement
                    )

        return paragraph


    # ─── Statement dispatch ──────────────────────────────────────────────────

    def _build_stmt(self, ctx):

        if ctx is None:
            return None

        name = type(ctx).__name__

        # Unwrap generic StatementContext.
        if name == "StatementContext":

            for child in _all_children(ctx):

                if not isinstance(
                    child,
                    TerminalNode,
                ):
                    return self._build_stmt(child)

            return None

        # ── Ordinary COBOL statements ───────────────────────────────────────

        if name == "MoveStatementContext":
            return self._build_move(ctx)

        if name == "ComputeStatementContext":
            return self._build_compute(ctx)

        if name == "CallStatementContext":
            return self._build_call(ctx)

        if name == "WriteStatementContext":
            return self._build_write(ctx)

        if name == "ReadStatementContext":
            return self._build_read(ctx)

        if name == "DisplayStatementContext":
            return self._build_display(ctx)

        if name == "IfStatementContext":
            return self._build_if(ctx)

        if name == "PerformStatementContext":
            return self._build_perform(ctx)

        # ── External constructs ─────────────────────────────────────────────
        #
        # Different versions of Cobol85.g4 can use slightly different
        # generated context names. We therefore recognise both exact names
        # and broader EXEC-context patterns.

        upper_name = name.upper()

        if "EXECSQLIMS" in upper_name or (
            "SQLIMS" in upper_name
        ):

            return self._build_exec_sql_ims(ctx)

        if "EXECSQL" in upper_name or (
            "SQL" in upper_name
            and "STATEMENT" in upper_name
        ):

            return self._build_exec_sql(ctx)

        if "EXECCICS" in upper_name or "CICS" in upper_name:

            return self._build_exec_cics(ctx)

        # ── Fallback ────────────────────────────────────────────────────────

        # Compound statements the builder does not model (EVALUATE/WHEN,
        # SEARCH/WHEN, ON SIZE ERROR, ...) contain real statements. Keep
        # them: an IF-like node whose condition is the statement's own
        # tokens and whose body is every nested statement. This must run before the EXEC
        # text checks below, which would otherwise swallow a whole EVALUATE
        # that merely contains an EXEC CICS. Without this,
        # every MOVE / DISPLAY / EXEC CICS inside an EVALUATE was lost.
        nested = _nested_statement_contexts(ctx)
        if nested:
            body = [self._build_stmt(n) for n in nested]
            return IfStmt(
                condition_text=_header_text(ctx),
                then_stmts=[s for s in body if s],
                else_stmts=[],
                loc=_loc(ctx, self._program_id, self._file_path),
            )

        raw_text = _text(ctx)

        # Important fallback: sometimes the grammar hides an EXEC block
        # inside a broader context.
        upper_text = raw_text.upper()

        if "EXEC SQL IMS" in upper_text:
            return self._build_exec_sql_ims(ctx)

        if "EXEC SQL" in upper_text:
            return self._build_exec_sql(ctx)

        if "EXEC CICS" in upper_text:
            return self._build_exec_cics(ctx)

        return GenericStmt(
            text=raw_text,
            loc=_loc(
                ctx,
                self._program_id,
                self._file_path,
            ),
        )


    # ─── Ordinary statement builders ─────────────────────────────────────────

    def _build_move(self, ctx) -> MoveStmt | GenericStmt:

        loc = _loc(
            ctx,
            self._program_id,
            self._file_path,
        )

        try:

            move_to = _safe(
                ctx,
                "moveToStatement",
            )

            if move_to:

                source_context = _safe(
                    move_to,
                    "moveToSendingArea",
                )

                source = (
                    _name(source_context)
                    if source_context
                    else ""
                )

                destinations = [
                    _name(destination)
                    for destination in (
                        move_to.identifier()
                        if hasattr(
                            move_to,
                            "identifier",
                        )
                        else []
                    )
                ]

                return MoveStmt(
                    source=source,
                    destinations=destinations,
                    loc=loc,
                )

            move_corresponding = _safe(
                ctx,
                "moveCorrespondingToStatement",
            )

            if move_corresponding:

                source_context = _safe(
                    move_corresponding,
                    "moveCorrespondingToSendingArea",
                )

                source = (
                    _name(source_context)
                    if source_context
                    else ""
                )

                destinations = [
                    _name(destination)
                    for destination in (
                        move_corresponding.identifier()
                        if hasattr(
                            move_corresponding,
                            "identifier",
                        )
                        else []
                    )
                ]

                return MoveStmt(
                    source=source,
                    destinations=destinations,
                    is_group_move=True,
                    loc=loc,
                )

        except Exception:
            pass

        return GenericStmt(
            text=_text(ctx),
            loc=loc,
        )


    def _build_compute(self, ctx) -> ComputeStmt | GenericStmt:

        loc = _loc(
            ctx,
            self._program_id,
            self._file_path,
        )

        try:

            stores = (
                ctx.computeStore()
                if hasattr(ctx, "computeStore")
                else []
            )

            destination = (
                _name(stores[0])
                if stores
                else ""
            )

            arithmetic_expression = _safe(
                ctx,
                "arithmeticExpression",
            )

            operands = (
                _collect_identifiers(
                    arithmetic_expression
                )
                if arithmetic_expression
                else []
            )

            return ComputeStmt(
                destination=destination,
                operands=operands,
                loc=loc,
            )

        except Exception:

            return GenericStmt(
                text=_text(ctx),
                loc=loc,
            )


    def _build_call(self, ctx) -> CallStmt | GenericStmt:

        loc = _loc(
            ctx,
            self._program_id,
            self._file_path,
        )

        try:

            literal = _safe(ctx, "literal")
            identifier = _safe(ctx, "identifier")

            target_is_literal = literal is not None

            target_context = literal or identifier

            target = (
                _name(target_context).strip("'\"")
                if target_context
                else "UNKNOWN"
            )

            using_params: list[str] = []

            call_using_phrase = _safe(
                ctx,
                "callUsingPhrase",
            )

            if call_using_phrase:

                parameters = (
                    call_using_phrase.callUsingParameter()
                    if hasattr(
                        call_using_phrase,
                        "callUsingParameter",
                    )
                    else []
                )

                ignored = {
                    "BY",
                    "REFERENCE",
                    "VALUE",
                    "CONTENT",
                    "ADDRESS",
                    "OF",
                    "LENGTH",
                    "USING",
                }

                for parameter in parameters:

                    for identifier_name in _collect_identifiers(
                        parameter
                    ):

                        if identifier_name not in ignored:

                            if identifier_name not in using_params:
                                using_params.append(
                                    identifier_name
                                )

            return CallStmt(
                target=target,
                target_is_literal=target_is_literal,
                using_params=using_params,
                loc=loc,
            )

        except Exception:

            return GenericStmt(
                text=_text(ctx),
                loc=loc,
            )


    def _build_write(self, ctx) -> WriteStmt | GenericStmt:

        loc = _loc(
            ctx,
            self._program_id,
            self._file_path,
        )

        try:

            record_name_context = _safe(
                ctx,
                "recordName",
            )

            record_name = (
                _name(record_name_context)
                if record_name_context
                else ""
            )

            from_field = None

            write_from_phrase = _safe(
                ctx,
                "writeFromPhrase",
            )

            if write_from_phrase:

                identifier = _safe(
                    write_from_phrase,
                    "identifier",
                )

                literal = _safe(
                    write_from_phrase,
                    "literal",
                )

                source_context = identifier or literal

                if source_context:
                    from_field = _name(
                        source_context
                    )

            return WriteStmt(
                record_name=record_name,
                from_field=from_field,
                loc=loc,
            )

        except Exception:

            return GenericStmt(
                text=_text(ctx),
                loc=loc,
            )


    def _build_read(self, ctx) -> ReadStmt | GenericStmt:

        loc = _loc(
            ctx,
            self._program_id,
            self._file_path,
        )

        try:

            file_name_context = _safe(
                ctx,
                "fileName",
            )

            file_name = (
                _name(file_name_context)
                if file_name_context
                else ""
            )

            into_field = None

            for attribute in (
                "readInto",
                "readIntoPhrase",
            ):

                read_into = _safe(
                    ctx,
                    attribute,
                )

                if read_into:

                    identifier = _safe(
                        read_into,
                        "identifier",
                    )

                    if identifier:
                        into_field = _name(
                            identifier
                        )

                    break

            return ReadStmt(
                file_name=file_name,
                into_field=into_field,
                loc=loc,
            )

        except Exception:

            return GenericStmt(
                text=_text(ctx),
                loc=loc,
            )


    def _build_display(self, ctx) -> DisplayStmt | GenericStmt:

        loc = _loc(
            ctx,
            self._program_id,
            self._file_path,
        )

        try:

            operands: list[str] = []

            display_operands = (
                ctx.displayOperand()
                if hasattr(
                    ctx,
                    "displayOperand",
                )
                else []
            )

            for operand in display_operands:

                identifier = _safe(
                    operand,
                    "identifier",
                )

                literal = _safe(
                    operand,
                    "literal",
                )

                value_context = identifier or literal

                value = (
                    _name(value_context)
                    if value_context
                    else _text(operand).upper()
                )

                if value:
                    operands.append(value)

            # Try to preserve UPON destination.
            raw_text = _text(ctx).upper()

            upon = None

            match = re.search(
                r"\bUPON\s+([A-Z0-9\-]+)",
                raw_text,
            )

            if match:
                upon = match.group(1)

            return DisplayStmt(
                operands=operands,
                upon=upon,
                loc=loc,
            )

        except Exception:

            return GenericStmt(
                text=_text(ctx),
                loc=loc,
            )


    # ─── EXEC builders ───────────────────────────────────────────────────────

    def _build_exec_sql(self, ctx) -> ExecSqlStmt:

        raw_text = _exec_raw_text(ctx)

        return ExecSqlStmt(
            operation=_extract_exec_operation(
                raw_text,
                "SQL",
            ),
            operands=_normalise_exec_identifiers(
                raw_text
            ),
            raw_text=raw_text,
            loc=_loc(
                ctx,
                self._program_id,
                self._file_path,
            ),
        )


    def _build_exec_cics(self, ctx) -> ExecCicsStmt:

        raw_text = _exec_raw_text(ctx)

        return ExecCicsStmt(
            operation=_extract_exec_operation(
                raw_text,
                "CICS",
            ),
            operands=_normalise_exec_identifiers(
                raw_text
            ),
            raw_text=raw_text,
            loc=_loc(
                ctx,
                self._program_id,
                self._file_path,
            ),
        )


    def _build_exec_sql_ims(self, ctx) -> ExecSqlImsStmt:

        raw_text = _exec_raw_text(ctx)

        return ExecSqlImsStmt(
            operation=_extract_exec_operation(
                raw_text,
                "SQL_IMS",
            ),
            operands=_normalise_exec_identifiers(
                raw_text
            ),
            raw_text=raw_text,
            loc=_loc(
                ctx,
                self._program_id,
                self._file_path,
            ),
        )


    # ─── Control-flow statements ─────────────────────────────────────────────

    def _build_if(self, ctx) -> IfStmt:

        loc = _loc(
            ctx,
            self._program_id,
            self._file_path,
        )

        condition_text = ""

        try:

            condition = _safe(
                ctx,
                "condition",
            )

            if condition:
                condition_text = _text(condition)

        except Exception:
            pass

        then_statements = []
        else_statements = []

        try:

            if_then = _safe(
                ctx,
                "ifThen",
            )

            if if_then:

                statements = (
                    if_then.statement()
                    if hasattr(if_then, "statement")
                    else []
                )

                for statement_context in statements:

                    statement = self._build_stmt(
                        statement_context
                    )

                    if statement:
                        then_statements.append(
                            statement
                        )

            if_else = _safe(
                ctx,
                "ifElse",
            )

            if if_else:

                statements = (
                    if_else.statement()
                    if hasattr(if_else, "statement")
                    else []
                )

                for statement_context in statements:

                    statement = self._build_stmt(
                        statement_context
                    )

                    if statement:
                        else_statements.append(
                            statement
                        )

        except Exception:
            pass

        return IfStmt(
            condition_text=condition_text,
            then_stmts=then_statements,
            else_stmts=else_statements,
            loc=loc,
        )


    def _build_perform(self, ctx) -> PerformStmt | GenericStmt:

        loc = _loc(
            ctx,
            self._program_id,
            self._file_path,
        )

        try:

            perform_procedure = _safe(
                ctx,
                "performProcedureStatement",
            )

            if perform_procedure:

                procedure_name = (
                    perform_procedure.procedureName(0)
                    if hasattr(
                        perform_procedure,
                        "procedureName",
                    )
                    else None
                )

                return PerformStmt(
                    target=(
                        _name(procedure_name)
                        if procedure_name
                        else None
                    ),
                    is_inline=False,
                    loc=loc,
                )

            perform_inline = _safe(
                ctx,
                "performInlineStatement",
            )

            if perform_inline:

                statements = (
                    perform_inline.statement()
                    if hasattr(
                        perform_inline,
                        "statement",
                    )
                    else []
                )

                body = [
                    self._build_stmt(
                        statement_context
                    )
                    for statement_context in statements
                ]

                return PerformStmt(
                    target=None,
                    is_inline=True,
                    body_stmts=[
                        statement
                        for statement in body
                        if statement
                    ],
                    loc=loc,
                )

        except Exception:
            pass

        return GenericStmt(
            text=_text(ctx),
            loc=loc,
        )


# ─── Public API ───────────────────────────────────────────────────────────────

PARSE_DIAGNOSTICS: dict[str, dict] = {}   # file_path -> {"syntax_errors", "first_errors"}


def build_ast(
    source_text: str,
    file_path: str,
) -> CobolProgram:

    if not _ANTLR_AVAILABLE:

        raise ImportError(
            "ANTLR4 generated parser files not found.\n"
            "Run: ./scripts/generate_parser.sh"
        )

    source_text = prepare_for_grammar(source_text)

    collector = _ErrorCollector()

    lexer = Cobol85Lexer(InputStream(source_text))
    lexer.removeErrorListeners()
    lexer.addErrorListener(collector)

    parser = Cobol85Parser(CommonTokenStream(lexer))
    parser.removeErrorListeners()
    parser.addErrorListener(collector)

    tree = parser.startRule()

    program = _CobolASTVisitor(file_path).build(tree)

    PARSE_DIAGNOSTICS[file_path] = {
        "syntax_errors": len(collector.errors),
        "first_errors":  collector.errors[:5],
    }

    return program