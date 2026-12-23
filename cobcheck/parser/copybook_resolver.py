"""
cobcheck/parser/copybook_resolver.py
──────────────────────────────────────
Resolves COPY member names to absolute file paths using an ordered search-path list.

This mirrors how IBM COBOL compilers (and OpenCOBOL/GnuCOBOL) resolve COPY
statements: you give the compiler a list of directories to search, and the
first match wins.  This is the research-standard approach — reviewers familiar
with COBOL tooling will immediately recognise it.

Typical usage
─────────────
    resolver = CopybookResolver(search_paths=[
        "/project/copybooks",
        "/project/src",
        "/shared/copybooks",
    ])

    path = resolver.resolve("CVCUS01Y", from_program="COACTVWC")
    # → "/project/copybooks/CVCUS01Y.cpy"  (or .CPY / .cbl etc.)

    program_ast = resolver.load("CVCUS01Y", from_program="COACTVWC")
    # → CobolProgram  (parsed + cached)
"""

from __future__ import annotations

import os
import re
import logging
from dataclasses import replace as _replace
from pathlib import Path
from typing import Optional

from .ast_nodes  import CobolProgram, CopyStmt, SourceLocation
from .ast_builder import build_ast, normalize_fixed_format

logger = logging.getLogger(__name__)


# ─── COPY statement text-level preprocessing ──────────────────────────────────
#
# The Cobol85 grammar used here has no rule for a COPY statement — COPY is
# treated (correctly, per how real compilers work) as a library/preprocessor
# directive that must be resolved *before* syntax analysis, not during it.
# Leaving `COPY member.` in the token stream is therefore a hard parse error.
#
# So: scan for COPY statements as plain text, splice in the resolved
# copybook's raw source in place of the COPY line, and only THEN call
# build_ast on the expanded text. Field nodes from the copybook end up as
# ordinary DataItems in the consuming program (correctly sectioned, since
# the splice happens inside whatever SECTION context surrounded the COPY),
# so nothing downstream needs to treat them specially. We keep a record of
# where each splice landed so source locations can be corrected back to the
# real copybook file/line afterwards — reports should cite the copybook,
# not a synthetic expanded blob.
#
# Forms handled (all seen in CardDemo / GenApp):
#     COPY NAME.            COPY 'NAME'.          COPY "NAME".
#     COPY NAME OF LIB.     COPY NAME SUPPRESS.
#     COPY NAME             <- period on a later line
#         .
#     COPY NAME REPLACING ==(A)== BY ==X==  B BY Y  LEADING ==P== BY ==Q== .
#
# Every source line keeps its original number through *line_map*: the lines
# of the COPY statement are replaced by the copybook's lines (mapped to 0),
# and any code before COPY / after its period on the same line is kept on a
# line of its own, mapped to the line it came from.
#
# EXEC SQL INCLUDE member END-EXEC (DB2 programs declare their COMMAREA this
# way in GenApp) is expanded exactly like COPY member.
#
# Known limitations: nested COPY inside a copybook is not expanded (none in
# our corpora); a REPLACING operand is not matched across a line break of
# the copybook, so that line count stays fixed.

_COPY_WORD_RE = re.compile(r"(?<![A-Za-z0-9\-])COPY(?![A-Za-z0-9\-])", re.IGNORECASE)
_COPY_TOKEN_RE = re.compile(r"==.*?==|'[^']*'|\"[^\"]*\"|[^\s.]+(?:\.[^\s.]+)*", re.DOTALL)
_LITERAL_RE = re.compile(r"'[^']*'|\"[^\"]*\"")
_WORD_CHARS = "A-Za-z0-9\\-"
_MAX_COPY_STMT_LINES = 60


def _find_copy_statement(lines: list[str], masked: list[str], i: int, start: int = 0):
    """
    Look for a COPY statement starting on line *i* at or after column *start*.
    Returns (col, end_line, end_col, text) where end_col is the column of the
    terminating period on end_line and *text* runs from COPY up to (not
    including) that period; or None when there is no complete statement.
    """
    m = _COPY_WORD_RE.search(masked[i], start)
    if not m:
        return None
    col = m.start()
    quote: str | None = None
    in_pseudo = False
    parts: list[str] = []
    for j in range(i, min(len(lines), i + _MAX_COPY_STMT_LINES)):
        line = lines[j]
        k = col if j == i else 0
        seg_start = k
        while k < len(line):
            c = line[k]
            if quote:
                if c == quote:
                    quote = None
            elif in_pseudo:
                if line.startswith("==", k):
                    in_pseudo = False
                    k += 1
            elif c in ("'", '"'):
                quote = c
            elif line.startswith("==", k):
                in_pseudo = True
                k += 1
            elif line.startswith("*>", k):      # floating comment: rest of line
                parts.append(line[seg_start:k])
                seg_start = None
                break
            elif c == "." and (k + 1 == len(line) or line[k + 1].isspace()):
                parts.append(line[seg_start:k])
                return col, j, k, "\n".join(parts)
            k += 1
        if seg_start is not None:
            parts.append(line[seg_start:])
        quote = None                             # literals never span lines here
    return None


_EXEC_SQL_RE = re.compile(r"(?<![A-Za-z0-9\-])EXEC\s+SQL(?![A-Za-z0-9\-])", re.IGNORECASE)
_END_EXEC_RE = re.compile(r"(?<![A-Za-z0-9\-])END-EXEC(?![A-Za-z0-9\-])", re.IGNORECASE)
_SQL_INCLUDE_BODY_RE = re.compile(r"^\s*INCLUDE\s+('[^']+'|\"[^\"]+\"|[A-Za-z0-9][A-Za-z0-9\-]*)\s*$",
                                  re.IGNORECASE)


def _find_sql_include(lines: list[str], masked: list[str]):
    """
    EXEC SQL INCLUDE member END-EXEC starting on line 0 (may span lines) ->
    (col, end_line, end_col, "COPY member") with end_col on the period that
    follows END-EXEC if there is one, else on END-EXEC's last character.
    Other EXEC SQL blocks -> None (they are left for the grammar).
    """
    m = _EXEC_SQL_RE.search(masked[0])
    if not m:
        return None
    col = m.start()
    body_parts: list[str] = []
    for j in range(0, min(len(lines), _MAX_COPY_STMT_LINES)):
        start = m.end() if j == 0 else 0
        e = _END_EXEC_RE.search(masked[j], start)
        if e is None:
            body_parts.append(lines[j][start:])
            continue
        body_parts.append(lines[j][start:e.start()])
        inc = _SQL_INCLUDE_BODY_RE.match(" ".join(body_parts))
        if not inc:
            return None
        end_col = e.end() - 1
        rest = lines[j][e.end():]
        if rest.lstrip().startswith("."):
            end_col = e.end() + (len(rest) - len(rest.lstrip()))
        return col, j, end_col, "COPY " + inc.group(1)
    return None


def _parse_copy_text(text: str) -> "tuple[str, list[tuple[str, str, str]]] | None":
    """
    'COPY X OF LIB REPLACING ==a== BY ==b== ...' ->
        ("X", [(mode, operand1, operand2), ...])   mode in {"", "LEADING", "TRAILING"}
    Operands keep their delimiters (==...== or a bare word/literal).
    """
    toks = _COPY_TOKEN_RE.findall(text)
    if len(toks) < 2 or toks[0].upper() != "COPY":
        return None
    name = toks[1].strip("'\"").upper()
    if not re.fullmatch(r"[A-Z0-9][A-Z0-9\-]*", name):
        return None
    rest = toks[2:]
    if len(rest) >= 2 and rest[0].upper() in ("OF", "IN"):
        rest = rest[2:]
    if rest and rest[0].upper() == "SUPPRESS":
        rest = rest[1:]
    pairs: list[tuple[str, str, str]] = []
    if rest and rest[0].upper() == "REPLACING":
        rest = rest[1:]
        while rest:
            mode = ""
            if rest[0].upper() in ("LEADING", "TRAILING"):
                mode, rest = rest[0].upper(), rest[1:]
            if len(rest) < 3 or rest[1].upper() != "BY":
                return None
            pairs.append((mode, rest[0], rest[2]))
            rest = rest[3:]
    elif rest:
        return None
    return name, pairs


def _operand_text(op: str) -> str:
    if op.startswith("==") and op.endswith("==") and len(op) >= 4:
        op = op[2:-2]
    return " ".join(op.split())


def _apply_replacing(text: str, pairs: list[tuple[str, str, str]]) -> str:
    """
    Apply COPY ... REPLACING operands to copybook *text*, left to right with
    no re-replacement (first operand that matches wins), outside literals,
    line by line so the line count never changes.

    An operand matches as text, with whitespace inside it matching any run of
    blanks. Where an operand begins (ends) with a letter, digit or hyphen it
    must not be preceded (followed) by one, so  X  does not hit WS-X-FLAG,
    while the common  ==(TAG)==  idiom also hits inside FLG-(TAG)-OK.
    LEADING / TRAILING only anchor the start / the end.
    """
    if not pairs:
        return text
    alts, repls = [], []
    for mode, op1, op2 in pairs:
        src = _operand_text(op1)
        if not src:
            continue
        body = r"[ \t]+".join(re.escape(w) for w in src.split(" "))
        word = re.compile(f"[{_WORD_CHARS}]")
        lead = f"(?<![{_WORD_CHARS}])" if word.match(src[0]) and mode != "TRAILING" else ""
        trail = f"(?![{_WORD_CHARS}])" if word.match(src[-1]) and mode != "LEADING" else ""
        alts.append(f"({lead}{body}{trail})")
        repls.append(_operand_text(op2))
    if not alts:
        return text
    pattern = re.compile("|".join(alts), re.IGNORECASE)

    def sub_code(seg: str) -> str:
        return pattern.sub(lambda m: repls[m.lastindex - 1], seg)

    out = []
    for line in text.split("\n"):
        pieces, pos = [], 0
        for lit in _LITERAL_RE.finditer(line):
            pieces.append(sub_code(line[pos:lit.start()]))
            pieces.append(lit.group(0))
            pos = lit.end()
        pieces.append(sub_code(line[pos:]))
        out.append("".join(pieces))
    return "\n".join(out)


def _inline_copy_statements(
    source_text:  str,
    resolver:     "CopybookResolver",
    from_program: str,
    line_map:     "list[int] | None" = None,
) -> tuple[str, list[dict], list[str]]:
    """
    Replace every COPY statement in *source_text* with the resolved
    copybook's text (REPLACING applied).

    Returns (expanded_text, splices, members) where each splice is
    {"member", "path", "start_line", "num_lines", "orig_lines", "replacing"}
    -- start_line/num_lines are 1-indexed line ranges *in the returned
    expanded_text* -- and *members* lists resolved then unresolved members.

    If *line_map* is a list it is filled, index-aligned with the lines of
    expanded_text, with the ORIGINAL 1-indexed line number in *source_text*
    for lines that belong to the program itself, and 0 for lines that were
    spliced in from a copybook (or are placeholders for one).
    """
    from .grammar_prep import _mask_literals

    out_lines: list[str] = []
    splices:   list[dict] = []
    resolved_members: list[str] = []
    unresolved_members: list[str] = []

    def emit(text: str, own_no: int) -> None:
        out_lines.append(text)
        if line_map is not None:
            line_map.append(own_no)

    lines  = normalize_fixed_format(source_text).split("\n")
    masked = [_mask_literals(ln) for ln in lines]

    i = 0
    carry: str | None = None     # rest of a line after a COPY that ended on it
    while i < len(lines):
        line = lines[i] if carry is None else carry
        if carry is not None:
            # re-mask the carried remainder (same columns as the tail of line i)
            masked_line = masked[i][len(lines[i]) - len(carry):]
        else:
            masked_line = masked[i]
        if not (_COPY_WORD_RE.search(masked_line) or _EXEC_SQL_RE.search(masked_line)):
            emit(line, i + 1)
            i, carry = i + 1, None
            continue
        sub_lines, sub_masked = [line] + lines[i + 1:], [masked_line] + masked[i + 1:]
        found = _find_copy_statement(sub_lines, sub_masked, 0)
        include = _find_sql_include(sub_lines, sub_masked)
        if include is not None and (found is None or include[0] < found[0]):
            found = include
        if found is None:
            emit(line, i + 1)
            i, carry = i + 1, None
            continue

        col, end_rel, end_col, stmt = found
        end_i = i + end_rel
        parsed = _parse_copy_text(stmt)
        if parsed is None:
            logger.warning("%s line %d: COPY statement not understood, left as is: %r",
                           from_program, i + 1, " ".join(stmt.split())[:120])
            emit(line, i + 1)
            i, carry = i + 1, None
            continue
        member, pairs = parsed

        if line[:col].strip():
            emit(line[:col], i + 1)

        path = resolver.resolve(member, from_program)
        cb_text = None
        if path is not None:
            try:
                cb_text = normalize_fixed_format(Path(path).read_text(encoding="latin-1"))
            except Exception as exc:
                logger.error("Failed to read copybook %s: %s", path, exc)
        if cb_text is None:
            unresolved_members.append(member)
            kind = "UNRESOLVED" if path is None else "UNREADABLE"
            emit(f"      *> COBCHECK: {kind} COPY {member}", 0)
        else:
            cb_text = _apply_replacing(cb_text, pairs)
            cb_lines = cb_text.split("\n")
            start_line = len(out_lines) + 1
            for ln in cb_lines:
                emit(ln, 0)
            splices.append({
                "member":     member,
                "path":       path,
                "start_line": start_line,
                "num_lines":  len(cb_lines),
                "orig_lines": list(range(1, len(cb_lines) + 1)),
                "replacing":  [(m, _operand_text(a), _operand_text(b)) for m, a, b in pairs],
            })
            resolved_members.append(member)

        # Code after the period on the statement's last line is processed
        # again (it may hold another COPY); a blank remainder is dropped.
        tail = sub_lines[end_rel][end_col + 1:]
        if tail.strip():
            i, carry = end_i, tail
        else:
            i, carry = end_i + 1, None

    return "\n".join(out_lines), splices, resolved_members + unresolved_members


def load_program_resolved(file_path: str, resolver: "CopybookResolver") -> CobolProgram:
    """
    Parse *file_path*, inlining COPY statements first (see module docstring
    above) so the grammar only ever sees plain data-item declarations.

    Fields pulled in from a copybook are tagged `.copybook = <member>` and
    have their `.loc` corrected to point at the real copybook file and the
    original line within it, so violation reports still cite true source
    locations instead of the synthetic expanded text.
    """
    from_program = Path(file_path).stem.upper()
    raw_text = Path(file_path).read_text(encoding="latin-1")

    own_line_map: list[int] = []
    expanded_text, splices, members = _inline_copy_statements(
        raw_text, resolver, from_program, line_map=own_line_map,
    )

    program = build_ast(expanded_text, file_path)

    def _own_original_line(expanded_line: int) -> int:
        """Original line in the program file for an expanded-text line (0 = not the program's own)."""
        idx = expanded_line - 1
        if 0 <= idx < len(own_line_map):
            return own_line_map[idx]
        return 0

    def _patch_location(item) -> None:
        if item.loc is None:
            return
        for sp in splices:
            lo, hi = sp["start_line"], sp["start_line"] + sp["num_lines"]
            if lo <= item.loc.line < hi:
                original_line = sp["orig_lines"][item.loc.line - lo]
                item.loc = _replace(item.loc, file=sp["path"], line=original_line)
                item.copybook = sp["member"]
                return
        # Not inside a copybook splice: the item belongs to the program itself.
        # Its line is currently a line of the EXPANDED text, so map it back to
        # the line in the real source file.
        original = _own_original_line(item.loc.line)
        if original:
            item.loc = _replace(item.loc, line=original)

    def _patch_statement(stmt) -> None:
        _patch_location(stmt)
        for attr in ("then_stmts", "else_stmts", "body_stmts"):
            for child in (getattr(stmt, attr, None) or []):
                _patch_statement(child)

    def _patch_paragraph(paragraph) -> None:
        _patch_location(paragraph)
        for stmt in paragraph.statements:
            _patch_statement(stmt)

    for item in program.data_items:
        _patch_location(item)

    for paragraph in program.paragraphs:
        _patch_paragraph(paragraph)

    for section in program.sections:
        _patch_location(section)
        for paragraph in section.paragraphs:
            _patch_paragraph(paragraph)

    if members:
        program.copy_stmts = [
            CopyStmt(
                member=m,
                loc=SourceLocation(program=program.program_id, file=file_path, line=0),
            )
            for m in members
        ]

    return program


# ─── Known file extensions (tried in order) ───────────────────────────────────

# .dcl: DB2 DCLGEN members (CardDemo app/*/dcl/), pulled in by EXEC SQL INCLUDE.
_EXTENSIONS = [".cpy", ".CPY", ".cbl", ".CBL", ".cob", ".COB", ".copy", ".COPY", ".dcl", ".DCL"]


class CopybookResolver:
    """
    Resolve COPY member names to filesystem paths and parse them into ASTs.

    Parameters
    ----------
    search_paths : list[str | Path]
        Directories searched in order, left to right (like a compiler's COPYPATH).
        Relative paths are resolved relative to the current working directory
        at construction time.

    Attributes
    ----------
    _cache : dict[str, CobolProgram | None]
        Memoises parse results keyed by absolute file path.
        ``None`` means we tried and failed (avoids repeated I/O).
    """

    def __init__(self, search_paths: list[str | Path]):
        self._search_paths: list[Path] = [
            Path(p).resolve() for p in search_paths
        ]
        self._cache: dict[str, CobolProgram | None] = {}
        # member name → resolved path (for diagnostics / reporting)
        self._resolution_map: dict[str, str] = {}

    # ─── Public interface ─────────────────────────────────────────────────────

    def resolve(self, member: str, from_program: str = "") -> Optional[str]:
        """
        Return the absolute path for *member*, or None if not found.

        The member name is normalised (stripped, upper-cased) before
        directory scanning so case differences between COPY statements
        and filesystem filenames are handled gracefully.
        """
        member_upper = member.strip().upper()

        # Fast path: already resolved
        if member_upper in self._resolution_map:
            return self._resolution_map[member_upper]

        for directory in self._search_paths:
            for ext in _EXTENSIONS:
                candidate = directory / (member_upper + ext)
                if candidate.is_file():
                    resolved = str(candidate)
                    self._resolution_map[member_upper] = resolved
                    logger.debug(
                        "Resolved COPY %s → %s (for program %s)",
                        member_upper, resolved, from_program,
                    )
                    return resolved
                # Also try lower-case member name (Linux FS)
                candidate_lower = directory / (member.lower() + ext)
                if candidate_lower.is_file():
                    resolved = str(candidate_lower)
                    self._resolution_map[member_upper] = resolved
                    return resolved

        logger.warning(
            "Could not resolve COPY %s (referenced in %s). "
            "Searched: %s",
            member_upper,
            from_program,
            [str(p) for p in self._search_paths],
        )
        self._resolution_map[member_upper] = None  # type: ignore[assignment]
        return None

    def load(self, member: str, from_program: str = "") -> Optional[CobolProgram]:
        """
        Resolve *member* and return its parsed CobolProgram, or None.

        Results are memoised — each copybook is parsed at most once regardless
        of how many programs COPY it.
        """
        path = self.resolve(member, from_program)
        if path is None:
            return None

        if path in self._cache:
            return self._cache[path]

        try:
            source = normalize_fixed_format(Path(path).read_text(encoding="latin-1"))
            program = build_ast(source, path)
            self._cache[path] = program
            logger.debug("Parsed copybook %s (%d data items)",
                         path, len(program.data_items))
            return program
        except Exception as exc:
            logger.error("Failed to parse copybook %s: %s", path, exc)
            self._cache[path] = None
            return None

    def all_resolved(self) -> dict[str, Optional[str]]:
        """Return the full member → path mapping (useful for diagnostics)."""
        return dict(self._resolution_map)

    def add_search_path(self, path: str | Path) -> None:
        """Append a search path at runtime (useful in tests)."""
        self._search_paths.append(Path(path).resolve())


# ─── Convenience loader ───────────────────────────────────────────────────────

def load_program(file_path: str) -> CobolProgram:
    """Parse a single .cbl file and return its AST (no copybook resolution)."""
    source = normalize_fixed_format(Path(file_path).read_text(encoding="latin-1"))
    return build_ast(source, file_path)