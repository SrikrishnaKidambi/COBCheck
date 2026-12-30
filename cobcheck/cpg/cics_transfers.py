"""
cobcheck/cpg/cics_transfers.py
──────────────────────────────
Helpers for the cross-program data transfers that CICS programs make
(task 0.7):

    EXEC CICS LINK   PROGRAM(p) COMMAREA(x)     caller x <-> callee DFHCOMMAREA
    EXEC CICS XCTL   PROGRAM(p) COMMAREA(x)     caller x  -> callee DFHCOMMAREA
    EXEC CICS RETURN TRANSID(t) COMMAREA(x)     x -> DFHCOMMAREA of t's program
    EXEC CICS WRITEQ TS|TD QUEUE(q) FROM(x)     joined to READQ ... QUEUE(q) INTO(y)
    EXEC CICS WRITE|REWRITE FILE(f) FROM(x)     joined to READ FILE(f) INTO(y)

Targets (program, transaction, queue, file) are resolved without guessing:

    literal     PROGRAM('LGSTSQ')
    constant    PROGRAM(LGACVS01)  with  77 LGACVS01 PIC X(8) VALUE 'LGACVS01'
                and no statement in the program that writes LGACVS01
    may         PROGRAM(CDEMO-TO-PROGRAM) where every write in the program is
                a MOVE of a literal (or of a constant): all those literals
    partial     as "may", but some writes are not literals (e.g. MOVE
                CDEMO-FROM-PROGRAM TO CDEMO-TO-PROGRAM): only the literal
                targets are linked, the rest are unknowable statically

A target with no literal value at all is skipped and counted.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

from ..parser.ast_nodes import (
    CobolProgram,
    ComputeStmt,
    DataSection,
    ExecCicsStmt,
    ExecSqlStmt,
    GenericStmt,
    IfStmt,
    MoveStmt,
    PerformStmt,
    ReadStmt,
)

_SEGMENT_RE = re.compile(r"EXEC\s+CICS\s+(.*?)(?:END-EXEC|$)", re.IGNORECASE | re.DOTALL)
# OPTION(arg), arg may hold one level of parentheses: PROGRAM(TBL-PGM(WS-IX))
_OPTION_RE = re.compile(r"\b([A-Z][A-Z0-9\-]*)\s*\(\s*((?:[^()]|\([^()]*\))*?)\s*\)", re.IGNORECASE)
_WORD_RE = re.compile(r"[A-Z0-9][A-Z0-9\-]*", re.IGNORECASE)
_SQL_INTO_RE = re.compile(r"\bINTO\b(.*?)(?:\bFROM\b|\bWHERE\b|$)", re.IGNORECASE | re.DOTALL)
_HOST_VAR_RE = re.compile(r":\s*([A-Z0-9][A-Z0-9\-]*)", re.IGNORECASE)
_GENERIC_WRITE_RE = re.compile(r"\b(INTO|ACCEPT|INITIALIZE|SET|UNSTRING|STRING)\b", re.IGNORECASE)
_CSD_DEFINE_RE = re.compile(r"\bDEFINE\s+TRANSACTION\s*\(\s*([A-Z0-9@#$]+)\s*\)(.*?)(?=\bDEFINE\b|\Z)",
                            re.IGNORECASE | re.DOTALL)
_CSD_PROGRAM_RE = re.compile(r"\bPROGRAM\s*\(\s*([A-Z0-9@#$]+)\s*\)", re.IGNORECASE)


@dataclass
class CicsCommand:
    verb: str                      # LINK, XCTL, RETURN, WRITEQ, READQ, WRITE, REWRITE, READ, ...
    qualifier: str                 # TS / TD for queue commands, else ""
    options: dict[str, str]        # first occurrence of each OPTION(arg), upper-cased keys


def cics_commands(raw_text: str) -> list[CicsCommand]:
    """
    Split the raw text of one ExecCicsStmt into commands. The parser
    sometimes merges consecutive blocks ("... END-EXEC EXEC CICS RETURN
    ..."), so every EXEC CICS segment is returned separately.
    """
    out: list[CicsCommand] = []
    for m in _SEGMENT_RE.finditer(raw_text or ""):
        body = " ".join(m.group(1).split())
        words = body.split()
        if not words:
            continue
        verb = words[0].upper()
        qualifier = ""
        if verb in ("WRITEQ", "READQ", "DELETEQ"):
            qualifier = words[1].upper() if len(words) > 1 and words[1].upper() in ("TS", "TD") else "TS"
        options: dict[str, str] = {}
        for om in _OPTION_RE.finditer(body):
            options.setdefault(om.group(1).upper(), om.group(2).strip())
        out.append(CicsCommand(verb, qualifier, options))
    return out


def base_name(operand: str) -> str:
    """'WS-X OF WS-GRP' -> 'WS-X';  "X(1:4)" -> 'X'.  Upper-cased."""
    m = _WORD_RE.search(operand or "")
    return m.group(0).upper() if m else ""


def literal_value(token: str) -> Optional[str]:
    t = (token or "").strip()
    if len(t) >= 2 and t[0] in "'\"" and t[-1] == t[0]:
        return t[1:-1].replace(t[0] * 2, t[0]).strip()
    return None


def _walk(statements: Iterable):
    for stmt in statements:
        yield stmt
        if isinstance(stmt, IfStmt):
            yield from _walk(stmt.then_stmts)
            yield from _walk(stmt.else_stmts)
        elif isinstance(stmt, PerformStmt):
            yield from _walk(stmt.body_stmts)


def all_statements(program: CobolProgram):
    for paragraph in program.paragraphs:
        yield from _walk(paragraph.statements)
    for section in program.sections:
        for paragraph in section.paragraphs:
            yield from _walk(paragraph.statements)


class ValueResolver:
    """Which literal values can an identifier hold, per the rules in the module docstring."""

    def __init__(self, program: CobolProgram):
        self.items = {}
        for item in program.data_items:
            self.items.setdefault(item.name.upper(), item)
        # name -> list of sources; None = a write whose value is not a literal
        self.writes: dict[str, list[Optional[str]]] = defaultdict(list)
        for stmt in all_statements(program):
            if isinstance(stmt, MoveStmt):
                for dest in stmt.destinations:
                    self.writes[base_name(dest)].append(stmt.source)
            elif isinstance(stmt, ComputeStmt):
                self.writes[base_name(stmt.destination)].append(None)
            elif isinstance(stmt, ReadStmt) and stmt.into_field:
                self.writes[base_name(stmt.into_field)].append(None)
            elif isinstance(stmt, GenericStmt):
                if _GENERIC_WRITE_RE.search(stmt.text or ""):
                    for w in _WORD_RE.findall(stmt.text or ""):
                        if w.upper() in self.items:
                            self.writes[w.upper()].append(None)
            elif isinstance(stmt, ExecCicsStmt):
                for cmd in cics_commands(stmt.raw_text):
                    for opt in ("INTO", "SET", "RESP", "RESP2"):
                        if opt in cmd.options:
                            self.writes[base_name(cmd.options[opt])].append(None)
            elif isinstance(stmt, ExecSqlStmt):
                for into in _SQL_INTO_RE.findall(stmt.raw_text or ""):
                    for hv in _HOST_VAR_RE.findall(into):
                        self.writes[hv.upper()].append(None)

    def resolve(self, token: str, _depth: int = 0) -> tuple[set[str], str]:
        """(values, kind) with kind in literal/constant/may/partial; ({}, 'dynamic') if none."""
        lit = literal_value(token)
        if lit is not None:
            return ({lit}, "literal") if lit else (set(), "dynamic")
        name = base_name(token)
        item = self.items.get(name)
        values: set[str] = set()
        unknown = item is not None and item.section == DataSection.LINKAGE
        if item is not None and item.value:
            values.add(item.value.strip())
        writes = self.writes.get(name, [])
        for src in writes:
            if src is None:
                unknown = True
                continue
            lv = literal_value(src)
            if lv is not None:
                if lv:
                    values.add(lv)
                continue
            if _depth < 2 and base_name(src) != name:
                sub_vals, sub_kind = self.resolve(src, _depth + 1)
                values |= sub_vals
                if sub_kind in ("partial", "dynamic"):
                    unknown = True
            else:
                unknown = True
        if not values:
            return set(), "dynamic"
        if unknown:
            return values, "partial"
        return values, ("constant" if not writes else "may")


def load_transaction_map(src_dirs: list[str]) -> dict[str, str]:
    """
    TRANSACTION -> PROGRAM from CICS resource definitions (DFHCSDUP
    DEFINE TRANSACTION(...) ... PROGRAM(...)) in *.csd / *.jcl files
    under *src_dirs*. The first definition of a transaction wins.
    """
    mapping: dict[str, str] = {}
    files: list[Path] = []
    for d in src_dirs:
        root = Path(d)
        if root.is_dir():
            files.extend(p for p in root.rglob("*")
                         if p.is_file() and p.suffix.lower() in (".csd", ".jcl"))
    for path in sorted(set(files), key=lambda p: str(p).lower()):
        try:
            text = path.read_text(encoding="latin-1")
        except OSError:
            continue
        for m in _CSD_DEFINE_RE.finditer(text):
            pm = _CSD_PROGRAM_RE.search(m.group(2))
            if pm:
                mapping.setdefault(m.group(1).upper(), pm.group(1).upper())
    return mapping
