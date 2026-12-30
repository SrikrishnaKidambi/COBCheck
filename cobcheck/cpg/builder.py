"""
cobcheck/cpg/builder.py
────────────────────────
Builds a cross-program Code Property Graph from COBOL ASTs.

The builder performs:

1. Node creation
2. CFG construction
3. PDG construction
4. Sink classification
5. Cross-program CALL relationships
6. Shared copybook relationships
7. Shared-file relationships

Sink categories:

    LOGGING
    FILE_STORAGE
    NETWORK_TRANSFER
    MESSAGING
    DATABASE
    CONTENT_OR_SERVICE
"""

from __future__ import annotations

import logging
import re

from collections import defaultdict
from typing import Optional

from ..parser.ast_nodes import (
    CobolProgram,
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
    IfStmt,
    PerformStmt,
    GenericStmt,
)

from ..parser.copybook_resolver import CopybookResolver

from .graph_model import CPG, NodeKind, EdgeKind, SinkKind
from .exporter import export_cpg
from .cics_transfers import ValueResolver, all_statements, base_name, cics_commands

logger = logging.getLogger(__name__)


# ─── Classification constants ─────────────────────────────────────────────────

_LOG_TOKENS = {
    "LOG",
    "AUDIT",
    "TRACE",
    "JOURNAL",
    "JRNL",
    "REPORT",
    "RPT",
}

_PRINT_TOKENS = {
    "PRINT",
    "SYSPRINT",
    "SYSOUT",
    "LIST",
    "LISTING",
}

_EXTERNAL_CALL_TOKENS = {
    "API",
    "SOCKET",
    "HTTP",
    "HTTPS",
    "REST",
    "SERVICE",
    "WEBSERVICE",
    "WEBSVC",
    "TRANSFER",
    "XFER",
    "EXPORT",
}

_MESSAGING_CALL_TOKENS = {
    "MQ",
    "QUEUE",
    "MESSAGE",
    "KAFKA",
}

_SANITISER_TOKENS = {
    "ENCRYPT",
    "ENCR",
    "MASK",
    "HASH",
    "REDACT",
    "SCRAMBLE",
    "CIPHER",
    "AES",
    "SHA",
    "HMAC",
}

_CONSENT_TOKENS = {
    "CONSENT",
    "PERMISSION",
    "PERMIT",
    "AUTHORI",
    "AUTHORIZ",
    "GDPR",
}

_RETENTION_TOKENS = {
    "RETENTION",
    "RETAIN",
    "EXPIR",
    "PURGE",
    "TTL",
    "ARCHIVE-UNTIL",
    "ARCHIVE-DATE",
    "DELETE-AFTER",
    "DELETE-DATE",
    "PURGE-DATE",
}


# SQL operations that persist or modify data.

_SQL_DATABASE_SINKS = {
    "INSERT",
    "UPDATE",
    "DELETE",
    "MERGE",
}

# SQL operations that introduce data into COBOL.

_SQL_DATABASE_SOURCES = {
    "SELECT",
    "FETCH",
}


# IMS persistent operations.

_IMS_DATABASE_SINKS = {
    "ISRT",
    "REPL",
    "DLET",
}

_IMS_DATABASE_SOURCES = {
    "GU",
    "GN",
    "GHU",
    "GHN",
    "GNP",
}


# CICS operations.

_CICS_NETWORK_SINKS = {
    "SEND",
}

_CICS_MESSAGE_SINKS = {
    "WRITEQ",
    "PUT",
}

_CICS_MESSAGE_SOURCES = {
    "READQ",
    "RECEIVE",
    "GET",
}

_CICS_CALL_OPERATIONS = {
    "LINK",
    "XCTL",
}


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _normalise_identifier(
    value: Optional[str],
) -> str:
    if not value:
        return ""

    return re.sub(
        r"[^A-Z0-9]",
        "",
        value.upper(),
    )


def _looks_like_literal(
    value: Optional[str],
) -> bool:
    if not value:
        return True

    value = value.strip()

    if not value:
        return True

    if (
        value.startswith("'")
        and value.endswith("'")
    ):
        return True

    if (
        value.startswith('"')
        and value.endswith('"')
    ):
        return True

    return bool(
        re.fullmatch(
            r"[+-]?\d+(\.\d+)?",
            value,
        )
    )


def _classify_write_sink(
    record_name: str,
    file_name: Optional[str],
) -> SinkKind:
    """
    COBOL WRITE deterministically represents output to persistent storage.

    Naming is used to refine the output into LOGGING when the destination
    clearly represents a log, audit or report target, or into
    NETWORK_TRANSFER when the name suggests the data leaves the
    organisation (export/transfer feeds) rather than staying in ordinary
    at-rest storage — this distinction matters because GDPR Art. 44-49
    (cross-border transfer) only engages for the latter.
    """

    candidate = " ".join(
        value
        for value in (
            record_name,
            file_name,
        )
        if value
    ).upper()

    if any(
        token in candidate
        for token in _LOG_TOKENS
    ):
        return SinkKind.LOGGING

    if any(
        token in candidate
        for token in _EXTERNAL_CALL_TOKENS
    ):
        return SinkKind.NETWORK_TRANSFER

    return SinkKind.FILE_STORAGE


def _classify_writeq_sink(
    raw_text: str,
) -> SinkKind:
    """
    CICS WRITEQ by queue type (defect 23a).

    TS (temporary storage, the default when neither TS nor TD is given) is a
    record store: items stay, in main or auxiliary storage, until a program
    deletes them, and any task can READQ them later by name. It is storage
    at rest, not a message hand-off.

    TD (transient data) is the CICS facility for logs, print and
    extrapartition output (CSMT, CSSL, ...): an output channel, like DISPLAY.
    """

    words = set(
        re.findall(r"[A-Z]+", raw_text.upper())
    )

    if "TD" in words:
        return SinkKind.LOGGING

    return SinkKind.FILE_STORAGE


_ENDPOINT_RE = re.compile(r"\b(?:https?|s?ftp)://", re.IGNORECASE)


def _classify_display_sink(
    upon: Optional[str],
) -> SinkKind:
    """
    DISPLAY is an observable disclosure point.

    DISPLAY is therefore treated as LOGGING/output disclosure.
    """

    return SinkKind.LOGGING


def _classify_call_target_as_sink(
    target: str,
) -> Optional[SinkKind]:
    """
    Conservative classification for unresolved CALL targets.

    Internal CALL targets are not sinks.

    Only strongly suggestive unresolved targets are treated as external
    interfaces.
    """

    upper = target.upper()

    if any(
        token in upper
        for token in _MESSAGING_CALL_TOKENS
    ):
        return SinkKind.MESSAGING

    if any(
        token in upper
        for token in _EXTERNAL_CALL_TOKENS
    ):
        return SinkKind.CONTENT_OR_SERVICE

    return None


def _is_sanitiser_text(
    value: str,
) -> bool:
    upper = value.upper()

    return any(
        token in upper
        for token in _SANITISER_TOKENS
    )


def _same_layout(a: list, b: list) -> bool:
    """True when two record bodies have the same shape: the same number of
    items with the same level numbers and the same PIC strings, in order.
    Only then is pairing by position exact (CALL ... USING overlays)."""
    if not a or len(a) != len(b):
        return False
    norm = lambda p: re.sub(r"\s+", "", (p or "").upper())  # noqa: E731
    return all(x.level == y.level and norm(x.picture) == norm(y.picture)
               for x, y in zip(a, b))


def _is_guard_text(
    value: str,
) -> bool:
    upper = value.upper()

    return any(
        token in upper
        for token in _CONSENT_TOKENS
    )


def _is_retention_text(
    value: str,
) -> bool:
    upper = value.upper()

    return any(
        token in upper
        for token in _RETENTION_TOKENS
    )


# ─── CPG Builder ──────────────────────────────────────────────────────────────
class CPGBuilder:

    def __init__(
        self,
        resolver: Optional[CopybookResolver] = None,
        export_dir: Optional[str] = None,
        transaction_map: Optional[dict[str, str]] = None,
    ):
        self._resolver = resolver
        self._export_dir = export_dir
        # CICS TRANSACTION -> PROGRAM (from CSD definitions), used to follow
        # EXEC CICS RETURN TRANSID(t) COMMAREA(x). Empty: those are skipped.
        self._transaction_map = {k.upper(): v.upper() for k, v in (transaction_map or {}).items()}
        self.transfer_stats: dict[str, int] = {}
        self._moves_cache: dict[str, list] = {}

        self._cpg = CPG()

        self._entry_nodes: dict[str, int] = {}
        self._exit_nodes: dict[str, int] = {}

        self._field_nodes: dict[
            tuple[str, str],
            int,
        ] = {}

        self._normalised_field_nodes: dict[
            tuple[str, str],
            int,
        ] = {}

        self._stmt_nodes: dict[
            tuple[str, int],
            int,
        ] = {}

        self._write_nodes: list[int] = []
        self._read_nodes: list[int] = []

    # ─── Public API ───────────────────────────────────────────────────────────

    def build(self, programs: list[CobolProgram]) -> CPG:
        """
        Build and return the complete cross-program CPG.

        When ``export_dir`` was supplied to the constructor, the completed
        CPG is automatically exported for inspection.
        """

        logger.info(
            "CPG builder: pass 1 - creating nodes for %d programs",
            len(programs),
        )

        for program in programs:
            self._pass1_nodes(program)

        logger.info("CPG builder: pass 2 - creating intra-program edges")

        for program in programs:
            self._pass2_edges(program)

        logger.info("CPG builder: pass 3 - creating cross-program edges")

        self._pass3_cross_program(programs)

        logger.info(
            "CPG construction complete: %s",
            self._cpg,
        )

        # ------------------------------------------------------------------
        # Optional debugging/export artefacts.
        #
        # This happens only after ALL CPG construction passes have completed.
        # Therefore the exported graph represents the actual CPG returned
        # by this builder.
        # ------------------------------------------------------------------

        if self._export_dir:
            try:
                exported = export_cpg(
                    self._cpg,
                    self._export_dir,
                )

                logger.info(
                    "CPG JSON exported: %s",
                    exported["json"],
                )

                logger.info(
                    "CPG interactive viewer exported: %s",
                    exported["html"],
                )

            except Exception:
                # Never allow a debugging/visualisation failure to break
                # the actual CPG analysis pipeline.
                logger.exception(
                    "CPG export failed; continuing with the built CPG"
                )

        return self._cpg

    # ─── Pass 1: nodes ────────────────────────────────────────────────────────

    def _pass1_nodes(
        self,
        program: CobolProgram,
    ) -> None:

        entry_nid = self._cpg.add_node(
            kind=NodeKind.ENTRY,
            program=program.program_id,
            file=program.file_path,
            line=1,
            label=program.program_id,
        )

        exit_nid = self._cpg.add_node(
            kind=NodeKind.EXIT,
            program=program.program_id,
            file=program.file_path,
            line=0,
            label=f"{program.program_id}:EXIT",
        )

        self._entry_nodes[
            program.program_id
        ] = entry_nid

        self._exit_nodes[
            program.program_id
        ] = exit_nid

        for item in program.data_items:
            self._make_data_item_node(
                item,
                program.program_id,
            )

        self._add_group_containment_edges(program)

        for stmt in self._iter_top_level_statements(
            program
        ):
            self._make_stmt_node(
                stmt,
                program.program_id,
                program.file_path,
            )

    def _group_child_items(
        self,
        items: list,
        group_item,
    ) -> list:
        """
        Return every item declared under *group_item* in a flat,
        declaration-ordered DataItem list — same level-number
        reconstruction used by _add_group_containment_edges, exposed here
        so CALL-parameter handling can pair up a group parameter's
        children with the callee's LINKAGE group's children by name.
        """
        children = []
        started = False

        for item in items:

            if item is group_item:
                started = True
                continue

            if not started:
                continue

            if item.level in (66, 77, 88):
                continue

            if item.level <= group_item.level:
                break

            children.append(item)

        return children

    def _add_group_containment_edges(
        self,
        program: CobolProgram,
    ) -> None:
        """
        Connect each elementary field to its immediately enclosing group
        item with a CONTAINS edge, and mark group-level nodes `is_group`.

        program.data_items is a flat, declaration-ordered list (DataItem
        carries no parent/child links), so group membership is
        reconstructed from level numbers: an item is nested inside the
        most recent preceding item with a strictly lower level number.
        Levels 66/77/88 (RENAMES/independent items/condition names)
        don't participate in this hierarchy.
        """

        stack: list[DataItem] = []

        for item in program.data_items:

            if item.level in (66, 77, 88):
                continue

            while stack and stack[-1].level >= item.level:
                stack.pop()

            child_nid = self._field_nodes.get(
                (program.program_id, item.name)
            )

            if stack and child_nid is not None:

                parent_item = stack[-1]

                parent_nid = self._field_nodes.get(
                    (program.program_id, parent_item.name)
                )

                if parent_nid is not None:

                    self._cpg.add_edge(
                        child_nid,
                        parent_nid,
                        kind=EdgeKind.CONTAINS,
                    )

                    self._cpg.G.nodes[parent_nid]["is_group"] = True

            stack.append(item)

    def _make_data_item_node(
        self,
        item: DataItem,
        program_id: str,
    ) -> int:

        nid = self._cpg.add_node(
            kind=NodeKind.DATA_ITEM,
            stmt=item,
            program=program_id,
            file=(
                item.loc.file
                if item.loc
                else ""
            ),
            line=(
                item.loc.line
                if item.loc
                else 0
            ),
            field_name=item.name,
            section=item.section.name,
            picture=item.picture or "",
            copybook=item.copybook or "",
            redefines=item.redefines or "",
            is_sanitiser=_is_sanitiser_text(
                item.name
            ),
            is_retention_marker=_is_retention_text(
                item.name
            ),
        )

        self._field_nodes[
            (program_id, item.name)
        ] = nid

        normalised = _normalise_identifier(
            item.name
        )

        if normalised:
            self._normalised_field_nodes[
                (program_id, normalised)
            ] = nid

        return nid

    def _passes_endpoint(
        self,
        program_id: str,
        params: list[str],
    ) -> bool:
        for param in params or []:
            name = re.sub(r"^BY\s+(?:REFERENCE|CONTENT|VALUE)\s+", "",
                          str(param).strip().upper())
            name = name.split("(")[0].split()[0] if name else ""
            nid = self._field_nodes.get((program_id, name))
            if nid is None:
                continue
            value = getattr(self._cpg.get(nid).get("stmt"), "value", None) or ""
            if _ENDPOINT_RE.search(str(value)):
                return True
        return False

    # ─── Statement nodes ──────────────────────────────────────────────────────

    def _make_stmt_node(
        self,
        stmt,
        program_id: str,
        file_path: str,
    ) -> Optional[int]:

        key = (
            program_id,
            id(stmt),
        )

        if key in self._stmt_nodes:
            return self._stmt_nodes[key]

        loc = getattr(stmt, "loc", None)

        line = (
            loc.line
            if loc
            else 0
        )

        nid: Optional[int] = None

        # MOVE

        if isinstance(stmt, MoveStmt):

            nid = self._cpg.add_node(
                kind=NodeKind.MOVE,
                stmt=stmt,
                program=program_id,
                file=file_path,
                line=line,
            )

        # COMPUTE

        elif isinstance(stmt, ComputeStmt):

            nid = self._cpg.add_node(
                kind=NodeKind.COMPUTE,
                stmt=stmt,
                program=program_id,
                file=file_path,
                line=line,
            )

        # CALL

        elif isinstance(stmt, CallStmt):

            sink_kind = None

            if stmt.target_is_literal:
                sink_kind = (
                    _classify_call_target_as_sink(
                        stmt.target
                    )
                )

            # A CALL that is handed a network endpoint (an argument whose
            # VALUE is an http/https/ftp/sftp URL) sends its other arguments
            # to that endpoint, whatever the callee is called.
            if sink_kind is None and self._passes_endpoint(
                program_id, stmt.using_params
            ):
                sink_kind = SinkKind.NETWORK_TRANSFER

            nid = self._cpg.add_node(
                kind=NodeKind.CALL,
                stmt=stmt,
                program=program_id,
                file=file_path,
                line=line,
                is_sink=sink_kind is not None,
                sink_kind=sink_kind,
                call_target=stmt.target,
            )

        # WRITE -> FILE_STORAGE or LOGGING

        elif isinstance(stmt, WriteStmt):

            sink_kind = _classify_write_sink(
                stmt.record_name,
                stmt.file_name,
            )

            nid = self._cpg.add_node(
                kind=NodeKind.WRITE,
                stmt=stmt,
                program=program_id,
                file=file_path,
                line=line,
                is_sink=True,
                sink_kind=sink_kind,
                record_name=stmt.record_name,
                file_name=stmt.file_name or "",
            )

            self._write_nodes.append(nid)

        # READ

        elif isinstance(stmt, ReadStmt):

            nid = self._cpg.add_node(
                kind=NodeKind.READ,
                stmt=stmt,
                program=program_id,
                file=file_path,
                line=line,
                is_source=True,
                source_kind="FILE",
                file_name=stmt.file_name,
                into_field=stmt.into_field or "",
            )

            self._read_nodes.append(nid)

        # DISPLAY -> LOGGING

        elif isinstance(stmt, DisplayStmt):

            nid = self._cpg.add_node(
                kind=NodeKind.DISPLAY,
                stmt=stmt,
                program=program_id,
                file=file_path,
                line=line,
                is_sink=True,
                sink_kind=_classify_display_sink(
                    stmt.upon
                ),
                upon=stmt.upon or "",
            )

        # EXEC SQL -> DATABASE

        elif isinstance(stmt, ExecSqlStmt):

            operation = (
                stmt.operation.upper()
                .strip()
            )

            is_sink = (
                operation
                in _SQL_DATABASE_SINKS
            )

            is_source = (
                operation
                in _SQL_DATABASE_SOURCES
            )

            nid = self._cpg.add_node(
                kind=NodeKind.EXEC_SQL,
                stmt=stmt,
                program=program_id,
                file=file_path,
                line=line,
                is_sink=is_sink,
                sink_kind=(
                    SinkKind.DATABASE
                    if is_sink
                    else None
                ),
                is_source=is_source,
                source_kind=(
                    "DATABASE"
                    if is_source
                    else None
                ),
                external_kind="SQL",
                operation=operation,
                raw_text=stmt.raw_text,
            )

        # EXEC SQL IMS -> DATABASE

        elif isinstance(stmt, ExecSqlImsStmt):

            operation = (
                stmt.operation.upper()
                .strip()
            )

            is_sink = (
                operation
                in _IMS_DATABASE_SINKS
            )

            is_source = (
                operation
                in _IMS_DATABASE_SOURCES
            )

            nid = self._cpg.add_node(
                kind=NodeKind.EXEC_SQL_IMS,
                stmt=stmt,
                program=program_id,
                file=file_path,
                line=line,
                is_sink=is_sink,
                sink_kind=(
                    SinkKind.DATABASE
                    if is_sink
                    else None
                ),
                is_source=is_source,
                source_kind=(
                    "IMS_DATABASE"
                    if is_source
                    else None
                ),
                external_kind="IMS",
                operation=operation,
                raw_text=stmt.raw_text,
            )

        # EXEC CICS

        elif isinstance(stmt, ExecCicsStmt):

            operation = (
                stmt.operation.upper()
                .strip()
            )

            is_sink = False
            is_source = False

            sink_kind = None
            source_kind = None

            if operation in _CICS_NETWORK_SINKS:

                is_sink = True
                sink_kind = (
                    SinkKind.NETWORK_TRANSFER
                )

            elif operation == "WRITEQ":

                is_sink = True
                sink_kind = _classify_writeq_sink(
                    stmt.raw_text or ""
                )

            elif operation in _CICS_MESSAGE_SINKS:

                is_sink = True
                sink_kind = (
                    SinkKind.MESSAGING
                )

            elif operation in _CICS_MESSAGE_SOURCES:

                is_source = True
                source_kind = "MESSAGING"

            elif operation in _CICS_CALL_OPERATIONS:

                # CICS LINK/XCTL can transfer data to another
                # program/service. They are retained as explicit
                # service-interface operations rather than blindly
                # declaring every one a sink.

                sink_kind = None

            nid = self._cpg.add_node(
                kind=NodeKind.EXEC_CICS,
                stmt=stmt,
                program=program_id,
                file=file_path,
                line=line,
                is_sink=is_sink,
                sink_kind=sink_kind,
                is_source=is_source,
                source_kind=source_kind,
                external_kind="CICS",
                operation=operation,
                raw_text=stmt.raw_text,
            )

        # IF

        elif isinstance(stmt, IfStmt):

            nid = self._cpg.add_node(
                kind=NodeKind.IF,
                stmt=stmt,
                program=program_id,
                file=file_path,
                line=line,
                is_guard=_is_guard_text(
                    stmt.condition_text
                ),
                condition=stmt.condition_text,
            )

            self._stmt_nodes[key] = nid

            for child in stmt.then_stmts:

                child_nid = self._make_stmt_node(
                    child,
                    program_id,
                    file_path,
                )

                if child_nid is not None:
                    self._cpg.add_edge(
                        nid,
                        child_nid,
                        kind=EdgeKind.AST,
                        branch="THEN",
                    )

            for child in stmt.else_stmts:

                child_nid = self._make_stmt_node(
                    child,
                    program_id,
                    file_path,
                )

                if child_nid is not None:
                    self._cpg.add_edge(
                        nid,
                        child_nid,
                        kind=EdgeKind.AST,
                        branch="ELSE",
                    )

            return nid

        # PERFORM

        elif isinstance(stmt, PerformStmt):

            nid = self._cpg.add_node(
                kind=NodeKind.PERFORM,
                stmt=stmt,
                program=program_id,
                file=file_path,
                line=line,
                target=stmt.target or "",
                is_inline=stmt.is_inline,
            )

            self._stmt_nodes[key] = nid

            for child in stmt.body_stmts:

                child_nid = self._make_stmt_node(
                    child,
                    program_id,
                    file_path,
                )

                if child_nid is not None:
                    self._cpg.add_edge(
                        nid,
                        child_nid,
                        kind=EdgeKind.AST,
                    )

            return nid

        # GENERIC

        else:

            text = (
                stmt.text
                if isinstance(stmt, GenericStmt)
                else str(stmt)
            )

            nid = self._cpg.add_node(
                kind=NodeKind.GENERIC,
                stmt=stmt,
                program=program_id,
                file=file_path,
                line=line,
                is_sanitiser=_is_sanitiser_text(
                    text
                ),
                is_retention_marker=_is_retention_text(
                    text
                ),
            )

        if nid is not None:

            self._stmt_nodes[key] = nid

        return nid

    # ─── Pass 2: CFG and PDG ──────────────────────────────────────────────────

    def _pass2_edges(
        self,
        program: CobolProgram,
    ) -> None:

        entry_nid = self._entry_nodes[
            program.program_id
        ]

        exit_nid = self._exit_nodes[
            program.program_id
        ]

        statements = list(
            self._iter_top_level_statements(
                program
            )
        )

        nodes = [
            self._find_stmt_node(
                stmt,
                program.program_id,
            )
            for stmt in statements
        ]

        nodes = [
            nid
            for nid in nodes
            if nid is not None
        ]

        # CFG

        if not nodes:

            self._cpg.add_edge(
                entry_nid,
                exit_nid,
                kind=EdgeKind.CFG,
            )

        else:

            self._cpg.add_edge(
                entry_nid,
                nodes[0],
                kind=EdgeKind.CFG,
            )

            for current, successor in zip(
                nodes,
                nodes[1:],
            ):
                self._cpg.add_edge(
                    current,
                    successor,
                    kind=EdgeKind.CFG,
                )

            self._cpg.add_edge(
                nodes[-1],
                exit_nid,
                kind=EdgeKind.CFG,
            )

        # Nested CFG

        for stmt in statements:
            self._add_nested_cfg(
                stmt,
                program.program_id,
            )

        # PDG

        for stmt in self._iter_all_statements_recursive(
            statements
        ):
            self._add_pdg_edges(
                stmt,
                program,
            )

    # ─── Nested CFG ───────────────────────────────────────────────────────────

    def _add_nested_cfg(
        self,
        stmt,
        program_id: str,
    ) -> None:

        parent_nid = self._find_stmt_node(
            stmt,
            program_id,
        )

        if parent_nid is None:
            return

        if isinstance(stmt, IfStmt):

            self._connect_nested_sequence(
                parent_nid,
                stmt.then_stmts,
                program_id,
                "THEN",
            )

            self._connect_nested_sequence(
                parent_nid,
                stmt.else_stmts,
                program_id,
                "ELSE",
            )

            for child in stmt.then_stmts:
                self._add_nested_cfg(
                    child,
                    program_id,
                )

            for child in stmt.else_stmts:
                self._add_nested_cfg(
                    child,
                    program_id,
                )

        elif isinstance(stmt, PerformStmt):

            self._connect_nested_sequence(
                parent_nid,
                stmt.body_stmts,
                program_id,
                "PERFORM",
            )

            for child in stmt.body_stmts:
                self._add_nested_cfg(
                    child,
                    program_id,
                )

    def _connect_nested_sequence(
        self,
        parent_nid: int,
        statements: list,
        program_id: str,
        branch: str,
    ) -> None:

        nodes = [
            self._find_stmt_node(
                stmt,
                program_id,
            )
            for stmt in statements
        ]

        nodes = [
            nid
            for nid in nodes
            if nid is not None
        ]

        if not nodes:
            return

        self._cpg.add_edge(
            parent_nid,
            nodes[0],
            kind=EdgeKind.CFG,
            branch=branch,
        )

        for current, successor in zip(
            nodes,
            nodes[1:],
        ):
            self._cpg.add_edge(
                current,
                successor,
                kind=EdgeKind.CFG,
                branch=branch,
            )

    # ─── PDG ──────────────────────────────────────────────────────────────────

    def _pdg_edge(self, src: int, dst: int, **attrs) -> None:
        """An intra-program data-movement edge, tagged with the statement
        node that causes it (``stmt_nid``) so path checks can see the
        statement's control context (e.g. an enclosing consent IF)."""
        if getattr(self, "_pdg_stmt", None) is not None:
            attrs.setdefault("stmt_nid", self._pdg_stmt)
        self._cpg.add_edge(src, dst, **attrs)

    def _add_pdg_edges(
        self,
        stmt,
        program: CobolProgram,
    ) -> None:

        program_id = program.program_id

        stmt_nid = self._find_stmt_node(
            stmt,
            program_id,
        )
        self._pdg_stmt = stmt_nid

        # MOVE

        if isinstance(stmt, MoveStmt):

            source_nid = self._lookup_field_node(
                program_id,
                stmt.source,
            )

            if source_nid is None:
                return

            if stmt_nid is not None:

                self._pdg_edge(
                    source_nid,
                    stmt_nid,
                    kind=EdgeKind.PDG,
                    operation="MOVE",
                )

            for destination in stmt.destinations:

                destination_nid = (
                    self._lookup_field_node(
                        program_id,
                        destination,
                    )
                )

                if destination_nid is None:
                    continue

                self._pdg_edge(
                    source_nid,
                    destination_nid,
                    kind=EdgeKind.PDG,
                    operation="MOVE",
                    via=(
                        f"MOVE {stmt.source} "
                        f"TO {destination}"
                    ),
                )

        # COMPUTE

        elif isinstance(stmt, ComputeStmt):

            destination_nid = (
                self._lookup_field_node(
                    program_id,
                    stmt.destination,
                )
            )

            if destination_nid is None:
                return

            for operand in stmt.operands:

                source_nid = (
                    self._lookup_field_node(
                        program_id,
                        operand,
                    )
                )

                if source_nid is None:
                    continue

                if stmt_nid is not None:

                    self._pdg_edge(
                        source_nid,
                        stmt_nid,
                        kind=EdgeKind.PDG,
                        operation="COMPUTE",
                    )

                self._pdg_edge(
                    source_nid,
                    destination_nid,
                    kind=EdgeKind.PDG,
                    operation="COMPUTE",
                    via=(
                        f"COMPUTE "
                        f"{stmt.destination}"
                    ),
                )

        # READ -> field

        elif isinstance(stmt, ReadStmt):

            if (
                stmt_nid is None
                or not stmt.into_field
            ):
                return

            destination_nid = (
                self._lookup_field_node(
                    program_id,
                    stmt.into_field,
                )
            )

            if destination_nid is not None:

                self._pdg_edge(
                    stmt_nid,
                    destination_nid,
                    kind=EdgeKind.PDG,
                    operation="READ",
                    via=f"READ {stmt.file_name}",
                )

        # WRITE -> sink

        elif isinstance(stmt, WriteStmt):

            if stmt_nid is None:
                return

            source_field = (
                stmt.from_field
                or stmt.record_name
            )

            source_nid = (
                self._lookup_field_node(
                    program_id,
                    source_field,
                )
            )

            if source_nid is not None:

                self._pdg_edge(
                    source_nid,
                    stmt_nid,
                    kind=EdgeKind.PDG,
                    operation="WRITE",
                )

        # DISPLAY -> sink

        elif isinstance(stmt, DisplayStmt):

            if stmt_nid is None:
                return

            for operand in stmt.operands:

                source_nid = (
                    self._lookup_field_node(
                        program_id,
                        operand,
                    )
                )

                if source_nid is not None:

                    self._pdg_edge(
                        source_nid,
                        stmt_nid,
                        kind=EdgeKind.PDG,
                        operation="DISPLAY",
                    )

        # CALL

        elif isinstance(stmt, CallStmt):

            if stmt_nid is None:
                return

            for parameter in stmt.using_params:

                source_nid = (
                    self._lookup_field_node(
                        program_id,
                        parameter,
                    )
                )

                if source_nid is not None:

                    self._pdg_edge(
                        source_nid,
                        stmt_nid,
                        kind=EdgeKind.PDG,
                        operation="CALL",
                    )

        # EXEC SQL

        elif isinstance(stmt, ExecSqlStmt):

            if stmt_nid is None:
                return

            operation = (
                stmt.operation.upper()
                .strip()
            )

            if operation in _SQL_DATABASE_SINKS:

                for operand in stmt.operands:

                    source_nid = (
                        self._lookup_field_node(
                            program_id,
                            operand,
                        )
                    )

                    if source_nid is not None:

                        self._pdg_edge(
                            source_nid,
                            stmt_nid,
                            kind=EdgeKind.PDG,
                            operation=(
                                f"SQL {operation}"
                            ),
                        )

            elif operation in _SQL_DATABASE_SOURCES:

                for operand in stmt.operands:

                    destination_nid = (
                        self._lookup_field_node(
                            program_id,
                            operand,
                        )
                    )

                    if destination_nid is not None:

                        self._pdg_edge(
                            stmt_nid,
                            destination_nid,
                            kind=EdgeKind.PDG,
                            operation=(
                                f"SQL {operation}"
                            ),
                        )

        # EXEC SQL IMS

        elif isinstance(stmt, ExecSqlImsStmt):

            if stmt_nid is None:
                return

            operation = (
                stmt.operation.upper()
                .strip()
            )

            if operation in _IMS_DATABASE_SINKS:

                for operand in stmt.operands:

                    source_nid = (
                        self._lookup_field_node(
                            program_id,
                            operand,
                        )
                    )

                    if source_nid is not None:

                        self._pdg_edge(
                            source_nid,
                            stmt_nid,
                            kind=EdgeKind.PDG,
                            operation=(
                                f"IMS {operation}"
                            ),
                        )

            elif operation in _IMS_DATABASE_SOURCES:

                for operand in stmt.operands:

                    destination_nid = (
                        self._lookup_field_node(
                            program_id,
                            operand,
                        )
                    )

                    if destination_nid is not None:

                        self._pdg_edge(
                            stmt_nid,
                            destination_nid,
                            kind=EdgeKind.PDG,
                            operation=(
                                f"IMS {operation}"
                            ),
                        )

        # EXEC CICS

        elif isinstance(stmt, ExecCicsStmt):

            if stmt_nid is None:
                return

            operation = (
                stmt.operation.upper()
                .strip()
            )

            if (
                operation
                in _CICS_NETWORK_SINKS
                or operation
                in _CICS_MESSAGE_SINKS
            ):

                for operand in stmt.operands:

                    source_nid = (
                        self._lookup_field_node(
                            program_id,
                            operand,
                        )
                    )

                    if source_nid is not None:

                        self._pdg_edge(
                            source_nid,
                            stmt_nid,
                            kind=EdgeKind.PDG,
                            operation=(
                                f"CICS {operation}"
                            ),
                        )

            elif operation in _CICS_MESSAGE_SOURCES:

                for operand in stmt.operands:

                    destination_nid = (
                        self._lookup_field_node(
                            program_id,
                            operand,
                        )
                    )

                    if destination_nid is not None:

                        self._pdg_edge(
                            stmt_nid,
                            destination_nid,
                            kind=EdgeKind.PDG,
                            operation=(
                                f"CICS {operation}"
                            ),
                        )

    # ─── Pass 3: cross-program relationships ──────────────────────────────────

    def _pass3_cross_program(
        self,
        programs: list[CobolProgram],
    ) -> None:

        self._add_copybook_edges(programs)
        self._add_call_edges(programs)
        self._add_file_io_edges(programs)
        self._add_cics_transfer_edges(programs)

    # ─── Copybooks ────────────────────────────────────────────────────────────

    def _add_copybook_edges(
        self,
        programs: list[CobolProgram],
    ) -> None:

        by_copybook_field: dict[
            tuple[str, str],
            list[int],
        ] = defaultdict(list)

        for program in programs:

            for item in program.data_items:

                if not item.copybook:
                    continue

                # FILLER is not a name: two FILLERs are unrelated storage.
                if item.name.upper() == "FILLER":
                    continue

                nid = self._lookup_field_node(
                    program.program_id,
                    item.name,
                )

                if nid is None:
                    continue

                key = (
                    item.copybook.upper(),
                    _normalise_identifier(
                        item.name
                    ),
                )

                by_copybook_field[key].append(
                    nid
                )

        for (
            member,
            field_name,
        ), nodes in by_copybook_field.items():

            unique_nodes = list(
                dict.fromkeys(nodes)
            )

            if len(unique_nodes) < 2:
                continue

            for source in unique_nodes:

                for destination in unique_nodes:

                    if source == destination:
                        continue

                    self._cpg.add_edge(
                        source,
                        destination,
                        kind=EdgeKind.COPYBOOK,
                        member=member,
                        field_name=field_name,
                    )

    # ─── CALL relationships ───────────────────────────────────────────────────

    def _add_call_edges(
        self,
        programs: list[CobolProgram],
    ) -> None:

        program_map = {
            program.program_id.upper(): program
            for program in programs
        }

        for caller in programs:

            statements = (
                self._iter_all_statements_recursive(
                    list(
                        self._iter_top_level_statements(
                            caller
                        )
                    )
                )
            )

            for stmt in statements:

                if not isinstance(
                    stmt,
                    CallStmt,
                ):
                    continue

                if not stmt.target_is_literal:
                    continue

                target_name = (
                    stmt.target.upper()
                    .strip()
                    .strip("'\"")
                )

                callee = program_map.get(
                    target_name
                )

                if callee is None:
                    continue

                call_nid = self._find_stmt_node(
                    stmt,
                    caller.program_id,
                )

                entry_nid = self._entry_nodes.get(
                    callee.program_id
                )

                exit_nid = self._exit_nodes.get(
                    callee.program_id
                )

                if (
                    call_nid is None
                    or entry_nid is None
                ):
                    continue

                self._cpg.add_edge(
                    call_nid,
                    entry_nid,
                    kind=EdgeKind.CALL,
                )

                if exit_nid is not None:

                    self._cpg.add_edge(
                        exit_nid,
                        call_nid,
                        kind=EdgeKind.RETURN,
                    )

                linkage_fields = [
                    item
                    for item in callee.data_items
                    if (
                        item.section
                        == DataSection.LINKAGE
                        and item.level == 1
                    )
                ]

                for index, parameter_name in enumerate(
                    stmt.using_params
                ):

                    if index >= len(linkage_fields):
                        break

                    caller_field_nid = (
                        self._lookup_field_node(
                            caller.program_id,
                            parameter_name,
                        )
                    )

                    linkage_field = (
                        linkage_fields[index]
                    )

                    callee_field_nid = (
                        self._lookup_field_node(
                            callee.program_id,
                            linkage_field.name,
                        )
                    )

                    if (
                        caller_field_nid is None
                        or callee_field_nid is None
                    ):
                        continue

                    self._mark_fed(callee_field_nid)
                    self._cpg.add_edge(
                        caller_field_nid,
                        callee_field_nid,
                        kind=EdgeKind.PDG,
                        operation="CALL USING",
                        line=getattr(stmt.loc, "line", 0) if stmt.loc else 0,
                        via=(
                            f"CALL "
                            f"{callee.program_id}"
                        ),
                        position=index,
                    )

                    self._cpg.add_edge(
                        callee_field_nid,
                        caller_field_nid,
                        kind=EdgeKind.RETURN,
                        operation="CALL RETURN",
                        line=getattr(stmt.loc, "line", 0) if stmt.loc else 0,
                        via=(
                            f"CALL "
                            f"{callee.program_id}"
                        ),
                        position=index,
                    )

                    # CONTAINS edges only propagate taint upward
                    # (child -> parent — see _add_group_containment_edges).
                    # A tainted group therefore has no path back down to
                    # its own children, so taint reaching this LINKAGE
                    # group via the edges above would dead-end here even
                    # though the callee almost always operates on the
                    # group's individual subfields, not the group as a
                    # whole. Pair up same-named child fields directly so
                    # taint reaches them without relying on a downward
                    # CONTAINS traversal that would (correctly) not exist.
                    caller_group_item = next(
                        (
                            it for it in caller.data_items
                            if it.name.upper() == parameter_name.upper()
                        ),
                        None,
                    )

                    if caller_group_item is not None:

                        caller_children = self._group_child_items(
                            caller.data_items,
                            caller_group_item,
                        )
                        callee_children = self._group_child_items(
                            callee.data_items,
                            linkage_field,
                        )
                        callee_children_by_name = {
                            c.name.upper(): c
                            for c in callee_children
                        }
                        # CALL ... USING passes storage by reference, so the
                        # callee's LINKAGE record overlays the caller's
                        # record byte for byte; names need not match. When
                        # both records have an identical layout (same
                        # levels and PICs, in order) the n-th child of one
                        # IS the n-th child of the other: pair by position.
                        # Otherwise fall back to same-named children only.
                        positional = _same_layout(caller_children, callee_children)

                        for pos, caller_child in enumerate(caller_children):

                            callee_child = (
                                callee_children[pos] if positional
                                else callee_children_by_name.get(
                                    caller_child.name.upper()
                                )
                            )

                            if callee_child is None:
                                continue

                            caller_child_nid = self._field_nodes.get(
                                (caller.program_id, caller_child.name)
                            )
                            callee_child_nid = self._field_nodes.get(
                                (callee.program_id, callee_child.name)
                            )

                            if (
                                caller_child_nid is None
                                or callee_child_nid is None
                            ):
                                continue

                            self._mark_fed(callee_child_nid)
                            self._cpg.add_edge(
                                caller_child_nid,
                                callee_child_nid,
                                kind=EdgeKind.PDG,
                                operation="CALL USING (field)",
                                line=getattr(stmt.loc, "line", 0) if stmt.loc else 0,
                                via=f"CALL {callee.program_id}",
                                position=index,
                            )

                if stmt.giving_param:

                    giving_nid = (
                        self._lookup_field_node(
                            caller.program_id,
                            stmt.giving_param,
                        )
                    )

                    if giving_nid is not None:

                        self._cpg.add_edge(
                            call_nid,
                            giving_nid,
                            kind=EdgeKind.RETURN,
                            operation="CALL GIVING",
                        )

    # ─── Shared-file flow ─────────────────────────────────────────────────────

    def _add_file_io_edges(
        self,
        programs: list[CobolProgram],
    ) -> None:

        write_aliases: dict[
            int,
            set[str],
        ] = {}

        read_aliases: dict[
            int,
            set[str],
        ] = {}

        program_map = {
            program.program_id: program
            for program in programs
        }

        # WRITE aliases

        for write_nid in self._write_nodes:

            data = self._cpg.get(
                write_nid
            )

            stmt = data.get("stmt")

            if not isinstance(
                stmt,
                WriteStmt,
            ):
                continue

            program = program_map.get(
                data.get("program", "")
            )

            aliases: set[str] = set()

            if stmt.file_name:
                aliases.add(
                    _normalise_identifier(
                        stmt.file_name
                    )
                )

            if stmt.record_name:
                aliases.add(
                    _normalise_identifier(
                        stmt.record_name
                    )
                )

            if program is not None:

                for (
                    file_name,
                    record_name,
                ) in program.fd_map.items():

                    if (
                        _normalise_identifier(
                            record_name
                        )
                        == _normalise_identifier(
                            stmt.record_name
                        )
                    ):

                        aliases.add(
                            _normalise_identifier(
                                file_name
                            )
                        )

            aliases.discard("")

            write_aliases[
                write_nid
            ] = aliases

        # READ aliases

        for read_nid in self._read_nodes:

            data = self._cpg.get(
                read_nid
            )

            stmt = data.get("stmt")

            if not isinstance(
                stmt,
                ReadStmt,
            ):
                continue

            program = program_map.get(
                data.get("program", "")
            )

            aliases = {
                _normalise_identifier(
                    stmt.file_name
                )
            }

            if program is not None:

                record_name = (
                    program.fd_map.get(
                        stmt.file_name
                    )
                )

                if record_name:

                    aliases.add(
                        _normalise_identifier(
                            record_name
                        )
                    )

            aliases.discard("")

            read_aliases[
                read_nid
            ] = aliases

        # Connect matching WRITE -> READ.

        for (
            write_nid,
            write_names,
        ) in write_aliases.items():

            for (
                read_nid,
                read_names,
            ) in read_aliases.items():

                shared = (
                    write_names
                    & read_names
                )

                if not shared:
                    continue

                self._cpg.add_edge(
                    write_nid,
                    read_nid,
                    kind=EdgeKind.FILE_IO,
                    shared_identifiers=sorted(
                        shared
                    ),
                )

    # ─── CICS transfers (task 0.7) ────────────────────────────────────────────

    def _add_cics_transfer_edges(self, programs: list[CobolProgram]) -> None:
        """
        Cross-program data transfers made through CICS: LINK/XCTL and
        RETURN TRANSID with a COMMAREA, TS/TD queues and CICS files. See
        cics_transfers.py for how targets are resolved. Every edge carries
        ``transfer`` and ``target_resolution`` attributes.
        """
        from collections import Counter

        stats: Counter = Counter()
        program_map = {p.program_id.upper(): p for p in programs}
        by_program: dict[str, list[tuple[int, ExecCicsStmt]]] = defaultdict(list)
        for nid, data in self._cpg.G.nodes(data=True):
            stmt = data.get("stmt")
            if isinstance(stmt, ExecCicsStmt):
                by_program[str(data.get("program", "")).upper()].append((nid, stmt))

        queue_writes: dict[tuple, list] = defaultdict(list)
        queue_reads: dict[tuple, list] = defaultdict(list)
        file_writes: dict[str, list] = defaultdict(list)
        file_reads: dict[str, list] = defaultdict(list)

        for program in programs:
            pid = program.program_id
            nodes = by_program.get(pid.upper(), [])
            if not nodes:
                continue
            values = ValueResolver(program)

            for nid, stmt in sorted(nodes, key=lambda x: x[0]):
                for cmd in cics_commands(stmt.raw_text):
                    opts = cmd.options

                    if cmd.verb in ("LINK", "XCTL") or (
                            cmd.verb == "RETURN" and "TRANSID" in opts and "COMMAREA" in opts):
                        if cmd.verb == "RETURN":
                            tx, kind = values.resolve(opts["TRANSID"])
                            targets = {self._transaction_map[t.upper()] for t in tx
                                       if t.upper() in self._transaction_map}
                            if tx and not targets:
                                stats["RETURN TRANSID: transaction not in CSD"] += 1
                        else:
                            if "PROGRAM" not in opts:
                                continue
                            targets, kind = values.resolve(opts["PROGRAM"])
                            targets = {t.upper() for t in targets}
                        label = "RETURN TRANSID" if cmd.verb == "RETURN" else cmd.verb
                        if not targets:
                            stats[f"{label}: dynamic target skipped"] += 1
                            logger.debug("%s line %s: %s target not resolvable",
                                         pid, getattr(stmt.loc, "line", "?"), label)
                            continue
                        for target in sorted(targets):
                            callee = program_map.get(target)
                            if callee is None:
                                stats[f"{label}: target not in corpus"] += 1
                                continue
                            entry_nid = self._entry_nodes.get(callee.program_id)
                            if entry_nid is not None and callee is not program:
                                self._cpg.add_edge(nid, entry_nid, kind=EdgeKind.CALL,
                                                   transfer=label, target_resolution=kind)
                            if "COMMAREA" in opts:
                                linked = self._link_commarea(
                                    program, opts["COMMAREA"], callee, label,
                                    two_way=(cmd.verb == "LINK"), resolution=kind,
                                    line=getattr(stmt.loc, "line", 0) if stmt.loc else 0)
                                stats[f"{label}: COMMAREA linked ({kind})" if linked
                                      else f"{label}: COMMAREA not linked (no field/DFHCOMMAREA)"] += 1

                    elif cmd.verb in ("WRITEQ", "READQ"):
                        qopt = opts.get("QUEUE") or opts.get("QNAME")
                        if not qopt:
                            continue
                        names, kind = values.resolve(qopt)
                        if not names:
                            stats[f"{cmd.verb}: dynamic queue skipped"] += 1
                            continue
                        side = queue_writes if cmd.verb == "WRITEQ" else queue_reads
                        for q in names:
                            side[(cmd.qualifier, q.upper())].append((nid, kind))

                    elif cmd.verb in ("WRITE", "REWRITE", "READ"):
                        fopt = opts.get("FILE") or opts.get("DATASET")
                        if not fopt:
                            continue
                        names, kind = values.resolve(fopt)
                        if not names:
                            stats[f"{cmd.verb} FILE: dynamic file skipped"] += 1
                            continue
                        if cmd.verb == "READ":
                            dest = self._lookup_field_node(pid, base_name(opts.get("INTO", "")))
                            if dest is not None:
                                self._cpg.add_edge(nid, dest, kind=EdgeKind.PDG,
                                                   operation="CICS READ FILE INTO")
                            for f in names:
                                file_reads[f.upper()].append((nid, kind))
                        else:
                            src = self._lookup_field_node(pid, base_name(opts.get("FROM", "")))
                            if src is not None:
                                self._cpg.add_edge(src, nid, kind=EdgeKind.PDG,
                                                   operation=f"CICS {cmd.verb} FILE FROM")
                            for f in names:
                                file_writes[f.upper()].append((nid, kind))

        for label, writes, reads in (("CICS queue", queue_writes, queue_reads),
                                     ("CICS file", file_writes, file_reads)):
            for key in sorted(writes, key=str):
                for w_nid, w_kind in writes[key]:
                    for r_nid, r_kind in reads.get(key, []):
                        if w_nid == r_nid:
                            continue
                        res = w_kind if w_kind == r_kind else f"{w_kind}/{r_kind}"
                        name = key[1] if isinstance(key, tuple) else key
                        self._cpg.add_edge(w_nid, r_nid, kind=EdgeKind.FILE_IO,
                                           shared_identifiers=[name], transfer=label,
                                           target_resolution=res)
                        stats[f"{label}: write->read edges"] += 1

        self.transfer_stats = dict(sorted(stats.items()))
        for k, v in self.transfer_stats.items():
            logger.info("CICS transfers: %-55s %d", k, v)

    def _link_commarea(self, caller: CobolProgram, commarea: str, callee: CobolProgram,
                       label: str, two_way: bool, resolution: str, line: int = 0) -> bool:
        """caller's COMMAREA field -> callee's DFHCOMMAREA (and its same-named children)."""
        caller_name = base_name(commarea)
        caller_nid = self._lookup_field_node(caller.program_id, caller_name)
        linkage_01 = [i for i in callee.data_items
                      if i.section == DataSection.LINKAGE and i.level == 1]
        group = next((i for i in linkage_01 if i.name.upper() == "DFHCOMMAREA"),
                     linkage_01[0] if linkage_01 else None)
        if caller_nid is None or group is None:
            return False
        callee_nid = self._lookup_field_node(callee.program_id, group.name)
        if callee_nid is None or callee_nid == caller_nid:
            return False
        attrs = dict(transfer=label, target_resolution=resolution,
                     via=f"{label} {callee.program_id}", line=line)
        self._mark_fed(callee_nid)
        self._cpg.add_edge(caller_nid, callee_nid, kind=EdgeKind.PDG,
                           operation=f"CICS {label} COMMAREA", **attrs)
        if two_way:
            self._cpg.add_edge(callee_nid, caller_nid, kind=EdgeKind.RETURN,
                               operation=f"CICS {label} COMMAREA RETURN", **attrs)

        # Same-named children (CONTAINS edges only go child -> parent, so the
        # callee's fields are reached through these, as for CALL USING).
        caller_group = next((i for i in caller.data_items if i.name.upper() == caller_name), None)
        if caller_group is not None:
            callee_children = {c.name.upper(): c for c in self._group_child_items(callee.data_items, group)
                               if c.name.upper() != "FILLER"}
            for child in self._group_child_items(caller.data_items, caller_group):
                other = callee_children.get(child.name.upper())
                if other is None:
                    continue
                a = self._field_nodes.get((caller.program_id, child.name))
                b = self._field_nodes.get((callee.program_id, other.name))
                if a is None or b is None or a == b:
                    continue
                self._mark_fed(b)
                self._cpg.add_edge(a, b, kind=EdgeKind.PDG,
                                   operation=f"CICS {label} COMMAREA (field)", **attrs)
                if two_way:
                    self._cpg.add_edge(b, a, kind=EdgeKind.RETURN,
                                       operation=f"CICS {label} COMMAREA RETURN (field)", **attrs)
            self._link_commarea_unpack(caller, caller_group, callee, group, label, two_way, attrs)

            # An elementary caller buffer (e.g. a message text LINKed to a
            # logging program) has no children to pair by name: it overlays
            # the callee's whole COMMAREA, so it feeds every child field.
            if not self._group_child_items(caller.data_items, caller_group):
                for other in self._group_child_items(callee.data_items, group):
                    if other.name.upper() == "FILLER":
                        continue
                    b = self._field_nodes.get((callee.program_id, other.name))
                    if b is None or b == caller_nid:
                        continue
                    self._mark_fed(b)
                    self._cpg.add_edge(caller_nid, b, kind=EdgeKind.PDG,
                                       operation=f"CICS {label} COMMAREA (overlay)", **attrs)
                    if two_way:
                        self._cpg.add_edge(b, caller_nid, kind=EdgeKind.RETURN,
                                           operation=f"CICS {label} COMMAREA RETURN (overlay)", **attrs)
        return True

    def _link_commarea_unpack(self, caller, caller_group, callee, group, label, two_way, attrs) -> None:
        """
        Many callees receive the COMMAREA as an anonymous buffer
        (01 DFHCOMMAREA. 05 LK-COMMAREA PIC X OCCURS ...) and unpack it with
        MOVE DFHCOMMAREA(1:EIBCALEN) TO <group with the caller's layout>;
        before returning they repack it with MOVE <group> TO DFHCOMMAREA.
        Pair the caller's fields with same-named fields of those groups.
        """
        moves = self._moves_cache.get(callee.program_id)
        if moves is None:
            moves = [s for s in all_statements(callee) if isinstance(s, MoveStmt)]
            self._moves_cache[callee.program_id] = moves
        caller_children = {c.name.upper(): c for c in self._group_child_items(caller.data_items, caller_group)
                           if c.name.upper() != "FILLER"}
        if not caller_children:
            return
        grp = group.name.upper()

        def callee_children(name: str) -> list:
            item = next((i for i in callee.data_items if i.name.upper() == name and i is not group), None)
            return self._group_child_items(callee.data_items, item) if item is not None else []

        for mv in moves:
            if base_name(mv.source) == grp:                                   # unpack
                for dest in mv.destinations:
                    for ch in callee_children(base_name(dest)):
                        src = caller_children.get(ch.name.upper())
                        a = self._field_nodes.get((caller.program_id, src.name)) if src else None
                        b = self._field_nodes.get((callee.program_id, ch.name))
                        if a is None or b is None or a == b:
                            continue
                        self._mark_fed(b)
                        self._cpg.add_edge(a, b, kind=EdgeKind.PDG,
                                           operation=f"CICS {label} COMMAREA unpack", **attrs)
            if two_way and any(base_name(d) == grp for d in mv.destinations):  # repack
                for ch in callee_children(base_name(mv.source)):
                    dst = caller_children.get(ch.name.upper())
                    a = self._field_nodes.get((callee.program_id, ch.name))
                    b = self._field_nodes.get((caller.program_id, dst.name)) if dst else None
                    if a is None or b is None or a == b:
                        continue
                    self._cpg.add_edge(a, b, kind=EdgeKind.RETURN,
                                       operation=f"CICS {label} COMMAREA repack", **attrs)

    def _mark_fed(self, nid: int) -> None:
        """
        This field receives its value from another program through a real
        transfer, so it is not an independent origin of personal data: the
        taint engine does not seed it as a source (it still carries taint).
        """
        self._cpg.get(nid)["fed_by_transfer"] = True

    # ─── Lookup helpers ───────────────────────────────────────────────────────

    def _lookup_field_node(
        self,
        program_id: str,
        field_name: Optional[str],
    ) -> Optional[int]:

        if not field_name:
            return None

        if _looks_like_literal(
            field_name
        ):
            return None

        exact = self._field_nodes.get(
            (
                program_id,
                field_name,
            )
        )

        if exact is not None:
            return exact

        normalised = _normalise_identifier(
            field_name
        )

        return self._normalised_field_nodes.get(
            (
                program_id,
                normalised,
            )
        )

    def _find_stmt_node(
        self,
        stmt,
        program_id: str,
    ) -> Optional[int]:

        return self._stmt_nodes.get(
            (
                program_id,
                id(stmt),
            )
        )

    # ─── AST traversal ────────────────────────────────────────────────────────

    @staticmethod
    def _iter_top_level_statements(
        program: CobolProgram,
    ):

        for paragraph in program.paragraphs:
            yield from paragraph.statements

        for section in program.sections:

            for paragraph in section.paragraphs:
                yield from paragraph.statements

    def _iter_all_statements_recursive(
        self,
        statements: list,
    ):

        for stmt in statements:

            yield stmt

            if isinstance(
                stmt,
                IfStmt,
            ):

                yield from (
                    self._iter_all_statements_recursive(
                        stmt.then_stmts
                    )
                )

                yield from (
                    self._iter_all_statements_recursive(
                        stmt.else_stmts
                    )
                )

            elif isinstance(
                stmt,
                PerformStmt,
            ):

                yield from (
                    self._iter_all_statements_recursive(
                        stmt.body_stmts
                    )
                )
