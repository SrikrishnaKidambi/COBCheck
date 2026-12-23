"""
cobcheck/taint/engine.py
─────────────────────────
Cross-program taint propagation engine.

COBCheck models privacy-relevant data flow as:

    PII Source
        ↓
    intra-program data movement
        ↓
    CALL / shared file / copybook propagation
        ↓
    recognised COBOL sink

The engine performs field-sensitive forward taint propagation over
data-flow carrying CPG edges.

Important design principles
───────────────────────────

1. Only data-flow edges carry taint.
   AST and ordinary CFG edges are NOT automatically treated as data flow.

2. Every taint value preserves its source provenance.
   This allows COBCheck to determine exactly which PII field reached
   which sink.

3. Multiple PII fields can independently taint the same node.

4. Sink categories are not interpreted here.
   The CPG builder is responsible for recognising COBOL constructs as
   sinks; this engine only determines whether PII reaches them.

5. Cross-program propagation is supported through CALL, FILE_IO and
   COPYBOOK edges.

6. Sanitisation and consent/guard information is collected separately
   from the actual data-flow propagation. The GDPR layer can therefore
   reason about the flow without losing the original evidence.
"""

from __future__ import annotations

import logging
import re
from collections import deque
from dataclasses import dataclass, field
from typing import Optional

import networkx as nx

from ..cpg.graph_model import CPG, EdgeKind, SinkKind, NodeKind
from ..parser.ast_nodes import MoveStmt

_FIGURATIVE = {
    "SPACE", "SPACES", "ZERO", "ZEROS", "ZEROES", "LOW-VALUE", "LOW-VALUES",
    "HIGH-VALUE", "HIGH-VALUES", "QUOTE", "QUOTES", "NULL", "NULLS",
}


def _is_literal_operand(src: str) -> bool:
    """A MOVE source that is a literal or figurative constant (the parser
    keeps token text without blanks, e.g. ``ALL'*'``)."""
    s = str(src or "").strip().upper()
    if s.startswith("ALL"):
        rest = s[3:].strip()
        if rest[:1] in ("'", '"') or rest in _FIGURATIVE:
            return True
    return (s[:1] in ("'", '"') or s in _FIGURATIVE
            or bool(re.fullmatch(r"[+-]?\d+(\.\d+)?", s)))


logger = logging.getLogger(__name__)


# ─── Taint-carrying edge kinds ────────────────────────────────────────────────

# These are the only edge kinds through which taint automatically propagates.
#
# AST edges:
#     represent syntactic containment, not data movement.
#
# CFG edges:
#     represent possible execution order, not necessarily data movement.
#
# PDG:
#     represents direct data dependence.
#
# CALL:
#     carries actual arguments into another program.
#
# FILE_IO:
#     carries data through shared/persistent files.
#
# COPYBOOK edges are NOT taint-carrying (task 0.7): two programs that
# include the same copybook share a declaration, not data. Cross-program
# taint follows real transfers only: CALL USING, CICS LINK/XCTL/RETURN
# COMMAREA (PDG/RETURN edges tagged with `transfer`), and FILE_IO (batch
# files, CICS files and TS/TD queues).
#
# RETURN:
#     carries returned data back to the caller when such an edge exists.
_TAINT_EDGES = {
    EdgeKind.PDG,
    EdgeKind.CALL,
    EdgeKind.RETURN,
    EdgeKind.FILE_IO,
    EdgeKind.CONTAINS,
}


# ─── Data transfer object ─────────────────────────────────────────────────────

@dataclass
class TaintFlow:
    """
    One confirmed flow of a PII field from its source declaration to a sink.

    Each object represents:

        source field
            →
        propagated data-flow path
            →
        sink
    """

    pii_field: str
    pii_category: str

    source_nid: int
    sink_nid: int

    sink_kind: SinkKind
    sink_program: str
    sink_file: str
    sink_line: int

    # Representative taint path.
    path: list[int]

    source_program: str = ""

    # Flow metadata used later by the GDPR layer.
    sanitised: bool = False
    consent_checked: bool = False
    retention_checked: bool = False
    # Programs visited along the path, in order (a program appears again if
    # the path returns to it), and each program-to-program step with the
    # transfer that carried it.
    programs_crossed: list[str] = field(default_factory=list)
    boundaries: list[dict] = field(default_factory=list)

    # Filled by GDPR rules.
    violations: list[str] = field(default_factory=list)

    @property
    def locality(self) -> str:
        """
        "cross_program" when the path visits more than one program (including
        a round trip A -> B -> A), else "intra_program". The single definition
        used by every output (flow-only flows and full-arm violations alike).
        Flows built without path metadata fall back to source vs sink program.
        """
        if self.programs_crossed:
            return "cross_program" if len(set(self.programs_crossed)) > 1 else "intra_program"
        if self.source_program and self.source_program != self.sink_program:
            return "cross_program"
        return "intra_program"


# ─── Taint engine ─────────────────────────────────────────────────────────────

class TaintEngine:
    """
    Field-sensitive forward taint propagation engine.

    The propagation state is:

        (node_id, pii_field)

    rather than simply:

        node_id

    This is important because multiple independent PII fields may reach
    the same intermediate node.
    """

    def __init__(self, path_cutoff: int = 100):
        """
        Parameters
        ----------
        path_cutoff:
            Maximum number of nodes explored when reconstructing a
            representative source-to-sink data-flow path.
        """
        self._cutoff = path_cutoff

        # Maps a PII field name to its original DATA_ITEM source nodes.
        self._field_sources: dict[str, set[int]] = {}

        # Maps a field name to its PII category.
        self._field_categories: dict[str, str] = {}

    # ─── Public entry point ───────────────────────────────────────────────────

    def run(self, cpg: CPG) -> list[TaintFlow]:
        """
        Run taint propagation and return all confirmed source-to-sink flows.

        Preconditions
        -------------
        The CPG must already contain:

        * PII tags assigned by PiiTagger.
        * PDG edges for COBOL data movement.
        * CALL edges for inter-program propagation.
        * FILE_IO edges for persistent/shared-file propagation.
        * recognised sink nodes.
        """

        logger.info("Taint engine: building source index")

        self._build_source_index(cpg)

        logger.info("Taint engine: starting field-sensitive propagation")

        visited: set[tuple[int, str]] = set()

        self._propagate(cpg, self._field_sources, visited)

        # Fed fields that no upstream personal data reached are origins.
        # One at a time, in node order, sharing *visited*: a fed field
        # reached from an earlier one (e.g. the two ends of a LINK) is not
        # seeded again.
        reached = {nid for nid, _ in visited}
        orphans = 0
        for nid, fields, category_name in sorted(self._fed_candidates):
            if nid in reached:
                continue
            seeds: dict[str, set[int]] = {}
            for field_name in fields:
                seeds.setdefault(field_name, set()).add(nid)
                self._field_sources.setdefault(field_name, set()).add(nid)
                self._field_categories.setdefault(field_name, category_name)
            orphans += 1
            reached |= self._propagate(cpg, seeds, visited)
        logger.info("Taint engine: %d transfer-fed fields seeded "
                    "(no upstream personal data reaches them)", orphans)

        flows = self._collect_flows(cpg)

        logger.info(
            "Taint engine: completed analysis; found %d source-to-sink flows",
            len(flows),
        )

        return flows

    # ─── Source indexing ──────────────────────────────────────────────────────

    def _build_source_index(self, cpg: CPG) -> None:
        """
        Record the original source node and category for every PII field.

        This prevents propagation from losing provenance when multiple
        PII fields reach the same intermediate node.
        """

        self._field_sources.clear()
        self._field_categories.clear()
        self._fed_candidates: list[tuple[int, tuple[str, ...], str]] = []

        for nid, data in cpg.G.nodes(data=True):

            if data.get("kind") != NodeKind.DATA_ITEM:
                continue

            pii_fields = data.get("pii_fields", set())

            if not pii_fields:
                continue

            category = data.get("pii_category")

            if category is None:
                category_name = "UNKNOWN"

            elif hasattr(category, "name"):
                category_name = category.name

            else:
                category_name = str(category)

            # A field filled from another program (CALL USING, CICS COMMAREA)
            # is an origin only if no personal data reaches it from upstream
            # (decided in run(), after the first propagation). Otherwise its
            # data is the caller's, and the caller's flow already passes
            # through it. (Before 1.7 such fields were never seeded, so a
            # COMMAREA filled from an unresolved BMS map, e.g. every GenApp
            # back-end program, had no personal data at all.)
            if data.get("fed_by_transfer"):
                self._fed_candidates.append(
                    (nid, tuple(sorted(pii_fields)), category_name)
                )
                continue

            for field_name in pii_fields:

                self._field_sources.setdefault(
                    field_name,
                    set(),
                ).add(nid)

                self._field_categories.setdefault(
                    field_name,
                    category_name,
                )

    # ─── Step 1: taint propagation ────────────────────────────────────────────

    def _propagate(
        self,
        cpg: CPG,
        sources: dict[str, set[int]],
        visited: set[tuple[int, str]],
    ) -> set[int]:
        """
        Perform worklist-based forward propagation.

        The worklist stores:

            (node_id, pii_field)

        This means each PII field is propagated independently.
        """

        worklist: deque[tuple[int, str]] = deque()
        new_nodes: set[int] = set()

        # ── Seed with original PII sources (visited is shared by the caller) ──

        for field_name, source_nodes in sources.items():

            for source_nid in source_nodes:

                state = (source_nid, field_name)

                if state not in visited:

                    visited.add(state)
                    worklist.append(state)
                    new_nodes.add(source_nid)

        propagation_steps = 0

        # ── Forward worklist propagation ──────────────────────────────────────

        while worklist:

            current_nid, field_name = worklist.popleft()

            for _, successor_nid, edge_data in cpg.G.out_edges(
                current_nid,
                data=True,
            ):

                edge_kind = edge_data.get("kind")

                if edge_kind not in _TAINT_EDGES:
                    continue

                state = (successor_nid, field_name)

                if state in visited:
                    continue

                visited.add(state)
                new_nodes.add(successor_nid)

                # Persist the taint on the successor node.
                cpg.tag_pii(
                    successor_nid,
                    field_name,
                )

                # Preserve field category information without relying
                # on a single node-level category.
                successor_data = cpg.get(successor_nid)

                field_categories = successor_data.setdefault(
                    "pii_field_categories",
                    {},
                )

                field_categories[field_name] = (
                    self._field_categories.get(
                        field_name,
                        "UNKNOWN",
                    )
                )

                worklist.append(state)

                propagation_steps += 1

        logger.debug(
            "Taint propagation completed with %d propagation steps",
            propagation_steps,
        )

        return new_nodes

    # ─── Step 2: collect confirmed source-to-sink flows ───────────────────────

    def _collect_flows(self, cpg: CPG) -> list[TaintFlow]:
        """
        Find every tainted sink and reconstruct a representative data-flow
        path for each originating PII source.
        """

        flows: list[TaintFlow] = []

        # The data-flow-only graph is the same for every path query, so it
        # is built once here (it used to be rebuilt for every flow).
        self._flow_graph = self._build_flow_graph(cpg)

        # Prevent duplicate flows.
        seen_flows: set[tuple[str, int, int]] = set()

        for sink_nid in cpg.sinks():

            sink_data = cpg.get(sink_nid)

            tainted_fields = set(
                sink_data.get("pii_fields", set())
            )

            if not tainted_fields:
                continue

            sink_flows: list[TaintFlow] = []

            for field_name in sorted(tainted_fields):

                source_nodes = self._field_sources.get(
                    field_name,
                    set(),
                )

                for source_nid in source_nodes:

                    flow_key = (
                        field_name,
                        source_nid,
                        sink_nid,
                    )

                    if flow_key in seen_flows:
                        continue

                    path = self._find_taint_path(
                        cpg,
                        source_nid,
                        sink_nid,
                    )

                    if path is None:
                        continue

                    seen_flows.add(flow_key)

                    if self._overwritten_before_sink(cpg, path):
                        continue

                    pii_category = (
                        self._field_categories.get(
                            field_name,
                            "UNKNOWN",
                        )
                    )

                    sanitised = self._path_has_sanitiser(
                        cpg,
                        path,
                    )

                    consent_checked = self._path_has_guard(
                        cpg,
                        path,
                    )

                    retention_checked = self._path_has_retention_marker(
                        cpg,
                        path,
                    )

                    sink_kind = sink_data.get(
                        "sink_kind",
                        SinkKind.UNKNOWN,
                    )

                    source_program = cpg.get(source_nid).get(
                        "program",
                        "",
                    )

                    sink_flows.append(
                        TaintFlow(
                            pii_field=field_name,
                            pii_category=pii_category,

                            source_nid=source_nid,
                            sink_nid=sink_nid,

                            sink_kind=sink_kind,
                            sink_program=sink_data.get(
                                "program",
                                "",
                            ),
                            sink_file=sink_data.get(
                                "file",
                                "",
                            ),
                            sink_line=sink_data.get(
                                "line",
                                0,
                            ),

                            path=path,

                            source_program=source_program,

                            sanitised=sanitised,
                            consent_checked=consent_checked,
                            retention_checked=retention_checked,
                            **self._path_boundaries(cpg, path),
                        )
                    )

            # De-duplicate flows to this sink: if one flow's source
            # node lies on the path of another (more upstream) flow
            # to the same sink, both describe the same physical data
            # movement — e.g. CUST-SSN moved into WS-AUDIT-SSN before
            # a write, where WS-AUDIT-SSN also independently matches a
            # PII name pattern. Keep only the more original/upstream
            # source rather than reporting the same disclosure twice.
            dominated: set[int] = set()

            for i, fi in enumerate(sink_flows):
                for j, fj in enumerate(sink_flows):
                    if i == j:
                        continue
                    if fj.source_nid in fi.path:
                        dominated.add(j)

            for idx, flow in enumerate(sink_flows):
                if idx not in dominated:
                    flows.append(flow)

        return flows

    # ─── Taint-path reconstruction ────────────────────────────────────────────

    @staticmethod
    def _build_flow_graph(cpg: CPG) -> nx.DiGraph:
        """Graph of taint-carrying edges only (same insertion order as the CPG)."""
        flow_graph = nx.DiGraph()
        for src, dst, edge_data in cpg.G.edges(data=True):
            if edge_data.get("kind") in _TAINT_EDGES:
                flow_graph.add_edge(src, dst)
        return flow_graph

    @staticmethod
    def _path_boundaries(cpg: CPG, path: list[int]) -> dict:
        """
        programs_crossed: programs along *path* in order (consecutive repeats
        collapsed); boundaries: one {"from", "to", "edge", "transfer"} per
        step where the program changes, naming the edge that carried it.
        """
        programs: list[str] = []
        boundaries: list[dict] = []
        prev_prog = None
        for i, nid in enumerate(path):
            prog = cpg.get(nid).get("program", "")
            if prev_prog is not None and prog != prev_prog:
                edge = None
                for data in (cpg.G.get_edge_data(path[i - 1], nid) or {}).values():
                    if data.get("kind") in _TAINT_EDGES:
                        edge = data
                        break
                # Line of the transferring statement in the *from* program
                # (CALL / LINK / XCTL / RETURN edges carry it; a queue or
                # file edge starts at the WRITE statement node itself).
                line = (edge or {}).get("line") or 0
                if not line and edge and edge.get("kind") == EdgeKind.FILE_IO:
                    line = cpg.get(path[i - 1]).get("line", 0) or 0
                # A RETURN edge carries the caller's CALL/LINK line, which is
                # in the program returned *to*.
                at = prog if edge and edge.get("kind") == EdgeKind.RETURN else prev_prog
                boundaries.append({
                    "from": prev_prog,
                    "to": prog,
                    "at": at,
                    "line": line,
                    "edge": edge["kind"].name if edge else "?",
                    "transfer": (edge or {}).get("transfer")
                                or (edge or {}).get("operation")
                                or (edge["kind"].name if edge else "?"),
                })
            if not programs or programs[-1] != prog:
                programs.append(prog)
            prev_prog = prog
        return {"programs_crossed": programs, "boundaries": boundaries}

    def _find_taint_path(
        self,
        cpg: CPG,
        source_nid: int,
        sink_nid: int,
    ) -> Optional[list[int]]:
        """
        Find a representative path using ONLY taint-carrying edges.

        This is deliberately different from:

            nx.shortest_path(cpg.G, ...)

        because the full CPG also contains AST and CFG edges that do not
        automatically represent movement of personal data.
        """

        if source_nid == sink_nid:
            return [source_nid]

        flow_graph = getattr(self, "_flow_graph", None)
        if flow_graph is None:
            flow_graph = self._flow_graph = self._build_flow_graph(cpg)

        if (
            source_nid not in flow_graph
            or sink_nid not in flow_graph
        ):
            return None

        try:

            path = nx.shortest_path(
                flow_graph,
                source_nid,
                sink_nid,
            )

        except (
            nx.NetworkXNoPath,
            nx.NodeNotFound,
        ):
            return None

        # The plain shortest path ignores calling context: it may enter a
        # callee from one caller and RETURN into a different caller (e.g.
        # LGTESTP2 -LINK-> LGAPOL01 -RETURN-> LGTESTP1), a path no execution
        # can take. Keep it when realizable (so existing paths are unchanged);
        # otherwise search for the shortest realizable path.
        if not self._path_realizable(cpg, path):
            path = self._find_realizable_path(cpg, source_nid, sink_nid)
            if path is None:
                return None

        if len(path) - 1 > self._cutoff:
            return None

        return path

    # ─── Calling-context check (realizable paths) ─────────────────────────────

    _CTX_DEPTH = 3  # call-stack entries remembered; older ones are dropped

    def _edge_ctx_ops(self, cpg: CPG, u: int, v: int) -> list[tuple]:
        """
        What the taint-carrying edges u -> v do to the call stack:
          ("keep",)        same program, or no program change
          ("push", prog)   enter a callee that returns to *prog*
                           (CALL USING, CICS LINK COMMAREA)
          ("ret", prog)    RETURN into *prog*
          ("clear",)       one-way transfer (XCTL, RETURN TRANSID, files,
                           queues): the receiver may return to any caller
        """
        cache = self.__dict__.setdefault("_ctx_ops_cache", {})
        key = (u, v)
        if key in cache:
            return cache[key]
        pu = cpg.get(u).get("program", "")
        pv = cpg.get(v).get("program", "")
        ops: set[tuple] = set()
        for data in (cpg.G.get_edge_data(u, v) or {}).values():
            kind = data.get("kind")
            if kind not in _TAINT_EDGES:
                continue
            if pu == pv:
                ops.add(("keep",))
            elif kind == EdgeKind.RETURN:
                ops.add(("ret", pv))
            elif data.get("transfer") not in (None, "LINK"):
                ops.add(("clear",))                      # XCTL, RETURN TRANSID, ...
            elif (kind == EdgeKind.CALL
                  or data.get("transfer") == "LINK"
                  or str(data.get("operation", "")).startswith("CALL USING")):
                ops.add(("push", pu))
            else:
                ops.add(("clear",))
        result = sorted(ops)
        cache[key] = result
        return result

    def _step_ctx(self, stack: tuple, op: tuple) -> Optional[tuple]:
        """New call stack after *op*, or None if the step is not realizable."""
        if op[0] == "keep":
            return stack
        if op[0] == "clear":
            return ()
        if op[0] == "push":
            return (stack + (op[1],))[-self._CTX_DEPTH:]
        # ret: an empty stack means the data started inside the callee (or
        # the context was forgotten), so it may return to any caller.
        if not stack:
            return ()
        if stack[-1] == op[1]:
            return stack[:-1]
        return None

    def _path_realizable(self, cpg: CPG, path: list[int]) -> bool:
        stacks = {()}
        for u, v in zip(path, path[1:]):
            nxt = set()
            for st in stacks:
                for op in self._edge_ctx_ops(cpg, u, v):
                    ns = self._step_ctx(st, op)
                    if ns is not None:
                        nxt.add(ns)
            if not nxt:
                return False
            stacks = nxt
        return True

    def _find_realizable_path(
        self,
        cpg: CPG,
        source_nid: int,
        sink_nid: int,
    ) -> Optional[list[int]]:
        """Breadth-first search over (node, call stack) states."""
        flow_graph = self._flow_graph
        start = (source_nid, ())
        parent: dict[tuple, Optional[tuple]] = {start: None}
        frontier = [start]
        depth = 0
        while frontier and depth < self._cutoff:
            depth += 1
            nxt_frontier = []
            for state in frontier:
                node, stack = state
                for succ in flow_graph.successors(node):
                    for op in self._edge_ctx_ops(cpg, node, succ):
                        ns = self._step_ctx(stack, op)
                        if ns is None:
                            continue
                        nstate = (succ, ns)
                        if nstate in parent:
                            continue
                        parent[nstate] = state
                        if succ == sink_nid:
                            path = [succ]
                            cur = state
                            while cur is not None:
                                path.append(cur[0])
                                cur = parent[cur]
                            return path[::-1]
                        nxt_frontier.append(nstate)
            frontier = nxt_frontier
        return None

    # ─── Path metadata ────────────────────────────────────────────────────────

    def _path_has_sanitiser(
        self,
        cpg: CPG,
        path: list[int],
    ) -> bool:
        """
        Return True when the representative flow path contains a recognised
        sanitisation or de-identification operation.
        """

        for nid in path[1:-1]:

            if cpg.get(nid).get("is_sanitiser"):
                return True

        return False

    def _path_has_guard(
        self,
        cpg: CPG,
        path: list[int],
    ) -> bool:
        """
        Return True when the representative flow path contains a recognised
        privacy/consent/access-control guard.

        The GDPR rule layer must still determine whether that guard is
        semantically sufficient for the particular article being evaluated.
        """

        for nid in path[1:-1]:

            if cpg.get(nid).get("is_guard"):
                return True

        # A guard IF is rarely ON the data path: it controls the statement
        # that moves or outputs the data. Count it when the sink statement,
        # or the statement behind every data-movement edge of a path step,
        # sits in the THEN branch of a guard IF.
        guarded = self._guarded_statements(cpg)
        if path[-1] in guarded:
            return True
        for u, v in zip(path, path[1:]):
            stmts = [d.get("stmt_nid")
                     for d in (cpg.G.get_edge_data(u, v) or {}).values()
                     if d.get("kind") == EdgeKind.PDG]
            if stmts and all(s is not None and s in guarded for s in stmts):
                return True

        return False

    def _guarded_statements(self, cpg: CPG) -> set[int]:
        """Statement nodes inside the THEN branch of a guard IF (cached)."""
        cached = getattr(self, "_guarded_cache", None)
        if cached is not None and cached[0] is cpg:
            return cached[1]
        out: set[int] = set()
        for nid, data in cpg.G.nodes(data=True):
            if data.get("kind") != NodeKind.IF or not data.get("is_guard"):
                continue
            stack = [v for _, v, d in cpg.G.out_edges(nid, data=True)
                     if d.get("kind") == EdgeKind.AST and d.get("branch") == "THEN"]
            while stack:
                n = stack.pop()
                if n in out:
                    continue
                out.add(n)
                stack.extend(v for _, v, d in cpg.G.out_edges(n, data=True)
                             if d.get("kind") == EdgeKind.AST)
        self._guarded_cache = (cpg, out)
        return out

    def _overwritten_before_sink(self, cpg: CPG, path: list[int]) -> bool:
        """
        Strong update on straight-line code: the field that carries the data
        into the sink statement is fully overwritten with a literal (e.g.
        ``MOVE ALL '*' TO BUF``) between its last write and the sink, so the
        personal data never reaches the sink. Walks back along CFG edges
        while there is exactly one predecessor; stops at the first other
        statement that names the field, so only a certain kill counts.
        """
        if len(path) < 2:
            return False
        field = cpg.get(path[-2])
        if field.get("kind") != NodeKind.DATA_ITEM:
            return False
        name = str(field.get("field_name") or "").upper()
        if not name:
            return False
        name_re = re.compile(rf"(?<![A-Z0-9-]){re.escape(name)}(?![A-Z0-9-])")
        node = path[-1]
        for _ in range(200):
            preds = [u for u, _, d in cpg.G.in_edges(node, data=True)
                     if d.get("kind") == EdgeKind.CFG]
            if len(preds) != 1:
                return False
            node = preds[0]
            data = cpg.get(node)
            stmt = data.get("stmt")
            if stmt is None:
                return False
            if isinstance(stmt, MoveStmt):
                dests = [d.upper() for d in stmt.destinations]
                if name in dests:
                    return _is_literal_operand(stmt.source)
                if name_re.search(str(stmt.source).upper()) or \
                   any(name_re.search(d) for d in dests):
                    return False        # partial (ref-mod) or read: stop
                continue
            text = str(getattr(stmt, "raw_text", "") or stmt).upper()
            if name_re.search(text):
                return False
        return False

    def _path_has_retention_marker(
        self,
        cpg: CPG,
        path: list[int],
    ) -> bool:
        """
        Return True when the representative flow path contains a
        recognised retention/expiry marker (e.g. a purge routine or a
        RETENTION-DATE-style field) — used for Art. 5(1)(e) storage
        limitation.
        """

        for nid in path[1:-1]:

            if cpg.get(nid).get("is_retention_marker"):
                return True

            # A record on the path that carries its own expiry/retention
            # field (a sibling of the personal data, reached through
            # CONTAINS child -> group) is written with its retention period.
            for child, _, data in cpg.G.in_edges(nid, data=True):
                if (data.get("kind") == EdgeKind.CONTAINS
                        and cpg.get(child).get("is_retention_marker")):
                    return True

        return False