#!/usr/bin/env python3
"""
debug_missed.py

Trace every MISSED injected violation through the evaluation artifacts.

Usage:
    python evaluation/tools/debug_missed.py --eval-dir .\runs\genapp-eval

Outputs:
    scores/missed_debug.txt
    scores/missed_debug.json
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception as e:
        print(f"[WARN] Could not read JSON: {path} ({e})")
        return None


def load_jsonl(path: Path):
    rows = []
    try:
        for line in path.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except Exception:
                    pass
    except Exception as e:
        print(f"[WARN] Could not read JSONL: {path} ({e})")
    return rows


def norm(s: Any) -> str:
    if s is None:
        return ""
    return str(s).upper().replace("\\", "/").strip()


def flatten_strings(obj: Any, prefix=""):
    """
    Recursively return (path, value) pairs for all scalar values.
    Useful because the exact JSON schemas may evolve.
    """
    out = []

    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            out.extend(flatten_strings(v, p))

    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            p = f"{prefix}[{i}]"
            out.extend(flatten_strings(v, p))

    else:
        out.append((prefix, obj))

    return out


def contains_text(obj: Any, needles):
    """
    Search recursively for any needle in any scalar JSON value.
    """
    needles = [norm(x) for x in needles if x]
    for _, value in flatten_strings(obj):
        value_n = norm(value)
        for needle in needles:
            if needle and needle in value_n:
                return True
    return False


def get_values(obj: Any, wanted_keys):
    """
    Recursively collect values whose key matches wanted_keys.
    """
    wanted = {x.lower() for x in wanted_keys}
    result = []

    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items():
                if str(k).lower() in wanted:
                    result.append(v)
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(obj)
    return result


def first_value(obj: Any, keys, default=None):
    vals = get_values(obj, keys)
    return vals[0] if vals else default


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------

def load_manifest(eval_dir: Path):
    path = eval_dir / "manifest.jsonl"
    rows = load_jsonl(path)

    result = {}

    for row in rows:
        iid = (
            row.get("injection_id")
            or row.get("inj_id")
            or row.get("id")
        )

        if iid:
            result[str(iid)] = row

    return result


# ---------------------------------------------------------------------------
# Miss extraction
# ---------------------------------------------------------------------------

def extract_misses(diff_report):
    """
    Try several possible schemas for diff_report.json.

    Returns a list of dictionaries containing at least:
        injection_id
        scenario
        program
        field
        line
    """

    misses = []

    if diff_report is None:
        return misses

    # ---------------------------------------------------------------
    # Case 1:
    # {
    #   "missed": [...]
    # }
    # ---------------------------------------------------------------
    candidates = []

    if isinstance(diff_report, dict):
        for key in (
            "missed",
            "MISSED",
            "missed_injections",
            "missed_violations",
        ):
            value = diff_report.get(key)
            if isinstance(value, list):
                candidates.extend(value)

    # ---------------------------------------------------------------
    # Case 2: recursively locate objects containing "MISSED"
    # ---------------------------------------------------------------
    if not candidates:

        def walk(x):
            if isinstance(x, dict):
                for k, v in x.items():
                    if "miss" in str(k).lower() and isinstance(v, list):
                        candidates.extend(v)
                    walk(v)

            elif isinstance(x, list):
                for v in x:
                    walk(v)

        walk(diff_report)

    # ---------------------------------------------------------------
    # Normalize each candidate
    # ---------------------------------------------------------------

    for item in candidates:

        if isinstance(item, str):
            iid = item
            misses.append({
                "injection_id": iid,
            })
            continue

        if not isinstance(item, dict):
            continue

        iid = (
            item.get("injection_id")
            or item.get("inj_id")
            or item.get("id")
            or item.get("injection")
        )

        scenario = (
            item.get("scenario")
            or item.get("scenario_id")
            or item.get("rule")
        )

        program = (
            item.get("program")
            or item.get("program_id")
        )

        field = (
            item.get("field")
            or item.get("pii_field")
        )

        line = (
            item.get("line")
            or item.get("line_start")
        )

        misses.append({
            "injection_id": iid,
            "scenario": scenario,
            "program": program,
            "field": field,
            "line": line,
            "raw": item,
        })

    return misses


# ---------------------------------------------------------------------------
# If diff_report does not expose misses cleanly, derive them from manifest
# and scores/findings.
# ---------------------------------------------------------------------------

def derive_misses_from_scores(eval_dir, manifest, findings):
    """
    Fallback.

    An injection is considered missed if we cannot find its injection ID
    inside the findings JSON.
    """

    misses = []

    for iid, manifest_row in manifest.items():

        # Compliant twins are not violations.
        if manifest_row.get("is_compliant_twin"):
            continue

        predicted = manifest_row.get("predicted_articles", [])
        if not predicted:
            continue

        if contains_text(findings, [iid]):
            continue

        sites = manifest_row.get("sites", [])

        primary = None
        for site in sites:
            if site.get("role") == "primary":
                primary = site
                break

        if primary is None and sites:
            primary = sites[0]

        program = (
            primary.get("program_id")
            if primary
            else None
        )

        line = (
            primary.get("line_start")
            if primary
            else None
        )

        misses.append({
            "injection_id": iid,
            "scenario": manifest_row.get("scenario_id"),
            "program": program,
            "field": manifest_row.get("pii_field"),
            "line": line,
        })

    return misses


# ---------------------------------------------------------------------------
# Source lookup
# ---------------------------------------------------------------------------

def source_file(eval_dir: Path, program: str):
    if not program:
        return None

    program = str(program).upper()

    root = eval_dir / "injected"

    if not root.exists():
        return None

    for p in root.rglob("*.cbl"):
        if p.stem.upper() == program:
            return p

    return None


def source_context(path: Path, line: int | None, radius=4):
    if not path or not path.exists():
        return []

    try:
        lines = path.read_text(
            encoding="utf-8",
            errors="replace"
        ).splitlines()
    except Exception:
        return []

    if not line:
        return []

    try:
        line = int(line)
    except Exception:
        return []

    start = max(1, line - radius)
    end = min(len(lines), line + radius)

    result = []

    for n in range(start, end + 1):
        result.append({
            "line": n,
            "text": lines[n - 1],
        })

    return result


# ---------------------------------------------------------------------------
# CPG analysis
# ---------------------------------------------------------------------------

def load_cpg(eval_dir: Path):
    path = eval_dir / "scores" / "cpg" / "cpg.json"

    data = load_json(path)

    if data is None:
        return [], []

    if isinstance(data, dict):
        nodes = (
            data.get("nodes")
            or data.get("Nodes")
            or []
        )

        edges = (
            data.get("edges")
            or data.get("Edges")
            or []
        )

        return nodes, edges

    return [], []


def node_attrs(node):
    if not isinstance(node, dict):
        return {}

    attrs = node.get("attributes")

    if isinstance(attrs, dict):
        return attrs

    return node


def node_matches_program(attrs, program):
    if not program:
        return True

    p = norm(program)

    candidates = [
        attrs.get("program"),
        attrs.get("program_id"),
    ]

    return any(
        p == norm(x) or p in norm(x)
        for x in candidates
        if x
    )


def node_matches_field(attrs, field):
    if not field:
        return False

    f = norm(field)

    candidates = [
        attrs.get("field_name"),
        attrs.get("name"),
        attrs.get("variable"),
        attrs.get("target"),
        attrs.get("stmt"),
        attrs.get("raw_text"),
        attrs.get("into_field"),
        attrs.get("record_name"),
    ]

    return any(
        f in norm(x)
        for x in candidates
        if x
    )


def node_matches_line(attrs, line, tolerance=5):
    if not line:
        return True

    try:
        line = int(line)
    except Exception:
        return True

    for key in (
        "line",
        "line_start",
        "source_line",
    ):
        value = attrs.get(key)

        if value is None:
            continue

        try:
            return abs(int(value) - line) <= tolerance
        except Exception:
            pass

    return True


def find_cpg_nodes(nodes, program, field, line):
    """
    Find:
      1. exact field nodes
      2. nearby statement nodes
      3. relevant sink nodes
    """

    field_nodes = []
    nearby_nodes = []
    sink_nodes = []

    for node in nodes:

        attrs = node_attrs(node)

        if not node_matches_program(attrs, program):
            continue

        if node_matches_field(attrs, field):
            field_nodes.append({
                "id": node.get("id"),
                "attributes": attrs,
            })

        if node_matches_line(attrs, line, tolerance=5):
            nearby_nodes.append({
                "id": node.get("id"),
                "attributes": attrs,
            })

        if attrs.get("is_sink"):
            if node_matches_field(attrs, field):
                sink_nodes.append({
                    "id": node.get("id"),
                    "attributes": attrs,
                })

    return field_nodes, nearby_nodes, sink_nodes


# ---------------------------------------------------------------------------
# Edge analysis
# ---------------------------------------------------------------------------

def edge_endpoint(edge, keys):
    for key in keys:
        if key in edge:
            return edge[key]
    return None


def analyze_edges(edges, field_nodes, nearby_nodes):
    field_ids = {
        x["id"]
        for x in field_nodes
        if x.get("id") is not None
    }

    nearby_ids = {
        x["id"]
        for x in nearby_nodes
        if x.get("id") is not None
    }

    relevant = []

    for edge in edges:

        if not isinstance(edge, dict):
            continue

        src = edge_endpoint(
            edge,
            ("source", "src", "from", "source_id")
        )

        dst = edge_endpoint(
            edge,
            ("target", "dst", "to", "target_id")
        )

        if src in field_ids or dst in field_ids:
            relevant.append(edge)

        elif src in nearby_ids or dst in nearby_ids:
            relevant.append(edge)

    return relevant


# ---------------------------------------------------------------------------
# Findings/rule analysis
# ---------------------------------------------------------------------------

def find_related_findings(findings, program, field, line, scenario, iid):
    """
    Return findings that appear related to this injection.

    We deliberately use several signals instead of assuming one schema.
    """

    results = []

    if not isinstance(findings, (dict, list)):
        return results

    # Convert arbitrary JSON into candidate objects.
    candidates = []

    def walk(x):
        if isinstance(x, dict):

            # A dict that looks like a finding.
            keys = {str(k).lower() for k in x.keys()}

            finding_keys = {
                "rule",
                "rule_id",
                "finding",
                "message",
                "line",
                "program",
                "file",
                "severity",
            }

            if keys & finding_keys:
                candidates.append(x)

            for v in x.values():
                walk(v)

        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(findings)

    for item in candidates:

        score = 0

        if iid and contains_text(item, [iid]):
            score += 10

        if scenario and contains_text(item, [scenario]):
            score += 5

        if program and contains_text(item, [program]):
            score += 3

        if field and contains_text(item, [field]):
            score += 3

        if line and contains_text(item, [str(line)]):
            score += 2

        if score > 0:
            results.append({
                "score": score,
                "finding": item,
            })

    results.sort(
        key=lambda x: x["score"],
        reverse=True
    )

    return results[:20]


# ---------------------------------------------------------------------------
# Injection source inspection
# ---------------------------------------------------------------------------

def inspect_injection_source(
    eval_dir,
    program,
    field,
    line,
    iid
):
    path = source_file(eval_dir, program)

    context = source_context(path, line)

    full_text = ""

    if path and path.exists():
        try:
            full_text = path.read_text(
                encoding="utf-8",
                errors="replace"
            )
        except Exception:
            pass

    # Search for injection-specific companion program.
    companion = None

    if iid:
        companion_name = f"gz{iid[-6:].lower()}"

        for p in (eval_dir / "injected").rglob("*.cbl"):
            if p.stem.lower() == companion_name:
                companion = p
                break

    return {
        "file": str(path) if path else None,
        "context": context,
        "companion": str(companion) if companion else None,
        "field_occurrences": (
            full_text.upper().count(str(field).upper())
            if field else 0
        ),
    }


# ---------------------------------------------------------------------------
# Root-cause classification
# ---------------------------------------------------------------------------

def classify_root_cause(
    injection_source,
    field_nodes,
    nearby_nodes,
    sink_nodes,
    edges,
    related_findings,
):
    if not injection_source.get("file"):
        return "SOURCE FILE NOT FOUND"

    if not injection_source.get("context"):
        return "INJECTION LINE NOT FOUND IN SOURCE"

    if not field_nodes:
        if not nearby_nodes:
            return "NO CPG NODE NEAR INJECTION"

        return "FIELD NOT REPRESENTED AS CPG DATA_ITEM"

    # Check PII metadata.
    pii_present = False

    for node in field_nodes:
        attrs = node["attributes"]

        pii_fields = attrs.get("pii_fields")
        pii_categories = attrs.get("pii_categories")

        if pii_fields:
            pii_present = True

        if pii_categories:
            pii_present = True

    if not pii_present:
        return "PII CLASSIFICATION MISSING"

    # If there is a sink but no edge, likely data-flow issue.
    if sink_nodes and not edges:
        return "RELEVANT SINK EXISTS BUT NO RELATED CPG EDGE"

    # If there are no related findings, rule did not produce a finding.
    if not related_findings:
        return "NO MATCHING RULE FINDING"

    return "FINDING EXISTS — CHECK EVALUATOR MATCHING"


# ---------------------------------------------------------------------------
# Pretty printing
# ---------------------------------------------------------------------------

def format_attrs(attrs):
    interesting = (
        "kind",
        "stmt",
        "program",
        "file",
        "line",
        "field_name",
        "section",
        "picture",
        "copybook",
        "pii_fields",
        "pii_categories",
        "is_source",
        "source_kind",
        "is_sink",
        "sink_kind",
        "is_sanitiser",
        "is_guard",
        "is_retention_marker",
        "operation",
        "target",
        "raw_text",
    )

    result = []

    for key in interesting:
        if key in attrs:
            result.append(
                f"        {key}: {attrs[key]}"
            )

    return "\n".join(result)


def render_report(results):
    lines = []

    lines.append("=" * 100)
    lines.append("COBCHECK MISSED-INJECTION DEBUG REPORT")
    lines.append("=" * 100)
    lines.append("")

    for i, r in enumerate(results, 1):

        lines.append("-" * 100)
        lines.append(
            f"[{i}] {r['injection_id']}  "
            f"{r.get('scenario', '')}"
        )
        lines.append("-" * 100)

        lines.append(
            f"Program : {r.get('program')}"
        )
        lines.append(
            f"Field   : {r.get('field')}"
        )
        lines.append(
            f"Line    : {r.get('line')}"
        )

        lines.append("")
        lines.append(
            f"ROOT CAUSE: {r['root_cause']}"
        )

        # -----------------------------------------------------------
        # Source
        # -----------------------------------------------------------

        src = r["source"]

        lines.append("")
        lines.append("SOURCE")
        lines.append(
            f"  File: {src.get('file')}"
        )

        for x in src.get("context", []):
            marker = ">>>" if x["line"] == r.get("line") else "   "
            lines.append(
                f"  {marker} {x['line']:>5}: {x['text']}"
            )

        # -----------------------------------------------------------
        # CPG field nodes
        # -----------------------------------------------------------

        lines.append("")
        lines.append(
            f"CPG FIELD NODES: {len(r['field_nodes'])}"
        )

        for node in r["field_nodes"][:10]:
            lines.append(
                f"  Node {node.get('id')}"
            )
            lines.append(
                format_attrs(node["attributes"])
            )

        # -----------------------------------------------------------
        # Nearby nodes
        # -----------------------------------------------------------

        lines.append("")
        lines.append(
            f"CPG NEARBY NODES: {len(r['nearby_nodes'])}"
        )

        for node in r["nearby_nodes"][:15]:
            attrs = node["attributes"]

            lines.append(
                f"  Node {node.get('id')} "
                f"[{attrs.get('kind')}] "
                f"line={attrs.get('line')}"
            )

            stmt = (
                attrs.get("stmt")
                or attrs.get("raw_text")
                or ""
            )

            if stmt:
                lines.append(
                    f"      stmt: {stmt}"
                )

        # -----------------------------------------------------------
        # Sink nodes
        # -----------------------------------------------------------

        lines.append("")
        lines.append(
            f"RELEVANT SINK NODES: {len(r['sink_nodes'])}"
        )

        for node in r["sink_nodes"][:10]:
            attrs = node["attributes"]

            lines.append(
                f"  Node {node.get('id')} "
                f"kind={attrs.get('kind')} "
                f"sink_kind={attrs.get('sink_kind')}"
            )

        # -----------------------------------------------------------
        # Edges
        # -----------------------------------------------------------

        lines.append("")
        lines.append(
            f"RELATED CPG EDGES: {len(r['edges'])}"
        )

        for edge in r["edges"][:20]:
            lines.append(
                f"  {edge}"
            )

        # -----------------------------------------------------------
        # Findings
        # -----------------------------------------------------------

        lines.append("")
        lines.append(
            f"RELATED FINDINGS: {len(r['related_findings'])}"
        )

        for finding in r["related_findings"][:10]:
            lines.append(
                f"  similarity score: {finding['score']}"
            )
            lines.append(
                f"  {json.dumps(finding['finding'], indent=2)}"
            )

        # -----------------------------------------------------------
        # Companion
        # -----------------------------------------------------------

        if src.get("companion"):
            lines.append("")
            lines.append(
                f"COMPANION: {src['companion']}"
            )

        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():

    parser = argparse.ArgumentParser(
        description="Debug missed COBCheck injected violations"
    )

    parser.add_argument(
        "--eval-dir",
        required=True,
        help="Evaluation directory, e.g. .\\runs\\genapp-eval",
    )

    args = parser.parse_args()

    eval_dir = Path(args.eval_dir).resolve()

    if not eval_dir.exists():
        raise SystemExit(
            f"ERROR: evaluation directory does not exist: {eval_dir}"
        )

    print(f"[1/7] Loading manifest...")
    manifest = load_manifest(eval_dir)

    print(f"      Manifest injections: {len(manifest)}")

    print(f"[2/7] Loading diff report...")
    diff_report = load_json(
        eval_dir / "scores" / "diff_report.json"
    )

    misses = extract_misses(diff_report)

    print(f"      Misses found in diff report: {len(misses)}")

    print(f"[3/7] Loading findings...")
    findings = load_json(
        eval_dir / "scores" / "findings_full.json"
    )

    print(f"[4/7] Loading CPG...")
    nodes, edges = load_cpg(eval_dir)

    print(
        f"      CPG nodes: {len(nodes)}"
    )
    print(
        f"      CPG edges: {len(edges)}"
    )

    # If diff_report didn't expose the misses directly.
    if not misses:

        print(
            "[INFO] Could not extract misses directly from "
            "diff_report.json."
        )

        print(
            "[INFO] Deriving misses from manifest + findings..."
        )

        misses = derive_misses_from_scores(
            eval_dir,
            manifest,
            findings,
        )

    results = []

    print(
        f"[5/7] Debugging {len(misses)} missed injections..."
    )

    for miss in misses:

        iid = miss.get("injection_id")

        m = manifest.get(str(iid), {})

        scenario = (
            miss.get("scenario")
            or m.get("scenario_id")
        )

        field = (
            miss.get("field")
            or m.get("pii_field")
        )

        program = miss.get("program")

        line = miss.get("line")

        # Manifest contains the authoritative injection sites.
        sites = m.get("sites", [])

        primary = None

        for site in sites:
            if site.get("role") == "primary":
                primary = site
                break

        if primary is None and sites:
            primary = sites[0]

        if primary:

            if not program:
                program = primary.get("program_id")

            if not line:
                line = primary.get("line_start")

        source = inspect_injection_source(
            eval_dir,
            program,
            field,
            line,
            iid,
        )

        field_nodes, nearby_nodes, sink_nodes = find_cpg_nodes(
            nodes,
            program,
            field,
            line,
        )

        related_edges = analyze_edges(
            edges,
            field_nodes,
            nearby_nodes,
        )

        related_findings = find_related_findings(
            findings,
            program,
            field,
            line,
            scenario,
            iid,
        )

        root_cause = classify_root_cause(
            source,
            field_nodes,
            nearby_nodes,
            sink_nodes,
            related_edges,
            related_findings,
        )

        results.append({
            "injection_id": iid,
            "scenario": scenario,
            "program": program,
            "field": field,
            "line": line,

            "manifest": m,

            "source": source,

            "field_nodes": field_nodes,
            "nearby_nodes": nearby_nodes,
            "sink_nodes": sink_nodes,

            "edges": related_edges,

            "related_findings": related_findings,

            "root_cause": root_cause,
        })

    # ---------------------------------------------------------------
    # Write JSON
    # ---------------------------------------------------------------

    print("[6/7] Writing JSON report...")

    scores_dir = eval_dir / "scores"
    scores_dir.mkdir(parents=True, exist_ok=True)

    json_path = scores_dir / "missed_debug.json"

    json_path.write_text(
        json.dumps(
            results,
            indent=2,
            default=str,
        ),
        encoding="utf-8",
    )

    # ---------------------------------------------------------------
    # Write human-readable report
    # ---------------------------------------------------------------

    print("[7/7] Writing readable report...")

    txt_path = scores_dir / "missed_debug.txt"

    txt_path.write_text(
        render_report(results),
        encoding="utf-8",
    )

    print("")
    print("=" * 80)
    print("DONE")
    print("=" * 80)
    print(
        f"Debug JSON : {json_path}"
    )
    print(
        f"Debug TXT  : {txt_path}"
    )
    print("")
    print("Root-cause summary:")

    counts = {}

    for r in results:
        cause = r["root_cause"]
        counts[cause] = counts.get(cause, 0) + 1

    for cause, count in sorted(
        counts.items(),
        key=lambda x: (-x[1], x[0])
    ):
        print(
            f"  {count:>3}  {cause}"
        )


if __name__ == "__main__":
    main()