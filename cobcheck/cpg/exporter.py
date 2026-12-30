"""
cobcheck/cpg/exporter.py
─────────────────────────
Export a built CPG for inspection:

    <out_dir>/cpg.json   {"nodes": [{"id", "attributes"}],
                          "edges": [{"source", "target", "attributes"}]}
    <out_dir>/cpg.html   standalone summary viewer (no external assets)

The JSON layout is the one read by evaluation/tools/debug_*.py, which
render a filtered interactive graph for chosen programs. Node/edge
attributes are made JSON-safe: enums -> name, sets -> sorted list, AST
statement objects -> their source text (or class name).
"""

from __future__ import annotations

import html
import json
from collections import Counter
from enum import Enum
from pathlib import Path
from typing import Any

from .graph_model import CPG


def _safe(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Enum):
        return value.name
    if isinstance(value, (set, frozenset)):
        return sorted(_safe(v) for v in value)
    if isinstance(value, (list, tuple)):
        return [_safe(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _safe(v) for k, v in value.items()}
    text = getattr(value, "text", None)
    if isinstance(text, str):
        return text
    return type(value).__name__


def cpg_to_dict(cpg: CPG) -> dict:
    nodes = [
        {"id": nid, "attributes": {"id": nid, **{k: _safe(v) for k, v in data.items()}}}
        for nid, data in cpg.G.nodes(data=True)
    ]
    edges = [
        {"source": u, "target": v, "attributes": {k: _safe(x) for k, x in data.items()}}
        for u, v, data in cpg.G.edges(data=True)
    ]
    return {"summary": cpg.summary(), "nodes": nodes, "edges": edges}


def _summary_html(data: dict) -> str:
    s = data["summary"]
    by_prog = Counter(n["attributes"].get("program") or "?" for n in data["nodes"])
    by_kind = Counter(n["attributes"].get("kind") or "?" for n in data["nodes"])
    by_edge = Counter(e["attributes"].get("kind") or "?" for e in data["edges"])

    def table(title: str, counts: Counter) -> str:
        rows = "".join(f"<tr><td>{html.escape(str(k))}</td><td>{v}</td></tr>"
                       for k, v in counts.most_common())
        return f"<h2>{html.escape(title)}</h2><table><tr><th>name</th><th>count</th></tr>{rows}</table>"

    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'><title>COBCheck CPG</title>"
        "<style>body{font-family:sans-serif;margin:2em}table{border-collapse:collapse;"
        "margin-bottom:1.5em}td,th{border:1px solid #ccc;padding:2px 8px;text-align:left}</style>"
        "</head><body><h1>COBCheck CPG</h1>"
        f"<p>{s['nodes']} nodes, {s['edges']} edges, {s['sources']} sources, "
        f"{s['sinks']} sinks, {s['tainted']} tainted.</p>"
        "<p>For an interactive graph of selected programs run "
        "<code>python evaluation/tools/debug_specific.py --input cpg.json "
        "--output-dir out --programs PROGA PROGB</code>.</p>"
        + table("Edges by kind", by_edge)
        + table("Nodes by kind", by_kind)
        + table("Nodes by program", by_prog)
        + "</body></html>"
    )


def export_cpg(cpg: CPG, out_dir: str | Path) -> dict[str, str]:
    """Write cpg.json and cpg.html into *out_dir*; return their paths."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    data = cpg_to_dict(cpg)

    json_path = out / "cpg.json"
    html_path = out / "cpg.html"
    json_path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    html_path.write_text(_summary_html(data), encoding="utf-8")
    return {"json": str(json_path), "html": str(html_path)}
