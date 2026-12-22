#!/usr/bin/env python3
r"""
debug_taint.py

Create a reduced COBCheck CPG and an interactive HTML viewer.

Example (PowerShell):
    python evaluation\tools\debug_taint.py `
        --input .\runs\genapp-eval\scores\cpg\cpg.json `
        --output-dir .\runs\genapp-eval\debug-75D7DB `
        --programs LGTESTC1 GZ75D7DB

Then:
    start .\runs\genapp-eval\debug-75D7DB\debug_cpg.html
"""

import argparse
import json
from pathlib import Path
from html import escape


def get_node_id(node):
    if not isinstance(node, dict):
        return None
    if "id" in node:
        return node["id"]
    attrs = node.get("attributes")
    if isinstance(attrs, dict) and "id" in attrs:
        return attrs["id"]
    return None


def get_node_attributes(node):
    if not isinstance(node, dict):
        return {}
    attrs = node.get("attributes")
    return attrs if isinstance(attrs, dict) else node


def get_node_program(node):
    value = get_node_attributes(node).get("program")
    return str(value).upper() if value is not None else None


def get_edge_endpoint(edge, keys):
    if not isinstance(edge, dict):
        return None
    for key in keys:
        if key in edge:
            return edge[key]
    attrs = edge.get("attributes")
    if isinstance(attrs, dict):
        for key in keys:
            if key in attrs:
                return attrs[key]
    return None


def get_edge_source(edge):
    return get_edge_endpoint(edge, ("source", "src", "from", "source_id", "src_id"))


def get_edge_target(edge):
    return get_edge_endpoint(edge, ("target", "dst", "to", "target_id", "dst_id"))


def get_edge_type(edge):
    if not isinstance(edge, dict):
        return ""
    attrs = edge.get("attributes")
    containers = [attrs, edge] if isinstance(attrs, dict) else [edge]
    for container in containers:
        for key in ("kind", "type", "label", "edge_type"):
            if key in container and container[key] is not None:
                return str(container[key])
    return ""


def find_graph_containers(data):
    if not isinstance(data, dict):
        raise ValueError("CPG JSON root must be an object.")

    node_keys = ("nodes", "Nodes", "vertices")
    edge_keys = ("edges", "Edges", "links")

    nodes_key = next((k for k in node_keys if isinstance(data.get(k), list)), None)
    edges_key = next((k for k in edge_keys if isinstance(data.get(k), list)), None)

    if nodes_key is None:
        raise ValueError(
            "Could not find a node array. Top-level keys: "
            + ", ".join(map(str, data.keys()))
        )
    if edges_key is None:
        raise ValueError(
            "Could not find an edge array. Top-level keys: "
            + ", ".join(map(str, data.keys()))
        )
    return nodes_key, edges_key



def edge_type_upper(edge):
    return get_edge_type(edge).strip().upper()


def is_dfg_edge(edge):
    t = edge_type_upper(edge)
    return t.startswith("DFG_") or t == "PII_FLOWS_TO"


def is_synthetic_pii_edge(edge):
    return edge_type_upper(edge) == "PII_FLOWS_TO"


def node_field_name(node):
    attrs = get_node_attributes(node)
    for key in ("field_name", "name", "field", "variable"):
        value = attrs.get(key)
        if value not in (None, ""):
            return str(value)
    return ""


def compute_taint_overlay(nodes, edges, seed_query):
    """Compute taint reachability over actual DFG edges.

    PII_FLOWS_TO edges are retained as explicit analysis evidence, but the
    visual taint path is reconstructed from the underlying DFG_* edges so
    intermediate MOVE/CALL nodes remain visible.
    """
    node_by_id = {str(get_node_id(n)): n for n in nodes if get_node_id(n) is not None}
    query = seed_query.upper()

    seeds = []
    for node in nodes:
        attrs = get_node_attributes(node)
        haystack = " ".join([
            node_field_name(node),
            str(attrs.get("stmt", "")),
            str(attrs.get("raw_text", "")),
            str(attrs.get("name", "")),
        ]).upper()
        if query and query in haystack:
            # Prefer actual DATA_ITEM nodes for the seed.
            if str(attrs.get("kind", "")).upper() == "DATA_ITEM" and query in haystack:
                seeds.append(get_node_id(node))

    # If an exact field-name match exists, discard broader text matches.
    exact = [nid for nid in seeds if node_field_name(node_by_id[str(nid)]).upper() == query]
    if exact:
        seeds = exact

    adjacency = {}
    dfg_edge_ids = {}
    pii_edge_ids = set()
    for i, edge in enumerate(edges):
        src = get_edge_source(edge)
        dst = get_edge_target(edge)
        if src is None or dst is None:
            continue
        sid, tid = str(src), str(dst)
        et = edge_type_upper(edge)
        eid = f"edge-{i}"
        if et == "PII_FLOWS_TO":
            pii_edge_ids.add(eid)
        if et.startswith("DFG_"):
            adjacency.setdefault(sid, []).append((tid, eid, et))
            dfg_edge_ids[eid] = (sid, tid, et)

    # BFS: reconstruct the actual DFG taint paths from every seed.
    reachable = set(str(x) for x in seeds)
    parent = {}
    queue = list(reachable)
    while queue:
        cur = queue.pop(0)
        for nxt, eid, et in adjacency.get(cur, []):
            if nxt not in reachable:
                reachable.add(nxt)
                parent[nxt] = (cur, eid, et)
                queue.append(nxt)

    taint_path_edges = set()
    # The BFS tree gives one concrete path to every reachable node.
    for nid in reachable:
        cur = nid
        while cur not in {str(x) for x in seeds} and cur in parent:
            prev, eid, _ = parent[cur]
            taint_path_edges.add(eid)
            cur = prev

    # Explicit PII_FLOWS_TO edges whose endpoints are in the DFG-reachable
    # region are evidence that the analysis itself marked that propagation.
    explicit_pii = set()
    for i, edge in enumerate(edges):
        if edge_type_upper(edge) != "PII_FLOWS_TO":
            continue
        src = get_edge_source(edge)
        dst = get_edge_target(edge)
        if src is None or dst is None:
            continue
        if str(src) in reachable or str(dst) in reachable:
            explicit_pii.add(f"edge-{i}")

    return {
        "seed_ids": [str(x) for x in seeds],
        "reachable_ids": sorted(reachable),
        "taint_path_edges": sorted(taint_path_edges),
        "explicit_pii_edges": sorted(explicit_pii),
    }


def make_html(nodes, edges, output_path, programs, taint):
    """Generate a self-contained interactive viewer."""

    html_nodes = []
    for node in nodes:
        node_id = get_node_id(node)
        if node_id is None:
            continue

        attrs = get_node_attributes(node)
        kind = str(attrs.get("kind", "UNKNOWN"))
        program = str(attrs.get("program", ""))
        line = attrs.get("line", "")
        field = str(attrs.get("field_name", ""))

        label_parts = [str(node_id), kind]
        if field:
            label_parts.append(field)
        if program:
            label_parts.append(program)
        if line != "":
            label_parts.append(f"line {line}")

        searchable = json.dumps(node, ensure_ascii=False).lower()
        title = "<pre>" + escape(json.dumps(node, indent=2, ensure_ascii=False)) + "</pre>"

        html_nodes.append({
            "id": node_id,
            "label": "\\n".join(label_parts),
            "title": title,
            "searchText": searchable,
        })

    html_edges = []
    for index, edge in enumerate(edges):
        source = get_edge_source(edge)
        target = get_edge_target(edge)
        if source is None or target is None:
            continue
        edge_id = f"edge-{index}"
        html_edges.append({
            "id": edge_id,
            "from": source,
            "to": target,
            "label": get_edge_type(edge),
            "edgeType": get_edge_type(edge),
            "isTaintPath": edge_id in set(taint["taint_path_edges"]),
            "isExplicitPII": edge_id in set(taint["explicit_pii_edges"]),
        })

    nodes_json = json.dumps(html_nodes, ensure_ascii=False, separators=(",", ":"))
    edges_json = json.dumps(html_edges, ensure_ascii=False, separators=(",", ":"))
    programs_json = json.dumps(programs, ensure_ascii=False)
    taint_json = json.dumps(taint, ensure_ascii=False)

    # IMPORTANT: This is NOT an f-string. Therefore JavaScript braces do not
    # need Python f-string escaping.
    template = r'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>COBCheck Debug CPG</title>
<script src="https://unpkg.com/vis-network/standalone/umd/vis-network.min.js"></script>
<style>
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; width: 100%; height: 100%; font-family: Arial, Helvetica, sans-serif; overflow: hidden; }
#toolbar { height: 64px; background: #202124; color: white; display: flex; align-items: center; gap: 8px; padding: 8px 14px; }
#title { font-size: 18px; font-weight: 600; margin-right: 12px; white-space: nowrap; }
#searchBox { width: 340px; height: 38px; padding: 0 12px; border: 1px solid #777; border-radius: 5px; background: #303134; color: white; font-size: 14px; outline: none; }
#searchBox:focus { border-color: #8ab4f8; }
button { height: 38px; padding: 0 14px; border: none; border-radius: 5px; background: #3c4043; color: white; cursor: pointer; font-size: 13px; }
button:hover { background: #5f6368; }
#searchButton { background: #1a73e8; }
#searchButton:hover { background: #1765cc; }
#matchCount { font-size: 13px; color: #c7c7c7; margin-left: 8px; white-space: nowrap; }
#network { width: 100%; height: calc(100% - 64px); border: 1px solid #ddd; }
#searchInfo { position: absolute; top: 74px; left: 15px; padding: 8px 12px; background: rgba(32,33,36,.92); color: white; border-radius: 5px; font-size: 12px; display: none; z-index: 10; max-width: 500px; }
</style>
</head>
<body>
<div id="toolbar">
  <div id="title">COBCheck Debug CPG</div>
  <input id="searchBox" type="text" placeholder="Search node, e.g. CA-DOB">
  <button id="searchButton">Search</button>
  <button id="clearButton">Clear</button>
  <button id="fitButton">Fit</button>
  <button id="taintButton">Show Taint</button>
  <div id="matchCount"></div>
</div>
<div id="searchInfo"></div>
<div id="network"></div>
<script>
const originalNodes = __NODES_JSON__;
const originalEdges = __EDGES_JSON__;
const programs = __PROGRAMS_JSON__;
const taint = __TAINT_JSON__;

const nodes = new vis.DataSet(originalNodes);
const edges = new vis.DataSet(originalEdges);
const container = document.getElementById("network");

const options = {
  physics: {
    enabled: true,
    stabilization: { enabled: true, iterations: 500 },
    barnesHut: {
      gravitationalConstant: -5000,
      centralGravity: 0.2,
      springLength: 150,
      springConstant: 0.04,
      damping: 0.09
    }
  },
  nodes: {
    shape: "box",
    margin: { top: 8, right: 10, bottom: 8, left: 10 },
    font: { size: 12, face: "Arial" },
    borderWidth: 1,
    color: {
      background: "#ffffff",
      border: "#555555",
      highlight: { background: "#fff200", border: "#ff0000" }
    }
  },
  edges: {
    arrows: { to: { enabled: true, scaleFactor: 0.6 } },
    font: { size: 9, align: "middle" },
    smooth: { enabled: true, type: "dynamic" },
    color: { color: "#999999", highlight: "#ff0000", hover: "#ff0000" }
  },
  interaction: {
    hover: true,
    navigationButtons: true,
    keyboard: true,
    zoomView: true,
    dragView: true
  }
};

const network = new vis.Network(container, { nodes, edges }, options);

const TAINT_NODE_COLOR = "#ffd54f";
const TAINT_SEED_COLOR = "#ff7043";
const TAINT_EDGE_COLOR = "#d32f2f";
const PII_EDGE_COLOR = "#8e24aa";

function applyTaintView() {
  const seedSet = new Set(taint.seed_ids.map(String));
  const taintSet = new Set(taint.reachable_ids.map(String));
  const pathEdgeSet = new Set(taint.taint_path_edges);
  const piiEdgeSet = new Set(taint.explicit_pii_edges);

  nodes.update(originalNodes.map(node => {
    const id = String(node.id);
    const seed = seedSet.has(id);
    const isTainted = taintSet.has(id);
    return {
      id: node.id,
      color: seed
        ? { background: TAINT_SEED_COLOR, border: "#b71c1c" }
        : isTainted
          ? { background: TAINT_NODE_COLOR, border: "#8d6e00" }
          : { background: "#eeeeee", border: "#cccccc" },
      borderWidth: seed ? 4 : (isTainted ? 3 : 1),
      font: { color: isTainted ? "#000000" : "#999999", size: isTainted ? 12 : 10 }
    };
  }));

  edges.update(originalEdges.map(edge => {
    if (pathEdgeSet.has(edge.id)) {
      return {
        id: edge.id,
        color: { color: TAINT_EDGE_COLOR, highlight: TAINT_EDGE_COLOR },
        width: 5,
        arrows: { to: { enabled: true, scaleFactor: 0.9 } },
        font: { color: TAINT_EDGE_COLOR, size: 11, bold: true }
      };
    }
    if (piiEdgeSet.has(edge.id)) {
      return {
        id: edge.id,
        color: { color: PII_EDGE_COLOR, highlight: PII_EDGE_COLOR },
        width: 3,
        dashes: [6, 4],
        arrows: { to: { enabled: true, scaleFactor: 0.8 } },
        font: { color: PII_EDGE_COLOR, size: 10, bold: true }
      };
    }
    return {
      id: edge.id,
      color: { color: "#dddddd", highlight: "#dddddd" },
      width: 1,
      font: { color: "#999999", size: 8 }
    };
  }));

  const focus = [...taintSet];
  if (focus.length) {
    network.fit({ nodes: focus, animation: { duration: 700, easingFunction: "easeInOutQuad" } });
  }
}

network.once("stabilizationIterationsDone", () => {
  applyTaintView();
});

const searchBox = document.getElementById("searchBox");
const searchButton = document.getElementById("searchButton");
const clearButton = document.getElementById("clearButton");
const fitButton = document.getElementById("fitButton");
const taintButton = document.getElementById("taintButton");
const matchCount = document.getElementById("matchCount");
const searchInfo = document.getElementById("searchInfo");

function searchGraph() {
  const query = searchBox.value.trim().toLowerCase();

  if (!query) {
    clearSearch();
    return;
  }

  const matches = originalNodes
    .filter(node => (node.searchText || "").includes(query))
    .map(node => node.id);

  if (matches.length === 0) {
    matchCount.textContent = "0 matches";
    searchInfo.textContent = `No matching nodes for: ${searchBox.value}`;
    searchInfo.style.display = "block";
    return;
  }

  const matchSet = new Set(matches.map(String));

  nodes.update(originalNodes.map(node => {
    const matched = matchSet.has(String(node.id));
    return {
      id: node.id,
      color: matched
        ? { background: "#fff200", border: "#ff0000" }
        : { background: "#eeeeee", border: "#cccccc" },
      borderWidth: matched ? 4 : 1,
      font: matched
        ? { color: "#000000", size: 13, bold: true }
        : { color: "#999999", size: 11 }
    };
  }));

  const connectedEdgeIds = originalEdges
    .filter(edge =>
      matchSet.has(String(edge.from)) ||
      matchSet.has(String(edge.to))
    )
    .map(edge => edge.id);

  const connectedSet = new Set(connectedEdgeIds);

  edges.update(originalEdges.map(edge => {
    const connected = connectedSet.has(edge.id);
    return {
      id: edge.id,
      color: connected
        ? { color: "#ff0000", highlight: "#ff0000" }
        : { color: "#dddddd", highlight: "#dddddd" },
      width: connected ? 4 : 1,
      font: connected ? { color: "#ff0000", size: 10 } : { color: "#999999", size: 9 }
    };
  }));

  matchCount.textContent = `${matches.length} ${matches.length === 1 ? "match" : "matches"}`;
  searchInfo.textContent = `Found ${matches.length} matching node(s) for: ${searchBox.value}`;
  searchInfo.style.display = "block";

  network.fit({
    nodes: matches,
    animation: { duration: 700, easingFunction: "easeInOutQuad" }
  });
}

function clearSearch() {
  nodes.update(originalNodes.map(node => ({
    id: node.id,
    color: { background: "#ffffff", border: "#555555" },
    borderWidth: 1,
    font: { color: "#000000", size: 12 }
  })));

  edges.update(originalEdges.map(edge => ({
    id: edge.id,
    color: { color: "#999999", highlight: "#ff0000" },
    width: 1,
    font: { color: "#999999", size: 9 }
  })));

  searchBox.value = "";
  matchCount.textContent = "";
  searchInfo.style.display = "none";
}

function fitGraph() {
  network.fit({ animation: { duration: 500, easingFunction: "easeInOutQuad" } });
}

searchButton.addEventListener("click", searchGraph);
clearButton.addEventListener("click", clearSearch);
fitButton.addEventListener("click", fitGraph);
taintButton.addEventListener("click", applyTaintView);
searchBox.addEventListener("keydown", event => {
  if (event.key === "Enter") searchGraph();
  if (event.key === "Escape") clearSearch();
});

network.on("doubleClick", params => {
  if (!params.nodes.length) return;
  const id = params.nodes[0];
  const node = originalNodes.find(n => String(n.id) === String(id));
  if (node) {
    console.log("Selected CPG node:", node);
    searchBox.value = String(
      node.field_name ||
      node.attributes?.field_name ||
      node.id
    );
  }
});

console.log("COBCheck Debug CPG loaded");
console.log("Programs:", programs);
console.log("Nodes:", originalNodes.length);
console.log("Edges:", originalEdges.length);
console.log("Taint seeds:", taint.seed_ids);
console.log("Tainted nodes:", taint.reachable_ids.length);
console.log("Taint path edges:", taint.taint_path_edges.length);
console.log("Explicit PII_FLOWS_TO edges:", taint.explicit_pii_edges.length);
</script>
</body>
</html>
'''

    html = template.replace("__NODES_JSON__", nodes_json)
    html = html.replace("__EDGES_JSON__", edges_json)
    html = html.replace("__PROGRAMS_JSON__", programs_json)
    html = html.replace("__TAINT_JSON__", taint_json)

    output_path.write_text(html, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(
        description="Create a filtered COBCheck CPG and interactive HTML viewer."
    )
    parser.add_argument("--input", required=True, help="Path to original cpg.json")
    parser.add_argument("--output-dir", required=True, help="Directory for generated files")
    parser.add_argument("--programs", nargs="+", required=True, help="Programs to retain")
    parser.add_argument("--seed", default="CA-DOB", help="PII seed field/name to trace, default: CA-DOB")
    args = parser.parse_args()

    input_path = Path(args.input)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    programs = {p.upper() for p in args.programs}

    if not input_path.exists():
        raise FileNotFoundError(f"Input CPG does not exist: {input_path}")

    print("=" * 70)
    print("COBCHECK DEBUG CPG VIEWER")
    print("=" * 70)
    print(f"Input: {input_path}")
    print("Programs:")
    for program in sorted(programs):
        print(f"  {program}")

    with input_path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    nodes_key, edges_key = find_graph_containers(data)
    nodes = data[nodes_key]
    edges = data[edges_key]

    print(f"Original nodes: {len(nodes):,}")
    print(f"Original edges: {len(edges):,}")

    selected_nodes = []
    selected_ids = set()
    program_counts = {}

    for node in nodes:
        program = get_node_program(node)
        if program in programs:
            selected_nodes.append(node)
            node_id = get_node_id(node)
            if node_id is not None:
                selected_ids.add(str(node_id))
            program_counts[program] = program_counts.get(program, 0) + 1

    selected_edges = []
    for edge in edges:
        source = get_edge_source(edge)
        target = get_edge_target(edge)
        if source is None or target is None:
            continue
        if str(source) in selected_ids and str(target) in selected_ids:
            selected_edges.append(edge)

    taint = compute_taint_overlay(selected_nodes, selected_edges, args.seed)

    reduced = dict(data)
    reduced[nodes_key] = selected_nodes
    reduced[edges_key] = selected_edges

    json_path = output_dir / "debug_cpg.json"
    html_path = output_dir / "debug_cpg.html"

    json_path.write_text(
        json.dumps(reduced, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    make_html(
        selected_nodes,
        selected_edges,
        html_path,
        sorted(programs),
        taint,
    )

    print("\nSelected nodes by program:")
    for program in sorted(program_counts):
        print(f"  {program}: {program_counts[program]:,}")

    print("\nTAINT TRACE")
    print("-" * 70)
    print(f"Seed query       : {args.seed}")
    print(f"Seed nodes       : {len(taint['seed_ids'])}")
    print(f"Tainted nodes    : {len(taint['reachable_ids'])}")
    print(f"Taint path edges : {len(taint['taint_path_edges'])}")
    print(f"PII_FLOWS_TO     : {len(taint['explicit_pii_edges'])}")

    print("\nRESULT")
    print("-" * 70)
    print(f"Nodes: {len(nodes):,} -> {len(selected_nodes):,}")
    print(f"Edges: {len(edges):,} -> {len(selected_edges):,}")
    print(f"JSON : {json_path}")
    print(f"HTML : {html_path}")
    print("\nOpen with:")
    print(f"  start \"{html_path}\"")
    print("=" * 70)


if __name__ == "__main__":
    main()
    