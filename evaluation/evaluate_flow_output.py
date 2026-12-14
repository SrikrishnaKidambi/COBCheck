#!/usr/bin/env python3
"""Evaluate COBCheck flow-only findings against the flow-only injection manifest.

Positive injections are scored as detected/missed. Negative candidates are
reported separately and are NOT treated as verified negatives; therefore this
script does not report definitive FP/TN, specificity, or precision.
"""
import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path


def read_jsonl(path):
    records = []
    with path.open("r", encoding="utf-8-sig") as handle:
        for line_no, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no}: invalid JSON: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"{path}:{line_no}: record is not a JSON object")
            records.append(obj)
    return records


def norm(value):
    if value is None:
        return ""
    value = str(value).strip().upper().replace("\\", "/")
    return re.sub(r"\s+", "", value)


def program(value):
    value = norm(value).rsplit("/", 1)[-1]
    for ext in (".CBL", ".COB"):
        if value.endswith(ext):
            value = value[:-len(ext)]
    return value


def int_or_none(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def sink_kind_matches(expected, actual):
    expected, actual = norm(expected), norm(actual)
    return not expected or not actual or expected == actual or expected in actual or actual in expected


def matches(case, flow, tolerance):
    expected_field = norm(case.get("source_field"))
    actual_field = norm(flow.get("pii_field"))
    if expected_field and actual_field and expected_field != actual_field:
        if expected_field not in actual_field and actual_field not in expected_field:
            return False

    for case_key, flow_key in (
        ("source_program", "source_program"),
        ("sink_program", "sink_program"),
    ):
        expected, actual = program(case.get(case_key)), program(flow.get(flow_key))
        if expected and actual != expected:
            return False

    expected_line = int_or_none(case.get("sink_line"))
    actual_line = int_or_none(flow.get("sink_line"))
    if expected_line is not None:
        if actual_line is None or abs(expected_line - actual_line) > tolerance:
            return False

    if not sink_kind_matches(case.get("sink_kind"), flow.get("sink_kind")):
        return False
    return True


def evaluate_cases(cases, flows, tolerance):
    details = []
    matched_indices = set()
    for case in cases:
        found = [
            i for i, flow in enumerate(flows)
            if matches(case, flow, tolerance)
        ]
        matched_indices.update(found)
        details.append({
            "case_id": case.get("case_id"),
            "label": case.get("label"),
            "kind": case.get("kind"),
            "source_field": case.get("source_field"),
            "source_program": case.get("source_program"),
            "sink_program": case.get("sink_program"),
            "sink_line": case.get("sink_line"),
            "sink_kind": case.get("sink_kind"),
            "matched": bool(found),
            "matching_flow_count": len(found),
            "matching_flow_indices": found,
            "validation_status": case.get("validation_status"),
        })
    return details, matched_indices


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate deterministic flow output against a flow-only manifest."
    )
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--findings", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--tolerance", type=int, default=5)
    args = parser.parse_args()

    if args.tolerance < 0:
        parser.error("--tolerance must be >= 0")

    manifest_path, findings_path, out_path = map(
        Path, (args.manifest, args.findings, args.out)
    )
    try:
        manifest = read_jsonl(manifest_path)
        report = json.loads(findings_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if not isinstance(report, dict) or not isinstance(report.get("flows"), list):
        print("ERROR: findings JSON must contain a 'flows' list.", file=sys.stderr)
        return 2
    flows = [flow for flow in report["flows"] if isinstance(flow, dict)]

    positives = [
        row for row in manifest
        if row.get("label") == "positive" and row.get("expected_flow") is True
    ]
    negatives = [
        row for row in manifest
        if row.get("label") == "negative_candidate" and row.get("expected_flow") is False
    ]
    other = [
        row for row in manifest
        if row not in positives and row not in negatives
    ]

    if not positives:
        labels = dict(Counter(str(row.get("label")) for row in manifest))
        print("ERROR: no records with label='positive' and expected_flow=true.", file=sys.stderr)
        print(f"Labels found: {labels}", file=sys.stderr)
        return 2

    pos_details, pos_indices = evaluate_cases(positives, flows, args.tolerance)
    neg_details, neg_indices = evaluate_cases(negatives, flows, args.tolerance)
    detected = sum(row["matched"] for row in pos_details)
    missed = len(positives) - detected
    recall = detected / len(positives)
    neg_matched = sum(row["matched"] for row in neg_details)

    result = {
        "benchmark": "flow-only injection benchmark",
        "arm": report.get("arm"),
        "programs_analysed_count": len(report.get("programs_analysed", [])),
        "pii_fields_found": report.get("pii_fields_found"),
        "reported_total_flows": report.get("total_flows", len(flows)),
        "flows_list_length": len(flows),
        "sink_line_tolerance": args.tolerance,
        "positive_injection_results": {
            "total": len(positives),
            "detected": detected,
            "missed": missed,
            "recall": recall,
            "recall_percent": round(100 * recall, 2),
            "cases": pos_details,
        },
        "negative_candidate_results_unverified": {
            "total": len(negatives),
            "candidate_sites_with_matching_flow": neg_matched,
            "candidate_sites_without_matching_flow": len(negatives) - neg_matched,
            "interpretation": (
                "Candidates are not semantically verified ground-truth negatives. "
                "Do not treat these counts as FP/TN or use them to claim precision/specificity."
            ),
            "cases": neg_details,
        },
        "unclassified_manifest_records": len(other),
        "distinct_flow_indices_matching_positive_cases": len(pos_indices),
        "distinct_flow_indices_matching_negative_candidate_sites": len(neg_indices),
        "limitations": [
            "The benchmark is small; report counts as well as percentages.",
            "Line-tolerance matching may associate a nearby flow with an injection; inspect case-level matches.",
            "Negative candidates require semantic validation before definitive false-positive metrics can be calculated.",
        ],
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print("Flow-only benchmark evaluation complete")
    print(f"  Findings flows                  : {len(flows)}")
    print(f"  Positive injections             : {len(positives)}")
    print(f"  Positive detected (TP)          : {detected}")
    print(f"  Positive missed (FN)            : {missed}")
    print(f"  Positive recall                 : {result['positive_injection_results']['recall_percent']}%")
    print(f"  Negative candidates (unverified) : {len(negatives)}")
    print(f"  Candidate sites with flow match : {neg_matched}")
    print("  Note: candidate negatives are not counted as FP/TN.")
    print(f"  Results written to              : {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
