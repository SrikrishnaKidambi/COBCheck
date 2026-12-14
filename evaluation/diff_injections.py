#!/usr/bin/env python3
"""
diff_injections.py
==================

Compare injected GDPR violations recorded in manifest.jsonl against
COBCheck findings.

Reports:
    1. DETECTED
       An injected violation has at least one COBCheck finding whose
       source/sink location matches the injection.

    2. MISSED
       No COBCheck finding could be associated with the injection.

    3. DETECTED BUT WRONG RULE
       COBCheck detected activity associated with the injection, but
       none of the detected rules correspond to the rule(s) expected
       by the injection.

    4. CORRECT RULE DETECTION
       COBCheck detected the injection and at least one expected rule.

    5. EXTRA / NATIVE
       COBCheck findings that could not be associated with any injected
       violation.

Matching strategy
-----------------
Primary matching uses:

    program + source/sink line range

with configurable tolerance.

The PII field is additionally used as a consistency signal where
available, but is NOT required because some COBCheck findings may
represent the source and sink differently from the injection manifest.

This script supports both the older manifest schema:

    article_cite

and the newer schema:

    predicted_articles

Usage
-----

python evaluation/diff_injections.py ^
    --manifest runs\\genapp-eval\\manifest.jsonl ^
    --findings runs\\genapp-eval\\scores\\findings_full.json ^
    --tolerance 5

Optional:

    --all
        Include compliant twins in the report.

    --json-output runs\\genapp-eval\\diff_report.json
        Write machine-readable evaluation results.

    --verbose
        Print matched COBCheck finding IDs for every injection.
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path


# =====================================================================
# Loading
# =====================================================================

def load_manifest(path: str) -> list[dict]:
    p = Path(path)

    if not p.exists():
        raise FileNotFoundError(f"Manifest not found: {p}")

    records = []

    for line_no, line in enumerate(
        p.read_text(encoding="utf-8").splitlines(),
        start=1,
    ):
        if not line.strip():
            continue

        try:
            records.append(json.loads(line))
        except json.JSONDecodeError as e:
            raise ValueError(
                f"Invalid JSON in manifest at line {line_no}: {e}"
            ) from e

    return records


def load_findings(path: str) -> list[dict]:
    p = Path(path)

    if not p.exists():
        raise FileNotFoundError(f"Findings file not found: {p}")

    data = json.loads(p.read_text(encoding="utf-8"))

    if isinstance(data, dict) and "violations" in data:
        return data["violations"]

    if isinstance(data, list):
        return data

    raise ValueError(
        f"Unrecognised findings format: {p}. "
        "Expected a list or an object containing 'violations'."
    )


# =====================================================================
# Manifest helpers
# =====================================================================

def injection_id(inj: dict) -> str:
    return str(
        inj.get("injection_id")
        or inj.get("case_id")
        or inj.get("id")
        or "<unknown>"
    )


def scenario_id(inj: dict) -> str:
    return str(
        inj.get("scenario_id")
        or inj.get("case_id")
        or "<unknown>"
    )


def predicted_articles(inj: dict) -> list[str]:
    """
    Supports both old and new manifest schemas.
    """

    articles = inj.get("predicted_articles")

    if articles:
        if isinstance(articles, list):
            return [str(x) for x in articles]
        return [str(articles)]

    article_cite = inj.get("article_cite")

    if article_cite:
        return [
            x.strip()
            for x in str(article_cite).split(";")
            if x.strip()
        ]

    primary = inj.get("primary_article")

    if primary:
        return [str(primary)]

    return []


def article_text(inj: dict) -> str:
    return "; ".join(predicted_articles(inj))


def expected_rules(inj: dict) -> set[str]:
    """
    Supports:
        informational_rule_guess
        expected_rules
        rule_ids
        rule_id
    """

    candidates = []

    for key in (
        "informational_rule_guess",
        "expected_rules",
        "rule_ids",
    ):
        value = inj.get(key)

        if isinstance(value, list):
            candidates.extend(value)
        elif value:
            candidates.append(value)

    value = inj.get("rule_id")

    if isinstance(value, list):
        candidates.extend(value)
    elif value:
        candidates.append(value)

    return {
        str(x).strip()
        for x in candidates
        if str(x).strip()
    }


def injection_field(inj: dict) -> str:
    """
    Supports the different manifest generations.
    """

    for key in (
        "pii_field",
        "source_field",
    ):
        value = inj.get(key)

        if value:
            return str(value)

    identifiers = inj.get("injected_identifiers")

    if isinstance(identifiers, list) and identifiers:
        return str(identifiers[0])

    return ""


def is_compliant_twin(inj: dict) -> bool:
    return bool(inj.get("is_compliant_twin", False))


# =====================================================================
# Finding helpers
# =====================================================================

def finding_id(finding: dict) -> str:
    return str(
        finding.get("violation_id")
        or finding.get("id")
        or f"finding-{id(finding)}"
    )


def finding_rule(finding: dict) -> str:
    return str(
        finding.get("rule_id")
        or ""
    ).strip()


def finding_article(finding: dict) -> str:
    return str(
        finding.get("gdpr_article")
        or finding.get("article")
        or ""
    ).strip()


def finding_field(finding: dict) -> str:
    return str(
        finding.get("pii_field")
        or finding.get("source_field")
        or ""
    ).strip()


def normalise_program(value) -> str:
    if value is None:
        return ""

    return str(value).strip().upper()


def finding_locs(finding: dict) -> list[tuple[str, int, str]]:
    """
    Return:

        (program, line, side)

    for source and sink.
    """

    locations = []

    for side in ("source", "sink"):
        block = finding.get(side) or {}

        program = normalise_program(
            block.get("program")
        )

        try:
            line = int(block.get("line") or 0)
        except (TypeError, ValueError):
            line = 0

        if program and line > 0:
            locations.append(
                (program, line, side)
            )

    return locations


# =====================================================================
# Injection site helpers
# =====================================================================

def injection_sites(inj: dict) -> list[dict]:
    """
    Normalise sites from different manifest generations.
    """

    sites = inj.get("sites")

    if isinstance(sites, list):
        return sites

    # Older/newer manifests may only expose a sink location.
    program = (
        inj.get("program_id")
        or inj.get("program")
        or ""
    )

    sink_line = inj.get("sink_line")

    if program and sink_line:
        try:
            line = int(sink_line)
        except (TypeError, ValueError):
            line = 0

        if line > 0:
            return [
                {
                    "program_id": program,
                    "line_start": line,
                    "line_end": line,
                    "role": "primary",
                }
            ]

    return []


def site_program(site: dict) -> str:
    return normalise_program(
        site.get("program_id")
        or site.get("program")
        or ""
    )


def site_lines(site: dict) -> tuple[int, int]:
    """
    Obtain the line range of an injection site.
    """

    start = (
        site.get("line_start")
        or site.get("line")
        or site.get("sink_line")
        or 0
    )

    end = (
        site.get("line_end")
        or start
        or 0
    )

    try:
        start = int(start)
    except (TypeError, ValueError):
        start = 0

    try:
        end = int(end)
    except (TypeError, ValueError):
        end = start

    return start, end


# =====================================================================
# Matching
# =====================================================================

def location_match(
    finding: dict,
    injection: dict,
    tolerance: int,
) -> list[dict]:
    """
    Return detailed location matches.

    A finding matches an injection if at least one source/sink location
    belongs to the same program and falls within the injection site
    range +/- tolerance.

    We keep the details because the evaluation report should make it
    possible to inspect why a finding was associated with an injection.
    """

    matches = []

    for site in injection_sites(injection):

        program = site_program(site)

        if not program:
            continue

        start, end = site_lines(site)

        if start <= 0:
            continue

        low = max(1, start - tolerance)
        high = end + tolerance

        for fp, fl, side in finding_locs(finding):

            if fp != program:
                continue

            if low <= fl <= high:

                matches.append(
                    {
                        "site_program": program,
                        "site_start": start,
                        "site_end": end,
                        "finding_program": fp,
                        "finding_line": fl,
                        "finding_side": side,
                    }
                )

    return matches


def field_compatible(
    finding: dict,
    injection: dict,
) -> bool:
    """
    Field compatibility is deliberately soft.

    If either side has no field information, return True.

    If both have fields, accept exact or case-insensitive equality.

    We do NOT require this for a match because some COBCheck findings
    can identify the source field differently from the injector.
    """

    expected = injection_field(injection)
    actual = finding_field(finding)

    if not expected or not actual:
        return True

    return expected.upper() == actual.upper()


def match_finding(
    finding: dict,
    injection: dict,
    tolerance: int,
) -> dict | None:
    """
    Return a match record if the finding belongs to the injection.
    """

    locations = location_match(
        finding,
        injection,
        tolerance,
    )

    if not locations:
        return None

    return {
        "finding_id": finding_id(finding),
        "rule_id": finding_rule(finding),
        "article": finding_article(finding),
        "pii_field": finding_field(finding),
        "location_matches": locations,
        "field_compatible": field_compatible(
            finding,
            injection,
        ),
    }


# =====================================================================
# Formatting
# =====================================================================

def fmt(value, width: int) -> str:
    value = "" if value is None else str(value)
    return value[:width].ljust(width)


def site_display(inj: dict) -> str:
    sites = injection_sites(inj)

    if not sites:
        return "N/A"

    parts = []

    for site in sites:
        program = site_program(site)
        start, end = site_lines(site)

        if start == end:
            parts.append(
                f"{program}:{start}"
            )
        else:
            parts.append(
                f"{program}:{start}-{end}"
            )

    return ",".join(parts)


def finding_display(finding: dict) -> str:
    parts = []

    for program, line, side in finding_locs(finding):
        parts.append(
            f"{program}:{line}({side})"
        )

    return ",".join(parts)


# =====================================================================
# Main evaluation
# =====================================================================

def main():

    ap = argparse.ArgumentParser(
        description=(
            "Compare injected GDPR violations against COBCheck findings."
        )
    )

    ap.add_argument(
        "--manifest",
        required=True,
        help="Path to manifest.jsonl",
    )

    ap.add_argument(
        "--findings",
        required=True,
        help="Path to findings_full.json",
    )

    ap.add_argument(
        "--tolerance",
        type=int,
        default=5,
        help="Line matching tolerance (default: 5)",
    )

    ap.add_argument(
        "--all",
        action="store_true",
        help=(
            "Include compliant twins in the report. "
            "Default: only predicted violations."
        ),
    )

    ap.add_argument(
        "--json-output",
        default=None,
        help="Optional path for machine-readable evaluation report.",
    )

    ap.add_argument(
        "--verbose",
        action="store_true",
        help="Print matched finding IDs and details.",
    )

    args = ap.parse_args()

    # ---------------------------------------------------------------
    # Load
    # ---------------------------------------------------------------

    manifest = load_manifest(
        args.manifest
    )

    findings = load_findings(
        args.findings
    )

    # ---------------------------------------------------------------
    # Select injections
    # ---------------------------------------------------------------

    if args.all:

        injections = manifest

    else:

        injections = [
            inj
            for inj in manifest
            if predicted_articles(inj)
            and not is_compliant_twin(inj)
        ]

    # ---------------------------------------------------------------
    # Evaluate
    # ---------------------------------------------------------------

    detected = []
    missed = []

    # Mapping:
    #
    # injection_id -> list of match records

    injection_matches = {}

    # IDs of findings associated with at least one injection

    matched_finding_ids = set()

    for inj in injections:

        matches = []

        for finding in findings:

            result = match_finding(
                finding,
                inj,
                args.tolerance,
            )

            if result is not None:

                matches.append(
                    {
                        "finding": finding,
                        "match": result,
                    }
                )

                matched_finding_ids.add(
                    finding_id(finding)
                )

        iid = injection_id(inj)

        injection_matches[iid] = matches

        if matches:

            detected.append(
                (inj, matches)
            )

        else:

            missed.append(
                inj
            )

    # ---------------------------------------------------------------
    # Correct vs wrong rule
    # ---------------------------------------------------------------

    correct_rule = []
    wrong_rule = []

    for inj, matches in detected:

        expected = expected_rules(inj)

        actual = {
            m["match"]["rule_id"]
            for m in matches
            if m["match"]["rule_id"]
        }

        if expected and expected.intersection(actual):

            correct_rule.append(
                (inj, matches)
            )

        elif expected:

            wrong_rule.append(
                (inj, matches)
            )

        else:

            # No expected rule recorded.
            # Detection is still valid, but rule correctness cannot
            # be evaluated.

            correct_rule.append(
                (inj, matches)
            )

    # ---------------------------------------------------------------
    # Native findings
    # ---------------------------------------------------------------

    natives = [
        finding
        for finding in findings
        if finding_id(finding)
        not in matched_finding_ids
    ]

    # ===============================================================
    # DETECTED
    # ===============================================================

    print()
    print("=" * 120)
    print(
        f"DETECTED injected violations: "
        f"{len(detected)} / {len(injections)}"
    )
    print("=" * 120)

    print(
        fmt("inj_id", 28)
        + fmt("scenario", 38)
        + fmt("article", 20)
        + fmt("field", 34)
        + "site"
    )

    print("-" * 120)

    if not detected:

        print("  None")

    else:

        for inj, matches in detected:

            rules = sorted(
                {
                    m["match"]["rule_id"]
                    for m in matches
                    if m["match"]["rule_id"]
                }
            )

            rule_text = ",".join(rules)

            print(
                fmt(injection_id(inj), 28)
                + fmt(scenario_id(inj), 38)
                + fmt(article_text(inj), 20)
                + fmt(injection_field(inj), 34)
                + site_display(inj)
            )

            if args.verbose:

                print(
                    f"    COBCheck findings: "
                    f"{', '.join(m['match']['finding_id'] for m in matches)}"
                )

                print(
                    f"    Rules detected: "
                    f"{rule_text or 'N/A'}"
                )

                for m in matches:

                    f = m["finding"]

                    print(
                        f"    -> {finding_id(f)} "
                        f"{finding_rule(f)} "
                        f"{finding_article(f)} "
                        f"{finding_display(f)}"
                    )

    # ===============================================================
    # MISSED
    # ===============================================================

    print()
    print("=" * 120)
    print(
        f"MISSED injected violations: "
        f"{len(missed)} / {len(injections)}"
    )
    print("=" * 120)

    print(
        fmt("inj_id", 28)
        + fmt("scenario", 38)
        + fmt("article", 20)
        + fmt("field", 34)
        + "site"
    )

    print("-" * 120)

    if not missed:

        print("  None")

    else:

        for inj in missed:

            print(
                fmt(injection_id(inj), 28)
                + fmt(scenario_id(inj), 38)
                + fmt(article_text(inj), 20)
                + fmt(injection_field(inj), 34)
                + site_display(inj)
            )

    # ===============================================================
    # DETECTED BUT WRONG RULE
    # ===============================================================

    print()
    print("=" * 120)
    print(
        f"DETECTED BUT WRONG RULE: "
        f"{len(wrong_rule)}"
    )
    print("=" * 120)

    if not wrong_rule:

        print("  None")

    else:

        for inj, matches in wrong_rule:

            expected = sorted(
                expected_rules(inj)
            )

            actual = sorted(
                {
                    m["match"]["rule_id"]
                    for m in matches
                    if m["match"]["rule_id"]
                }
            )

            print(
                f"  {injection_id(inj)}"
                f" | {scenario_id(inj)}"
                f" | expected={','.join(expected) or 'N/A'}"
                f" | detected={','.join(actual) or 'N/A'}"
                f" | field={injection_field(inj)}"
                f" | site={site_display(inj)}"
            )

    # ===============================================================
    # CORRECT RULE
    # ===============================================================

    print()
    print("=" * 120)
    print(
        f"CORRECT RULE DETECTION: "
        f"{len(correct_rule)} / {len(injections)}"
    )
    print("=" * 120)

    if not correct_rule:

        print("  None")

    else:

        for inj, matches in correct_rule:

            expected = sorted(
                expected_rules(inj)
            )

            actual = sorted(
                {
                    m["match"]["rule_id"]
                    for m in matches
                    if m["match"]["rule_id"]
                }
            )

            print(
                f"  {injection_id(inj)}"
                f" | {scenario_id(inj)}"
                f" | expected={','.join(expected) or 'N/A'}"
                f" | detected={','.join(actual) or 'N/A'}"
            )

    # ===============================================================
    # BY SCENARIO
    # ===============================================================

    print()
    print("=" * 120)
    print("RESULTS BY SCENARIO")
    print("=" * 120)

    by_scenario = defaultdict(
        lambda: {
            "total": 0,
            "detected": 0,
            "correct_rule": 0,
            "wrong_rule": 0,
            "missed": 0,
        }
    )

    for inj in injections:

        scen = scenario_id(inj)

        by_scenario[scen]["total"] += 1

        iid = injection_id(inj)

        if any(
            injection_id(x[0]) == iid
            for x in detected
        ):
            by_scenario[scen]["detected"] += 1

        if any(
            injection_id(x[0]) == iid
            for x in correct_rule
        ):
            by_scenario[scen]["correct_rule"] += 1

        if any(
            injection_id(x[0]) == iid
            for x in wrong_rule
        ):
            by_scenario[scen]["wrong_rule"] += 1

        if any(
            injection_id(x) == iid
            for x in missed
        ):
            by_scenario[scen]["missed"] += 1

    print(
        f"{'scenario':<45}"
        f"{'detected':>12}"
        f"{'correct':>12}"
        f"{'wrong':>12}"
        f"{'missed':>12}"
    )

    print("-" * 100)

    for scen in sorted(by_scenario):

        s = by_scenario[scen]

        print(
            f"{scen:<45}"
            f"{s['detected']:>6}/{s['total']:<5}"
            f"{s['correct_rule']:>6}/{s['total']:<5}"
            f"{s['wrong_rule']:>6}"
            f"{s['missed']:>6}"
        )

    # ===============================================================
    # BY ARTICLE
    # ===============================================================

    print()
    print("=" * 120)
    print("RESULTS BY GDPR ARTICLE")
    print("=" * 120)

    by_article = defaultdict(
        lambda: {
            "total": 0,
            "detected": 0,
            "correct_rule": 0,
        }
    )

    for inj in injections:

        iid = injection_id(inj)

        was_detected = any(
            injection_id(x[0]) == iid
            for x in detected
        )

        was_correct = any(
            injection_id(x[0]) == iid
            for x in correct_rule
        )

        for article in predicted_articles(inj):

            by_article[article]["total"] += 1

            if was_detected:
                by_article[article]["detected"] += 1

            if was_correct:
                by_article[article]["correct_rule"] += 1

    print(
        f"{'article':<25}"
        f"{'detected':>15}"
        f"{'correct rule':>18}"
    )

    print("-" * 60)

    for article in sorted(by_article):

        s = by_article[article]

        print(
            f"{article:<25}"
            f"{s['detected']:>7}/{s['total']:<7}"
            f"{s['correct_rule']:>10}/{s['total']:<7}"
        )

    # ===============================================================
    # SUMMARY
    # ===============================================================

    total = len(injections)
    detected_n = len(detected)
    missed_n = len(missed)
    correct_n = len(correct_rule)
    wrong_n = len(wrong_rule)

    detection_rate = (
        detected_n / total
        if total
        else 0.0
    )

    correct_rule_rate = (
        correct_n / total
        if total
        else 0.0
    )

    print()
    print("=" * 120)
    print("SUMMARY")
    print("=" * 120)

    print(
        f"Injected violations        : {total}"
    )

    print(
        f"Detected                   : {detected_n}"
    )

    print(
        f"Missed                     : {missed_n}"
    )

    print(
        f"Detection rate             : "
        f"{detection_rate * 100:.2f}%"
    )

    print(
        f"Correct intended rule      : {correct_n}"
    )

    print(
        f"Detected, wrong rule       : {wrong_n}"
    )

    print(
        f"Correct-rule rate          : "
        f"{correct_rule_rate * 100:.2f}%"
    )

    print(
        f"Total COBCheck findings    : {len(findings)}"
    )

    print(
        f"Matched to injections      : {len(findings) - len(natives)}"
    )

    print(
        f"Native/unmatched findings  : {len(natives)}"
    )

    print("=" * 120)

    # ===============================================================
    # NATIVE FINDINGS
    # ===============================================================

    print()
    print("=" * 120)
    print(
        f"EXTRA / NATIVE FINDINGS: {len(natives)}"
    )
    print("=" * 120)

    if natives:

        print(
            f"{'finding':<14}"
            f"{'rule':<8}"
            f"{'article':<20}"
            f"{'field':<34}"
            f"locations"
        )

        print("-" * 120)

        for finding in natives:

            print(
                f"{finding_id(finding):<14}"
                f"{finding_rule(finding):<8}"
                f"{finding_article(finding):<20}"
                f"{finding_field(finding):<34}"
                f"{finding_display(finding)}"
            )

    else:

        print("  None")

    # ===============================================================
    # JSON OUTPUT
    # ===============================================================

    if args.json_output:

        report = {
            "manifest": str(
                Path(args.manifest)
            ),
            "findings": str(
                Path(args.findings)
            ),
            "tolerance": args.tolerance,

            "total_injections": total,
            "detected": detected_n,
            "missed": missed_n,
            "detection_rate": detection_rate,

            "correct_rule_detection": correct_n,
            "wrong_rule_detection": wrong_n,
            "correct_rule_rate": correct_rule_rate,

            "total_findings": len(findings),
            "matched_findings": len(findings) - len(natives),
            "native_findings": len(natives),

            "detected_injections": [
                {
                    "injection_id": injection_id(inj),
                    "scenario_id": scenario_id(inj),
                    "articles": predicted_articles(inj),
                    "field": injection_field(inj),
                    "sites": injection_sites(inj),
                    "findings": [
                        {
                            "finding_id": m["match"]["finding_id"],
                            "rule_id": m["match"]["rule_id"],
                            "article": m["match"]["article"],
                            "pii_field": m["match"]["pii_field"],
                            "locations": m["match"]["location_matches"],
                        }
                        for m in matches
                    ],
                }
                for inj, matches in detected
            ],

            "missed_injections": [
                {
                    "injection_id": injection_id(inj),
                    "scenario_id": scenario_id(inj),
                    "articles": predicted_articles(inj),
                    "field": injection_field(inj),
                    "sites": injection_sites(inj),
                }
                for inj in missed
            ],

            "wrong_rule_detections": [
                {
                    "injection_id": injection_id(inj),
                    "scenario_id": scenario_id(inj),
                    "expected_rules": sorted(
                        expected_rules(inj)
                    ),
                    "detected_rules": sorted(
                        {
                            m["match"]["rule_id"]
                            for m in matches
                            if m["match"]["rule_id"]
                        }
                    ),
                }
                for inj, matches in wrong_rule
            ],

            "native_findings": [
                finding
                for finding in natives
            ],
        }

        out = Path(args.json_output)

        out.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        out.write_text(
            json.dumps(
                report,
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )

        print()
        print(
            f"Detailed JSON report written to: {out}"
        )


if __name__ == "__main__":
    main()