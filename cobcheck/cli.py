"""
cobcheck/cli.py
────────────────
End-to-end pipeline runner + CLI entry point.

Pipeline:
  1. Load + parse all .cbl files  →  list[CobolProgram]
  2. Resolve copybooks inline
  3. Build CPG                    →  CPG
  4. Tag PII                      →  PII-annotated CPG
  5. Propagate taint              →  list[TaintFlow]
  6. Apply GDPR rules             →  list[Violation]
  7. Emit JSON report + summary

Usage:
  python -m cobcheck.cli \
      --src testbeds/sample/src \
      --copybooks testbeds/sample/copybooks \
      --output violations.json
"""

from __future__ import annotations

import os
import sys
import logging
import argparse
from pathlib import Path
from dotenv import load_dotenv
import json
from .llm_arm.flow_runner import run_llm_flow_only_arm

from .parser.ast_nodes     import CobolProgram
from .parser.copybook_resolver import CopybookResolver, load_program_resolved
from .parser.ast_builder import PARSE_DIAGNOSTICS
from .cpg.builder           import CPGBuilder
from .pii.tagger            import PiiTagger
from .taint.engine          import TaintEngine
from .gdpr.rules            import RuleEngine
from .report.emitter        import emit_json, emit_summary

from .llm_arm.runner import run_llm_only_arm
from .llm_arm.codebook import DEFAULT_RULES


logging.basicConfig(
    level  = logging.INFO,
    format = "%(levelname)s  %(name)s  %(message)s",
)
logger = logging.getLogger("cobcheck")


# ─── Pipeline ─────────────────────────────────────────────────────────────────

def _expand_copybook_dirs(copybook_dirs: list[str],
                           src_dirs: list[str]) -> list[str]:
    """
    Return every directory that contains at least one .cpy file, found by
    recursively walking each --copybooks path and each --src path.

    The resolver receives a flat list and only looks in the directories
    listed there. If a caller passes a top-level source directory that
    happens to contain nested copybooks (e.g. GenApp's `base/src/`), the
    naive pass-through would miss them and every COPY would fail to
    resolve. Mirroring how --src already uses rglob, we expand the list
    here so the resolver sees every relevant directory. The resolver
    itself needs no change.
    """
    expanded: list[str] = []
    seen: set[str] = set()

    for d in list(copybook_dirs) + list(src_dirs):
        dp = Path(d)
        if not dp.exists():
            continue

        # The directory itself (harmless if it has no .cpy — resolver just
        # finds nothing there).
        key = str(dp.resolve())
        if key not in seen:
            seen.add(key)
            expanded.append(str(dp))

        # Every ancestor of every .cpy beneath this directory.
        for cpy in dp.rglob("*.cpy"):
            parent = cpy.parent
            key = str(parent.resolve())
            if key not in seen:
                seen.add(key)
                expanded.append(str(parent))

    return expanded
def _taint_flow_to_dict(flow, cpg) -> dict:
    """Convert a TaintFlow into a JSON-serializable record."""

    source_data = cpg.get(flow.source_nid)

    flow_path = []

    for nid in flow.path:
        node_data = cpg.get(nid)
        stmt = node_data.get("stmt")

        flow_path.append({
            "program": node_data.get("program", ""),
            "line": node_data.get("line", 0),
            "stmt": str(stmt) if stmt is not None else "",
        })

    sink_kind = flow.sink_kind
    if hasattr(sink_kind, "name"):
        sink_kind = sink_kind.name.lower()
    else:
        sink_kind = str(sink_kind).lower()

    return {
        "pii_field": flow.pii_field,
        "pii_category": flow.pii_category,
        "source_program": flow.source_program,
        "source_line": source_data.get("line", 0),
        "sink_program": flow.sink_program,
        "sink_line": flow.sink_line,
        "sink_kind": sink_kind,
        "flow_path": flow_path,
        "sanitised": flow.sanitised,
        "consent_checked": flow.consent_checked,
    }

def run_pipeline(
    src_dirs: list[str],
    copybook_dirs: list[str],
    output_path: str | None = None,
    groq_api_key: str | None = None,
    verbose: bool = False,
    enable_llm_fallback: bool = False,
    flow_only: bool = False,
) -> list:
    """
    Full COBCheck pipeline. Returns the list of Violation objects.
    """
    if verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # ── Step 1: discover .cbl files ──────────────────────────────────────────
    cbl_files: list[Path] = []
    for src_dir in src_dirs:
        for ext in ("*.cbl", "*.CBL", "*.cob", "*.COB"):
            cbl_files.extend(Path(src_dir).rglob(ext))

    # rglob is case-insensitive on Windows, so '*.cbl' and '*.CBL' hit the
    # same files: de-duplicate so each program is parsed once.
    cbl_files = sorted(
        {os.path.normcase(str(p.resolve())): p for p in cbl_files}.values()
    )

    if not cbl_files:
        logger.error("No .cbl files found in: %s", src_dirs)
        sys.exit(1)

    logger.info("Found %d COBOL source files", len(cbl_files))

    # ── Step 2: parse all programs ───────────────────────────────────────────
    # Expand --copybooks and --src recursively so nested copybooks are
    # visible to the resolver (see _expand_copybook_dirs).
    search_paths = _expand_copybook_dirs(copybook_dirs, src_dirs)

    resolver = CopybookResolver(search_paths=search_paths)
    programs: list[CobolProgram] = []

    for cbl_path in cbl_files:
        logger.info("Parsing %s", cbl_path.name)
        try:
            prog = load_program_resolved(str(cbl_path), resolver)
            diag = PARSE_DIAGNOSTICS.get(str(cbl_path), {})
            n_err = diag.get("syntax_errors", 0)
            if not (prog.paragraphs or prog.sections):
                logger.warning("%s: EMPTY program after parse (%d syntax errors)",
                               cbl_path.name, n_err)
            elif n_err:
                logger.warning("%s: %d syntax errors, first: %s",
                               cbl_path.name, n_err, diag["first_errors"][:2])
            programs.append(prog)
        except Exception as exc:
            logger.warning("Failed to parse %s: %s", cbl_path.name, exc)

    if not programs:
        logger.error("No programs parsed successfully — check ANTLR generated files.")
        sys.exit(1)

    logger.info("Parsed %d programs successfully", len(programs))

    # ── Step 3: build CPG ────────────────────────────────────────────────────
    logger.info("Building CPG...")
    builder = CPGBuilder(
        resolver,
        export_dir=os.path.join(os.path.dirname(output_path), "cpg"),
    )

    cpg = builder.build(programs)
    logger.info("CPG: %s", cpg)

    # ── Step 4: tag PII ──────────────────────────────────────────────────────
    logger.info("Tagging PII fields...")
    tagger    = PiiTagger(groq_api_key=groq_api_key, enable_llm_fallback=enable_llm_fallback)
    pii_nodes = tagger.tag(cpg)
    logger.info("Tagged %d PII nodes  (stats: %s)", len(pii_nodes), tagger.stats)

    # ── Step 5: taint propagation ────────────────────────────────────────────
    logger.info("Running taint propagation...")
    engine = TaintEngine()
    flows  = engine.run(cpg)
    logger.info("Found %d taint flows", len(flows))
    # Flow-only arm: stop before GDPR rule evaluation.
    if flow_only:
        flow_records = [
            _taint_flow_to_dict(flow, cpg)
            for flow in flows
        ]

        report = {
            "arm": "deterministic-flow-only",
            "programs_analysed": [
                program.program_id for program in programs
            ],
            "pii_fields_found": len(pii_nodes),
            "total_flows": len(flow_records),
            "flows": flow_records,
        }

        report_json = json.dumps(
            report,
            indent=2,
            ensure_ascii=False,
        )

        if output_path:
            output_file = Path(output_path)
            output_file.parent.mkdir(
                parents=True,
                exist_ok=True,
            )
            output_file.write_text(
                report_json,
                encoding="utf-8",
            )
            logger.info(
                "Deterministic flow report written to %s",
                output_file,
            )
        else:
            print(report_json)

        return flows

    # ── Step 6: GDPR rules ───────────────────────────────────────────────────
    logger.info("Applying GDPR rules R1–R8...")
    rule_engine = RuleEngine()
    violations  = rule_engine.run(flows, cpg)
    logger.info("Found %d violations", len(violations))

    # ── Step 7: report ───────────────────────────────────────────────────────
    print("\n" + emit_summary(violations))

    meta = {
        "programs_analysed": [p.program_id for p in programs],
        "pii_fields_found":  len(pii_nodes),
        "taint_flows":       len(flows),
    }
    emit_json(violations, output_path=output_path, metadata=meta)

    if output_path:
        logger.info("JSON report written to %s", output_path)

    return violations


# ─── CLI ──────────────────────────────────────────────────────────────────────

def main():
    load_dotenv()
    parser = argparse.ArgumentParser(
        description="COBCheck — GDPR compliance analyser for COBOL",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python -m cobcheck.cli --src testbeds/sample/src --copybooks testbeds/sample/copybooks
  python -m cobcheck.cli --src testbeds/carddemo/app/cbl --copybooks testbeds/carddemo/app/copybooks --output out.json
        """,
    )
    parser.add_argument("--src",        nargs="+", required=True,
                        help="Directory/directories containing .cbl source files")
    parser.add_argument("--copybooks",  nargs="+", default=[],
                        help="Copybook search path directories")
    parser.add_argument("--output",     default=None,
                        help="Output JSON file path (default: stdout)")
    parser.add_argument("--groq-key",   default=os.getenv("GROQ_API_KEY", ""),
                        help="Groq API key for LLM fallback PII detection")
    parser.add_argument("--verbose",    action="store_true",
                        help="Enable DEBUG logging")
    parser.add_argument(
        "--arm",
        choices=[
            "full",
            "llm-only",
            "llm-flow-only",
            "deterministic-flow-only",
        ],
        default="full",
        help="Select the COBCheck experimental arm",
    )
    parser.add_argument("--rules", nargs="+", default=DEFAULT_RULES,
                        help="Obligations to evaluate in --arm llm-only (default: %(default)s)")
    parser.add_argument("--llm-model", default="openai/gpt-oss-120b",
                        help="Groq model for the LLM-only arm")

    parser.add_argument("--enable-pii-llm-fallback", action="store_true",
                    help="Allow Groq LLM fallback in PII tagging (off by default — "
                         "full pipeline is deterministic per V2 brief)")

    args = parser.parse_args()

    if args.arm == "deterministic-flow-only":
        run_pipeline(
            src_dirs=args.src,
            copybook_dirs=args.copybooks,
            output_path=args.output,
            groq_api_key=None,
            verbose=args.verbose,
            enable_llm_fallback=False,
            flow_only=True,
        )

    elif args.arm == "llm-flow-only":
        if not args.groq_key:
            logger.error(
                "--arm llm-flow-only requires a Groq API key "
                "(--groq-key or GROQ_API_KEY environment variable)"
            )
            sys.exit(1)

        try:
            result = run_llm_flow_only_arm(
                src_dirs=args.src,
                copybook_dirs=args.copybooks,
                api_key=args.groq_key,
                model=args.llm_model,
            )

            report_json = json.dumps(
                result,
                indent=2,
                ensure_ascii=False,
            )

            if args.output:
                output_path = Path(args.output)
                output_path.parent.mkdir(
                    parents=True,
                    exist_ok=True,
                )
                output_path.write_text(
                    report_json,
                    encoding="utf-8",
                )
                logger.info(
                    "LLM flow report written to %s",
                    output_path,
                )
            else:
                print(report_json)

        except Exception as exc:
            logger.error("LLM flow-only arm failed: %s", exc)
            sys.exit(1)

    elif args.arm == "llm-only":

        if not args.groq_key:
            logger.error("--arm llm-only requires a Groq API key (--groq-key or GROQ_API_KEY env var)")
            sys.exit(1)
        violations = run_llm_only_arm(
            src_dirs=args.src,
            copybook_dirs=args.copybooks,
            rules=args.rules,
            api_key=args.groq_key,
            model=args.llm_model,
        )
        print("\n" + emit_summary(violations))
        emit_json(violations, output_path=args.output,
                metadata={"arm": "llm-only", "rules_evaluated": args.rules, "model": args.llm_model})
    else:
        run_pipeline(
            src_dirs=args.src,
            copybook_dirs=args.copybooks,
            output_path=args.output,
            groq_api_key=(args.groq_key or None) if args.enable_pii_llm_fallback else None,
            verbose=args.verbose,
            enable_llm_fallback=args.enable_pii_llm_fallback,
        )


if __name__ == "__main__":
    main()
