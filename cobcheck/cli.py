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
from .cpg.cics_transfers    import all_statements, load_transaction_map
from .pii.tagger            import PiiTagger
from .taint.engine          import TaintEngine
from .gdpr.rules            import RuleEngine
from .report.emitter        import emit_json, emit_summary
from .sources               import expand_search_paths, find_cobol_files

from .llm_arm.runner import run_llm_only_arm
from .llm_arm.hybrid_runner import run_hybrid_arm
from .llm_arm.codebook import DEFAULT_RULES
from .llm_arm import client as llm_client


logging.basicConfig(
    level  = logging.INFO,
    format = "%(levelname)s  %(name)s  %(message)s",
)
logger = logging.getLogger("cobcheck")


# ─── Pipeline ─────────────────────────────────────────────────────────────────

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
        "retention_checked": flow.retention_checked,
        "locality": flow.locality,
        "programs_crossed": flow.programs_crossed,
        "boundaries": flow.boundaries,
    }

def run_pipeline(
    src_dirs: list[str],
    copybook_dirs: list[str],
    output_path: str | None = None,
    groq_api_key: str | None = None,
    verbose: bool = False,
    enable_llm_fallback: bool = False,
    flow_only: bool = False,
    export_cpg_dir: str | None = None,
) -> list:
    """
    Full COBCheck pipeline. Returns the list of Violation objects.

    *output_path* None means the JSON report goes to stdout (and the summary
    table to stderr, so stdout stays valid JSON). *export_cpg_dir* None means
    no CPG debug export.
    """
    if verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # ── Step 1: discover .cbl files ──────────────────────────────────────────
    cbl_files = find_cobol_files(src_dirs)

    if not cbl_files:
        logger.error("No .cbl files found in: %s", src_dirs)
        sys.exit(1)

    logger.info("Found %d COBOL source files", len(cbl_files))

    # ── Step 2: parse all programs ───────────────────────────────────────────
    # Expand --copybooks and --src recursively so nested copybooks are
    # visible to the resolver (see sources.expand_search_paths).
    search_paths = expand_search_paths(copybook_dirs, src_dirs)

    resolver = CopybookResolver(search_paths=search_paths)
    programs: list[CobolProgram] = []
    # Per-file parse outcome, saved in every output JSON (check 1.4a reads it;
    # the .log files are not versioned).
    parse_report: list[dict] = []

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
            parse_report.append({
                "file": cbl_path.as_posix(),
                "program_id": prog.program_id,
                "data_items": len(prog.data_items),
                "statements": sum(1 for _ in all_statements(prog)),
                "syntax_errors": n_err,
                "empty": not (prog.paragraphs or prog.sections),
                "failed": False,
            })
        except Exception as exc:
            logger.warning("Failed to parse %s: %s", cbl_path.name, exc)
            parse_report.append({"file": cbl_path.as_posix(), "program_id": None,
                                 "data_items": 0, "statements": 0, "syntax_errors": None,
                                 "empty": True, "failed": True, "error": str(exc)})

    if not programs:
        logger.error("No programs parsed successfully — check ANTLR generated files.")
        sys.exit(1)

    logger.info("Parsed %d programs successfully", len(programs))

    # ── Step 3: build CPG ────────────────────────────────────────────────────
    logger.info("Building CPG...")
    transaction_map = load_transaction_map(src_dirs)
    logger.info("CICS transaction map: %d transactions from CSD/JCL definitions",
                len(transaction_map))
    builder = CPGBuilder(resolver, export_dir=export_cpg_dir, transaction_map=transaction_map)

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
            "parse": parse_report,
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
    print("\n" + emit_summary(violations), file=sys.stdout if output_path else sys.stderr)

    meta = {
        "arm": "full",
        "programs_analysed": [p.program_id for p in programs],
        "parse": parse_report,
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
            "hybrid",
        ],
        default="full",
        help="Select the COBCheck experimental arm",
    )
    parser.add_argument("--rules", nargs="+", default=DEFAULT_RULES,
                        help="Rules to evaluate in --arm llm-only / hybrid (default: all 11)")
    parser.add_argument("--llm-provider", choices=["groq", "local"],
                        default=os.getenv("COBCHECK_LLM_PROVIDER", "groq"),
                        help="LLM backend: groq (API) or local (OpenAI-compatible server, e.g. "
                             "vLLM) (default: %(default)s)")
    parser.add_argument("--llm-base-url", default=os.getenv("COBCHECK_LLM_BASE_URL"),
                        help="Base URL of the local server (default: http://127.0.0.1:8000/v1)")
    parser.add_argument("--llm-model", default=None,
                        help="Model for the LLM arms (default: openai/gpt-oss-120b on groq; "
                             "the model the local server serves)")
    parser.add_argument("--flow-facts", default=None, metavar="FLOW_JSON",
                        help="--arm hybrid: saved deterministic-flow-only output for the same "
                             "source tree (its flows are given to the LLM)")
    parser.add_argument("--skip-programs", nargs="+", default=None, metavar="PROGRAM",
                        help="LLM arms: programs to leave out (listed in the output), e.g. one "
                             "larger than the model's context")
    parser.add_argument("--llm-workers", type=int, default=1,
                        help="Parallel LLM requests (default: %(default)s)")

    parser.add_argument("--export-cpg", nargs="?", const="", default=None, metavar="DIR",
                        help="Export the CPG (JSON + HTML viewer) for debugging. Optional DIR; "
                             "default: a cpg/ folder next to --output, or ./cpg")

    parser.add_argument("--enable-pii-llm-fallback", action="store_true",
                    help="Allow Groq LLM fallback in PII tagging (off by default — "
                         "full pipeline is deterministic per V2 brief)")

    args = parser.parse_args()

    # Fail now, not after a long run, if the output location is unusable.
    if args.output:
        Path(args.output).resolve().parent.mkdir(parents=True, exist_ok=True)

    export_cpg_dir = None
    if args.export_cpg is not None:
        if args.export_cpg:
            export_cpg_dir = args.export_cpg
        else:
            base = Path(args.output).resolve().parent if args.output else Path.cwd()
            export_cpg_dir = str(base / "cpg")
    if export_cpg_dir and args.arm not in ("full", "deterministic-flow-only"):
        logger.warning("--export-cpg is ignored by --arm %s (no CPG is built)", args.arm)

    if args.arm == "deterministic-flow-only":
        run_pipeline(
            src_dirs=args.src,
            copybook_dirs=args.copybooks,
            output_path=args.output,
            groq_api_key=None,
            verbose=args.verbose,
            enable_llm_fallback=False,
            flow_only=True,
            export_cpg_dir=export_cpg_dir,
        )

    elif args.arm in ("llm-flow-only", "llm-only", "hybrid"):
        llm_client.configure_backend(args.llm_provider, args.llm_base_url)
        if llm_client.needs_api_key() and not args.groq_key:
            logger.error("--arm %s with --llm-provider groq requires a Groq API key "
                         "(--groq-key or GROQ_API_KEY environment variable)", args.arm)
            sys.exit(1)

    if args.arm == "llm-flow-only":
        try:
            result = run_llm_flow_only_arm(
                src_dirs=args.src,
                copybook_dirs=args.copybooks,
                api_key=args.groq_key,
                model=args.llm_model,
                workers=args.llm_workers,
                skip_programs=args.skip_programs,
            )
        except Exception as exc:
            logger.error("LLM flow-only arm failed: %s", exc)
            sys.exit(1)
        report_json = json.dumps(result, indent=2, ensure_ascii=False)
        if args.output:
            Path(args.output).write_text(report_json, encoding="utf-8")
            logger.info("LLM flow report written to %s", args.output)
        else:
            print(report_json)
        if not result["complete"]:
            logger.error("llm-flow-only run INCOMPLETE: %d of %d requests failed; rerun the "
                         "same command (answers received so far are cached)",
                         result["requests"]["failed"], result["requests"]["total"])
            sys.exit(1)

    elif args.arm == "llm-only":
        result = run_llm_only_arm(
            src_dirs=args.src,
            copybook_dirs=args.copybooks,
            rules=args.rules,
            api_key=args.groq_key,
            model=args.llm_model,
            workers=args.llm_workers,
            skip_programs=args.skip_programs,
        )
        violations = result["violations"]
        print("\n" + emit_summary(violations), file=sys.stdout if args.output else sys.stderr)
        emit_json(violations, output_path=args.output,
                  metadata={**result["metadata"],
                            "insufficient_evidence": result["insufficient_evidence"]})
        if not result["metadata"]["complete"]:
            logger.error("llm-only run INCOMPLETE: %d of %d requests failed; rerun the same "
                         "command (answers received so far are cached)",
                         result["metadata"]["requests"]["failed"],
                         result["metadata"]["requests"]["total"])
            sys.exit(1)
    elif args.arm == "hybrid":
        if not args.flow_facts:
            logger.error("--arm hybrid requires --flow-facts <deterministic-flow-only output>")
            sys.exit(1)
        result = run_hybrid_arm(
            src_dirs=args.src,
            copybook_dirs=args.copybooks,
            flow_facts=args.flow_facts,
            rules=args.rules,
            api_key=args.groq_key,
            model=args.llm_model,
            workers=args.llm_workers,
            skip_programs=args.skip_programs,
        )
        violations = result["violations"]
        print("\n" + emit_summary(violations), file=sys.stdout if args.output else sys.stderr)
        emit_json(violations, output_path=args.output,
                  metadata={**result["metadata"],
                            "insufficient_evidence": result["insufficient_evidence"]})
        if not result["metadata"]["complete"]:
            logger.error("hybrid run INCOMPLETE: %d of %d requests failed; rerun the same "
                         "command (answers received so far are cached)",
                         result["metadata"]["requests"]["failed"],
                         result["metadata"]["requests"]["total"])
            sys.exit(1)
    elif args.arm == "full":
        run_pipeline(
            src_dirs=args.src,
            copybook_dirs=args.copybooks,
            output_path=args.output,
            groq_api_key=(args.groq_key or None) if args.enable_pii_llm_fallback else None,
            verbose=args.verbose,
            enable_llm_fallback=args.enable_pii_llm_fallback,
            export_cpg_dir=export_cpg_dir,
        )


if __name__ == "__main__":
    main()
