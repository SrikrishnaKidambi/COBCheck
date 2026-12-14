#!/usr/bin/env python3
"""
inject_genapp_flows.py — flow-only benchmark generator for IBM cics-genapp.

This is deliberately separate from inject_genapp_v2.py (the GDPR violation
benchmark). It does not import COBCheck or its flow engine.

Output:
  <out-root>/control/       clean copy of input tree
  <out-root>/injected/      clean tree plus direct PII-to-DISPLAY flow positives
  <out-root>/manifest.jsonl positive and negative source/sink pair labels
  <out-root>/run_metadata.json

Positive cases are introduced as a single `DISPLAY <existing PII field>` line
immediately before a reachable program-exit statement. No new identifier is
declared, so the insertion does not require changing WORKING-STORAGE.

Negative cases are *candidate-pair negatives*, not code mutations: the source
field and a sink statement both exist, but that sink statement does not mention
the source field. The script records them as hard/near-miss candidates. These
are not guaranteed semantic negatives if the program has indirect dataflow;
validate them against the source and the CPG before treating them as gold truth.

Use a development seed while debugging the tool, then freeze a separate held-out
seed for final evaluation.

CHANGES in 1.2 (fixing low yield + forced overwrite-guard removal):
  - --out-root is now always overwritten in place (old tree is removed first).
    No more "choose a new path" errors.
  - Reachable-exit detection now also recognises EXEC CICS RETURN / EXEC CICS
    XCTL (cics-genapp programs terminate through CICS, not STOP RUN/GOBACK —
    this was the dominant cause of files being skipped) and is matched over
    the whole procedure-division text rather than per physical line, so a
    statement split across lines (EXEC CICS\n RETURN\n END-EXEC) is still
    found.
  - If no explicit exit statement is found at all, the script now falls back
    to inserting after the last real statement in the file instead of
    skipping it outright (recorded as insertion_mode=fallback_end_of_procedure
    in the manifest for transparency).
  - declared_pii_fields can now also see fields declared in copybooks pulled
    in via COPY, when --copybook-dirs is given. cics-genapp usually declares
    the customer/account fields in a copybook, not inline in the .cbl, which
    was the other dominant cause of files being skipped (no PII fields found
    at all). This is detection-only: copybook text is never written to the
    output tree, only used to decide which fields are present.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import random
import re
import shutil
import sys
from pathlib import Path

VERSION = "1.2"

# Same reviewed customer-field vocabulary used by inject_genapp_v2.py.
PII_FIELDS = {
    "CA-FIRST-NAME", "CA-LAST-NAME", "CA-DOB", "CA-HOUSE-NAME",
    "CA-HOUSE-NUM", "CA-POSTCODE", "CA-PHONE-MOBILE", "CA-PHONE-HOME",
    "CA-EMAIL-ADDRESS", "CA-CUSTOMER-NUM", "DB2-FIRSTNAME", "DB2-LASTNAME",
    "DB2-DATEOFBIRTH", "DB2-HOUSENAME", "DB2-HOUSENUMBER", "DB2-POSTCODE",
    "DB2-PHONE-MOBILE", "DB2-PHONE-HOME", "DB2-EMAIL-ADDRESS",
    # Synthetic fields already used by the GDPR injector, if present in the tree.
    "ETHNIC-ORIGIN", "RACE-CODE", "RELIGION", "FAITH-CODE", "UNION-MEMBER",
    "HEALTH-STATUS", "DIAGNOSIS-CODE", "SEX-ORIENT", "CONVICTION-REC",
    "CRIMINAL-RECORD", "OFFENCE-CODE",
}
COBOL_EXTS = {".cbl", ".cob", ".cobol"}
COPYBOOK_EXTS = ("", ".cpy", ".CPY", ".cbl", ".CBL", ".cob", ".COB")

# Explicit, single statement forms. \s already matches newlines, so these
# tolerate a statement split across lines without needing DOTALL.
EXIT_PATTERNS = (
    re.compile(r"\bSTOP\s+RUN\b", re.I),
    re.compile(r"\bGOBACK\b", re.I),
    re.compile(r"\bEXIT\s+PROGRAM\b", re.I),
    re.compile(r"\bEXEC\s+CICS\s+RETURN\b", re.I),
    re.compile(r"\bEXEC\s+CICS\s+XCTL\b", re.I),
)
SINK_RE = re.compile(
    r"\b(DISPLAY|WRITEQ\s+(?:TS|TD)|WRITE\s+FILE|REWRITE|EXEC\s+CICS\s+LINK|CALL)\b",
    re.I,
)
FIELD_RE = re.compile(r"\b[A-Z0-9][A-Z0-9-]*\b", re.I)
COPY_RE = re.compile(r"\b(?:COPY|EXEC\s+SQL\s+INCLUDE)\s+([A-Z0-9][A-Z0-9-]*)", re.I)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for path in sorted(x for x in root.rglob("*") if x.is_file()):
        rel = path.relative_to(root).as_posix().encode("utf-8")
        h.update(rel + b"\0" + path.read_bytes() + b"\0")
    return h.hexdigest()


def copy_tree(src: Path, dst: Path) -> None:
    # Always overwrite: the caller is responsible for deciding whether that's
    # safe (main() removes --out-root wholesale before anything is copied).
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))


def read_text(path: Path):
    raw = path.read_bytes()
    # Preserve line endings by keeping splitlines(keepends=True).
    try:
        text = raw.decode("utf-8")
        encoding = "utf-8"
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
        encoding = "latin-1"
    return raw, text.splitlines(keepends=True), encoding


def find_copy_names(full_text_upper: str) -> set[str]:
    return {m.group(1).upper() for m in COPY_RE.finditer(full_text_upper)}


def resolve_copybook_text(names: set[str], copybook_dirs: list[Path], cache: dict[str, str]) -> str:
    """
    Best-effort text lookup for COPY'd members, used ONLY to widen the field
    search — never written back to the output tree. Not a real preprocessor:
    does not handle REPLACING, nested COPYs, or library-name COPY forms.
    """
    parts = []
    for name in names:
        if name in cache:
            parts.append(cache[name])
            continue
        found_text = ""
        for d in copybook_dirs:
            if not d.is_dir():
                continue
            for ext in COPYBOOK_EXTS:
                candidate = d / f"{name}{ext}"
                if candidate.is_file():
                    try:
                        found_text = candidate.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        found_text = ""
                    break
            if found_text:
                break
            # Fall back to a case-insensitive scan of the directory.
            for f in d.iterdir():
                if f.is_file() and f.stem.upper() == name:
                    try:
                        found_text = f.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        found_text = ""
                    break
            if found_text:
                break
        cache[name] = found_text
        parts.append(found_text)
    return "\n".join(parts)


def declared_pii_fields(lines, extra_text: str = ""):
    text = "".join(lines).upper()
    # Conservative: require a field token from the reviewed dictionary to occur
    # in a data declaration area before PROCEDURE DIVISION, OR in a copybook
    # pulled in via COPY (extra_text — detection-only, not written out).
    proc = text.find("PROCEDURE DIVISION")
    data_area = text[:proc] if proc >= 0 else text
    data_area += "\n" + extra_text.upper()
    return sorted(f for f in PII_FIELDS if re.search(r"(?<![A-Z0-9-])" + re.escape(f) + r"(?![A-Z0-9-])", data_area))


def paragraph_candidates(lines):
    """Return paragraph names that are explicitly PERFORMed, when detectable."""
    text = "".join(lines).upper()
    performed = set(re.findall(r"\bPERFORM\s+([A-Z0-9][A-Z0-9-]*)", text))
    candidates = []
    in_proc = False
    for i, line in enumerate(lines):
        upper = line.upper()
        if "PROCEDURE DIVISION" in upper:
            in_proc = True
            continue
        if not in_proc:
            continue
        m = re.match(r"^\s{0,7}([A-Z][A-Z0-9-]*)\.\s*(?:\*>.*)?$", line, re.I)
        if m and m.group(1).upper() in performed:
            candidates.append((i, m.group(1).upper()))
    return candidates


def _line_offsets(lines) -> list[int]:
    offsets = []
    total = 0
    for line in lines:
        offsets.append(total)
        total += len(line)
    return offsets


def _offset_to_line(offsets: list[int], pos: int) -> int:
    return bisect.bisect_right(offsets, pos) - 1


def find_exit_with_fallback(lines):
    """
    Returns (index, mode):
      index  -- line index to insert the DISPLAY before (list.insert semantics)
      mode   -- "explicit_exit" | "fallback_end_of_procedure" | None

    (None, None) means no PROCEDURE DIVISION was found at all — unsafe to
    insert anything, caller should skip the file.
    """
    text = "".join(lines)
    upper = text.upper()
    proc_pos = upper.find("PROCEDURE DIVISION")
    if proc_pos == -1:
        return None, None

    offsets = _line_offsets(lines)
    proc_line = _offset_to_line(offsets, proc_pos)

    best_line = None
    for pat in EXIT_PATTERNS:
        for m in pat.finditer(text, proc_pos):
            line_no = _offset_to_line(offsets, m.start())
            if lines[line_no].lstrip().startswith("*"):
                continue
            if best_line is None or line_no < best_line:
                best_line = line_no

    if best_line is not None:
        return best_line, "explicit_exit"

    # Fallback: insert after the last non-blank, non-comment line in the
    # procedure division, rather than skipping the file outright.
    last_real = None
    for i in range(len(lines) - 1, proc_line, -1):
        stripped = lines[i].strip()
        if stripped and not stripped.startswith("*"):
            last_real = i
            break
    if last_real is None:
        return None, None
    return last_real + 1, "fallback_end_of_procedure"


def line_program_id(path: Path) -> str:
    return path.stem.upper()


def line_has_field(line: str, field: str) -> bool:
    return bool(re.search(r"(?<![A-Z0-9-])" + re.escape(field) + r"(?![A-Z0-9-])", line.upper()))


def candidate_negative_sinks(lines, field, inserted_line):
    """Sink lines in same program that do not directly mention this field."""
    found = []
    in_proc = False
    for n, line in enumerate(lines, start=1):
        if "PROCEDURE DIVISION" in line.upper():
            in_proc = True
        if not in_proc or n == inserted_line or line.lstrip().startswith("*"):
            continue
        if SINK_RE.search(line) and not line_has_field(line, field):
            found.append((n, line.rstrip("\r\n").strip()[:180]))
    return found


def insert_line_preserving_newline(lines, index, new_line):
    if index < len(lines):
        ending = "\r\n" if lines[index].endswith("\r\n") else "\n" if lines[index].endswith("\n") else ""
    else:
        ending = "\n"
    lines.insert(index, new_line + ending)


def main():
    ap = argparse.ArgumentParser(description="Generate a separate flow-recovery benchmark for GenApp.")
    ap.add_argument("--repo-root", type=Path, required=True, help="Clean/original GenApp tree, not an already-injected tree")
    ap.add_argument("--out-root", type=Path, required=True,
                     help="Output directory. If it already exists it is removed and recreated (always overwrites).")
    ap.add_argument("--seed", type=int, default=20261030)
    ap.add_argument("--max-positive-per-program", type=int, default=2)
    ap.add_argument("--max-negative-per-positive", type=int, default=2)
    ap.add_argument("--copybook-dirs", type=Path, nargs="*", default=[],
                     help="Directories to search for COPY-book members referenced by COPY "
                          "statements. Used only to widen PII-field detection (cics-genapp "
                          "typically declares customer/account fields in a copybook, not "
                          "inline) — never written to the output tree.")
    args = ap.parse_args()

    src = args.repo_root.resolve()
    out = args.out_root.resolve()
    if not src.is_dir():
        raise SystemExit(f"--repo-root is not a directory: {src}")

    # Always overwrite --out-root; no more "choose a new path" prompt.
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    copybook_dirs = [d.resolve() for d in args.copybook_dirs]

    control, injected = out / "control", out / "injected"
    copy_tree(src, control)
    if injected.exists():
        shutil.rmtree(injected)
    shutil.copytree(control, injected, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))

    rng = random.Random(args.seed)
    manifest = []
    positives = negatives = skipped = 0
    skip_reasons: dict[str, int] = {"no_pii_fields": 0, "no_procedure_division": 0}
    copybook_cache: dict[str, str] = {}

    eligible_files = sorted(p for p in control.rglob("*") if p.is_file() and p.suffix.lower() in COBOL_EXTS)
    if not eligible_files:
        raise SystemExit(f"No COBOL files (.cbl/.cob/.cobol) found under {src}")

    for ctl_path in eligible_files:
        rel = ctl_path.relative_to(control)
        raw, original_lines, encoding = read_text(ctl_path)
        full_upper = "".join(original_lines).upper()

        extra_text = ""
        if copybook_dirs:
            copy_names = find_copy_names(full_upper)
            if copy_names:
                extra_text = resolve_copybook_text(copy_names, copybook_dirs, copybook_cache)

        fields = declared_pii_fields(original_lines, extra_text)
        if not fields:
            skipped += 1
            skip_reasons["no_pii_fields"] += 1
            continue

        exit_index, exit_mode = find_exit_with_fallback(original_lines)
        if exit_index is None:
            skipped += 1
            skip_reasons["no_procedure_division"] += 1
            continue

        # Deterministic selection; no tool-output feedback enters placement.
        rng_file = random.Random(f"{args.seed}:{rel.as_posix()}")
        rng_file.shuffle(fields)
        chosen = fields[:max(1, args.max_positive_per_program)]
        inj_path = injected / rel
        _, inj_lines, inj_encoding = read_text(inj_path)
        file_records = []
        # Insert multiple lines immediately before the exit, preserving order.
        for field in chosen:
            # Use a direct source-to-output flow that needs no new data item.
            statement = f"           DISPLAY {field}"
            line_number = exit_index + len(file_records) + 1
            file_records.append((field, statement, line_number))
        for offset, (_, statement, _) in enumerate(file_records):
            insert_line_preserving_newline(inj_lines, exit_index + offset, statement)
        inj_path.write_bytes("".join(inj_lines).encode(inj_encoding))

        # Record exact positives and candidate negatives from the resulting file.
        for field, statement, expected_line in file_records:
            iid = f"FLOW-P-{sha256_bytes((rel.as_posix()+field+str(args.seed)).encode())[:12].upper()}"
            manifest.append({
                "case_id": iid,
                "label": "positive",
                "kind": "injected_direct_flow",
                "insertion_mode": exit_mode,
                "source_field": field,
                "source_program": line_program_id(inj_path),
                "source_line": expected_line,
                "sink_program": line_program_id(inj_path),
                "sink_line": expected_line,
                "sink_kind": "DISPLAY",
                "expected_flow": True,
                "pair_group": iid,
                "sites": [{
                    "file": rel.as_posix(),
                    "program_id": line_program_id(inj_path),
                    "line_start": expected_line,
                    "line_end": expected_line,
                    "role": "PRIMARY",
                }],
                "edit": {"file": rel.as_posix(), "line": expected_line, "inserted_text": statement.strip()},
                "label_basis": "The injected DISPLAY directly references the declared source field.",
            })
            positives += 1

            # Negative candidate pairs: sink exists, but does not directly use source.
            negs = candidate_negative_sinks(inj_lines, field, expected_line)
            rng_neg = random.Random(f"{args.seed}:negative:{rel.as_posix()}:{field}")
            rng_neg.shuffle(negs)
            for n, sink_text in negs[:max(0, args.max_negative_per_positive)]:
                nid = f"FLOW-N-{sha256_bytes((rel.as_posix()+field+str(n)+str(args.seed)).encode())[:12].upper()}"
                manifest.append({
                    "case_id": nid,
                    "label": "negative_candidate",
                    "kind": "same_program_unrelated_sink",
                    "source_field": field,
                    "source_program": line_program_id(inj_path),
                    "source_line": expected_line,
                    "sink_program": line_program_id(inj_path),
                    "sink_line": n,
                    "sink_kind": "existing_sink_not_directly_referencing_source",
                    "expected_flow": False,
                    "pair_group": iid,
                    "sites": [{
                        "file": rel.as_posix(),
                        "program_id": line_program_id(inj_path),
                        "line_start": n,
                        "line_end": n,
                        "role": "NEGATIVE_CANDIDATE_SINK",
                    }],
                    "candidate_sink_text": sink_text,
                    "label_basis": "Sink statement does not directly reference source field; indirect/data-structure flow must be manually/CPG-validated.",
                    "validation_status": "candidate_not_semantically_verified",
                })
                negatives += 1

    manifest.sort(key=lambda m: (m["sites"][0]["file"], m["sites"][0]["line_start"], m["label"], m["case_id"]))
    (out / "manifest.jsonl").write_text("".join(json.dumps(m, sort_keys=True) + "\n" for m in manifest), encoding="utf-8")
    metadata = {
        "script": "inject_genapp_flows.py",
        "script_version": VERSION,
        "script_sha256": sha256_bytes(Path(__file__).read_bytes()),
        "seed": args.seed,
        "copybook_dirs": [str(d) for d in copybook_dirs],
        "input_tree_sha256": tree_hash(control),
        "control_tree_sha256": tree_hash(control),
        "injected_tree_sha256": tree_hash(injected),
        "n_cobol_files": len(eligible_files),
        "n_positive_injections": positives,
        "n_negative_candidates": negatives,
        "n_skipped_files": skipped,
        "skip_reasons": skip_reasons,
        "negative_label_warning": "Negative candidates are syntactic decoys and require semantic validation before use as definitive ground truth.",
        "flow_schema_target": ["pii_field", "source_program", "source_line", "sink_program", "sink_line", "sink_kind", "flow_path"],
    }
    (out / "run_metadata.json").write_text(json.dumps(metadata, indent=2, sort_keys=True), encoding="utf-8")

    # Basic verification: positives must be present at the recorded line.
    errors = []
    for rec in manifest:
        if rec["label"] != "positive":
            continue
        f = injected / rec["edit"]["file"]
        lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
        ln = rec["edit"]["line"]
        if ln < 1 or ln > len(lines) or lines[ln - 1].strip() != rec["edit"]["inserted_text"]:
            errors.append(f"positive insertion mismatch: {rec['case_id']} at {f}:{ln}")
    if errors:
        print("VERIFY: FAILED")
        print("\n".join(errors[:20]))
        sys.exit(2)

    print(f"Flow-only benchmark created: {out}")
    print(f"  COBOL files scanned             : {len(eligible_files)}")
    print(f"  Positive direct-flow injections : {positives}")
    print(f"  Negative candidate pairs        : {negatives}")
    print(f"  Files skipped                   : {skipped}  (no_pii_fields={skip_reasons['no_pii_fields']}, "
          f"no_procedure_division={skip_reasons['no_procedure_division']})")
    print("VERIFY: positive inserted lines match manifest")
    print("NOTE: negative_candidate labels require semantic validation before being treated as definitive negatives.")
    print("NOTE: positives-per-file are capped by the number of DISTINCT recognised PII fields found in that "
          "file (+ its copybooks, if --copybook-dirs was given) — --max-positive-per-program is an upper bound, "
          "not a target to force.")


if __name__ == "__main__":
    main()