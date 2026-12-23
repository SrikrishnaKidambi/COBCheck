"""
Task 1.6: the shared injector on a tiny hand-made corpus (one CICS program,
one batch program, one copybook): seeded determinism, verify() passing,
CICS idioms only in CICS programs, natural injected names, companions, and
verify() catching an unaccounted edit.
"""

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))

import inject_core as core  # noqa: E402


def fixed(lines):
    return "".join(f"       {l}\n" if not l.startswith("*") else f"      {l}\n" for l in lines)


def cics_prog(pid):
    paras = []
    for k in range(1, 7):
        paras += [f"PARA-{k}.", f"    MOVE CUST-NAME TO WS-HOLD.", f"    MOVE CUST-PHONE TO WS-HOLD."] + \
                 [f"    MOVE SPACES TO WS-HOLD." for _ in range(14)]
    return fixed([
        "IDENTIFICATION DIVISION.", f"PROGRAM-ID. {pid}.", "DATA DIVISION.",
        "WORKING-STORAGE SECTION.", "01  WS-TRANSID PIC X(4).", "01  WS-HOLD PIC X(100).",
        "    COPY CUSTREC.",
        "PROCEDURE DIVISION.", "MAIN-PARA.",
    ] + [f"    PERFORM PARA-{k}." for k in range(1, 7)] + [
        "    EXEC CICS RETURN END-EXEC.",
    ] + paras)


def batch_prog(pid):
    text = cics_prog(pid).replace("    EXEC CICS RETURN END-EXEC.", "    GOBACK.")
    return text.replace("    COPY CUSTREC.", "    COPY CUSTREC.")


CFG = core.SystemConfig(
    name="tiny", pii_dictionary={"CUST-NAME": "name", "CUST-PHONE": "contact"},
    benign_fields=("WS-TRANSID",), td_queue="TINYERRS", ts_queue="TINYCUST",
    log_program=None, companion_prefix="TNX")


def make_repo(root: Path) -> Path:
    repo = root / "repo"
    (repo / "cbl").mkdir(parents=True)
    (repo / "cpy").mkdir()
    (repo / "cbl" / "ONLINE1.cbl").write_text(cics_prog("ONLINE1"), encoding="latin-1")
    (repo / "cbl" / "ONLINE2.cbl").write_text(cics_prog("ONLINE2"), encoding="latin-1")
    (repo / "cbl" / "BATCH1.cbl").write_text(batch_prog("BATCH1"), encoding="latin-1")
    (repo / "cpy" / "CUSTREC.cpy").write_text(fixed([
        "01  CUST-REC.", "    05  CUST-NAME PIC X(30).", "    05  CUST-PHONE PIC X(15)."]),
        encoding="latin-1")
    return repo


def tree_digest(out: Path) -> str:
    h = hashlib.sha256()
    for p in sorted((out / "injected").rglob("*")):
        if p.is_file():
            h.update(p.relative_to(out).as_posix().encode())
            h.update(p.read_bytes())
    h.update((out / "manifest.jsonl").read_bytes())
    h.update((out / "run_metadata.json").read_bytes())
    return h.hexdigest()


def test_generate_verifies_and_is_deterministic(tmp_path):
    repo = make_repo(tmp_path)
    m1, meta, errs = core.generate(CFG, repo, tmp_path / "a", seed=7, per_scenario=1, per_file_max=6, min_gap=14)
    assert errs == [], errs
    assert m1 and meta["n_twins"] > 0
    core.generate(CFG, repo, tmp_path / "b", seed=7, per_scenario=1, per_file_max=6, min_gap=14)
    assert tree_digest(tmp_path / "a") == tree_digest(tmp_path / "b")
    core.generate(CFG, repo, tmp_path / "c", seed=8, per_scenario=1, per_file_max=6, min_gap=14)
    assert tree_digest(tmp_path / "a") != tree_digest(tmp_path / "c")


def test_cics_idioms_only_in_cics_programs_and_names_are_natural(tmp_path):
    repo = make_repo(tmp_path)
    manifest, meta, errs = core.generate(CFG, repo, tmp_path / "o", seed=3, per_scenario=2)
    assert errs == [], errs
    assert "cbl/BATCH1.cbl" not in meta["cics_programs"]
    for m in manifest:
        if core.CATALOG[m["scenario_id"]].get("cics"):
            assert m["sites"][0]["program_id"] != "BATCH1", m["injection_id"]
        for name in m["injected_identifiers"]:
            assert "INJ" not in name and m["inj_tag"] not in name, name
        for s in m["sites"]:
            if s["role"] == "companion":
                assert s["program_id"].startswith("TNX") and len(s["program_id"]) == 8
    assert "LOG_CICS_LINK" not in meta["scenarios"]           # no log program in this config


def test_verify_catches_unaccounted_edit(tmp_path):
    repo = make_repo(tmp_path)
    out = tmp_path / "o"
    manifest, _, errs = core.generate(CFG, repo, out, seed=1, per_scenario=1)
    assert errs == []
    f = out / "injected" / manifest[0]["sites"][0]["file"]
    f.write_bytes(f.read_bytes() + b"       * stray line\n")
    assert any("unaccounted" in e for e in core.verify(out, CFG))


def test_program_id_on_next_line_and_sequence_numbers(tmp_path):
    code = ["000100 IDENTIFICATION DIVISION.                                         00010000",
            "000200 PROGRAM-ID.                                                      00020000",
            "000300     SEQPROG.                                                     00030000"]
    assert core.program_id(code) == "SEQPROG"
    assert core.area("000400 PROCEDURE DIVISION.                                              01290000") \
        == "       PROCEDURE DIVISION."


def test_section_style_program_has_insertion_points(tmp_path):
    # CBSA style: entry section followed at once by a paragraph label, and
    # PERFORMed routines written as SECTIONs (2.1).
    text = fixed([
        "IDENTIFICATION DIVISION.", "PROGRAM-ID. SECTPGM.", "DATA DIVISION.",
        "WORKING-STORAGE SECTION.", "01  WS-HOLD PIC X(100).", "    COPY CUSTREC.",
        "PROCEDURE DIVISION.", "PREMIERE SECTION.", "P010.",
        "    MOVE CUST-NAME TO WS-HOLD.", "    PERFORM READ-CUST.", "    GOBACK.",
        "READ-CUST SECTION.", "RC010.", "    MOVE CUST-PHONE TO WS-HOLD.",
        "RC999.", "    EXIT.", "UNUSED-RTN SECTION.", "    MOVE SPACES TO WS-HOLD.",
    ])
    repo = make_repo(tmp_path)
    p = repo / "cbl" / "SECTPGM.cbl"
    p.write_text(text, encoding="latin-1")
    cbs = {"CUSTREC": repo / "cpy" / "CUSTREC.cpy"}
    prog = core.analyse(p, repo, cbs, CFG)
    assert not prog.reason
    names = {q.name: q for q in prog.paras}
    assert names["PREMIERE"].entry and names["PREMIERE"].stmts >= 2
    assert "READ-CUST" in names and "UNUSED-RTN" not in names and "P010" not in names
