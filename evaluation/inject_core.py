#!/usr/bin/env python3
"""
inject_core.py  --  GDPR violation injection, one protocol for every system (D6)
===============================================================================

PURPOSE
    Build a labelled benchmark ("ground truth") for evaluating COBCheck:
        control/   byte-identical copy of the original source tree
        injected/  the same tree plus injected GDPR violations / compliant twins
        manifest.jsonl, run_metadata.json
    The protocol (scenario catalogue, labels, placement, edits, verification)
    is shared; what differs per system lives in a SystemConfig
    (evaluation/inject_systems.py): the human-reviewed personal-data
    dictionary, non-personal fields for the benign twins, queue names, the
    system's own logging program, and the scenarios that apply.

DESIGN RULES (what makes the benchmark defensible)
    R1  Independence.  This script never imports or reads COBCheck, its rules,
        its PII tagger or its sink lists.  Scenario labels come from the GDPR
        text (see CATALOG), not from the tool's rule IDs.  Identifier names
        are natural working-storage names (WS-HOLD-TEXT-1, WS-CALL-PARMS-2),
        so an injected block does not announce itself; the manifest records
        which names were injected.
    R2  Determinism.  All randomness comes from `random.Random` seeded from
        (--seed, scenario, file).  No uuid4, no clocks.  Same inputs + same
        seed => byte-identical output.  Input tree and script are SHA-256'd.
    R3  Minimal, exactly-accounted edits.  Only whole lines are inserted.
        Original bytes (incl. CRLF, non-ASCII) are preserved.  Deleting the
        manifest's line ranges from injected/ reproduces control/ exactly.
    R4  Valid by construction and by check.  Every injected statement only
        uses names that are declared (by us, or by the program / its COPY
        books); fixed-format columns are respected (<= col 72); sentences are
        complete; insertion points are paragraph starts of paragraphs that are
        PERFORMed (reachable).  CICS idioms go only into CICS programs.
        `verify()` re-checks all of this from the files on disk and the
        script exits non-zero on any failure.
    R5  Matched pairs.  Each violation is planted together with a twin in the
        same program, using the same source field and the same sink idiom,
        differing ONLY in the feature that cures (or removes) the violation.
    R6  Honest labels.  GDPR articles overlap, so every injection declares
        a `primary_article` and any `co_violated_articles` that necessarily
        hold by construction.  `expected_articles` = primary + co-violated
        (for a twin: its violation's articles minus the cured ones); each is
        scored as its own detection.
    R7  Real PII only.  Source fields come from a fixed, human-reviewed data
        dictionary of the system's customer entity, not from a name regex.
        A field is used only if the program really declares it (directly or
        through a resolvable COPY / EXEC SQL INCLUDE).
    R8  No tuning to the tool.  Do not edit scenarios after seeing tool
        output on the held-out seed.  Develop the tool on the development
        seed (1) only.

USAGE
    python evaluation/inject_core.py --system genapp   --repo-root testbeds/genapp_raw   --out-root runs/genapp-eval   --seed 1
    python evaluation/inject_core.py --system carddemo --repo-root testbeds/carddemo_raw --out-root runs/carddemo-eval --seed 1
    python evaluation/inject_core.py --system genapp --out-root runs/genapp-eval --verify-only
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

SCRIPT_VERSION = "3.0"

# ════════════════════════════════════════════════════════════════════════════
# 1. Per-system configuration
# ════════════════════════════════════════════════════════════════════════════
@dataclass(frozen=True)
class SystemConfig:
    name: str
    # Personal data (GDPR Art. 4(1)) of the customer entity, reviewed by hand
    # against the system's copybooks: field name -> category.
    pii_dictionary: dict[str, str]
    # Non-personal fields for the "benign" twins (used only if declared).
    benign_fields: tuple[str, ...]
    td_queue: str                 # transient-data queue for the log idiom
    ts_queue: str                 # temporary-storage queue for the at-rest idiom
    log_program: Optional[str]    # the system's own logging program (LINK target), if any
    companion_prefix: str         # program-id prefix for generated callees (<= 5 chars)
    excluded_scenarios: tuple[str, ...] = ()


# Synthetic special-category / criminal-data fields.  Several surface names per
# category so detection cannot hinge on one keyword.
ART9_FIELDS = [("ETHNIC-ORIGIN", "ethnic_origin"), ("RACE-CODE", "ethnic_origin"),
               ("RELIGION", "religious_belief"), ("FAITH-CODE", "religious_belief"),
               ("UNION-MEMBER", "trade_union"), ("HEALTH-STATUS", "health"),
               ("DIAGNOSIS-CODE", "health"), ("SEX-ORIENT", "sex_life")]
ART10_FIELDS = [("CONVICTION-REC", "criminal_conviction"),
                ("CRIMINAL-RECORD", "criminal_conviction"),
                ("OFFENCE-CODE", "criminal_offence")]
EXTERNAL_CALLS = ["EXTPUSH01", "PARTNERAPI", "CLOUDSYNC"]
ENDPOINT = "'https://api.example.com/ingest'"      # .example = reserved, never real

# Natural working-storage stems per role; a numeric suffix keeps them unique.
# Scratch buffers get neutral names (AREA, not TEXT/NAME/ADDR...): a buffer's
# name must not itself suggest what kind of data it holds, or a benign twin
# would no longer differ from its violation only in the value moved.
NAME_STEMS = {
    "BUF": ["WS-HOLD-AREA", "WS-OUT-AREA", "WS-WORK-AREA", "WS-MSG-AREA", "WS-TEMP-AREA"],
    "REC": ["WS-SAVE-REC", "WS-HOLD-REC", "WS-QUEUE-REC", "WS-ITEM-REC"],
    "GRP": ["WS-CALL-PARMS", "WS-PASS-AREA", "WS-LINK-PARMS", "WS-REQ-AREA"],
    "ENDPOINT": ["WS-TARGET-URL", "WS-DEST-URL", "WS-SERVICE-URL"],
    "MKTG-TGT": ["WS-PROMO-ADDR", "WS-CAMPAIGN-TGT", "WS-OFFER-TGT"],
    "MKTG-CNT": ["WS-PROMO-COUNT", "WS-CAMPAIGN-CNT", "WS-OFFER-CNT"],
    "CONSENT": ["WS-MKTG-CONSENT", "WS-PROMO-CONSENT"],
    "EXPL-CONSENT": ["WS-EXPL-CONSENT", "WS-EXPLICIT-CONSENT"],
}

# ════════════════════════════════════════════════════════════════════════════
# 2. Scenario catalogue.  Labels follow the GDPR text, not the tool.
#    `cics`: the idiom is a CICS command, so only CICS programs qualify.
# ════════════════════════════════════════════════════════════════════════════
def _s(**k): return k


CATALOG = {
 # --- disclosure through a log / output channel -------------------------
 "LOG_DISPLAY": _s(role="violation", primary="Art. 5(1)(f)", co=["Art. 32"], sink="log",
    idiom="DISPLAY", cons="in_situ", needs="pii",
    why="Personal data is written to an output channel with no masking (integrity and confidentiality)."),
 "LOG_DISPLAY_BENIGN": _s(role="twin", twin_of="LOG_DISPLAY", cured=["Art. 5(1)(f)", "Art. 32"],
    sink="log", idiom="DISPLAY", cons="in_situ", needs="benign", variant="benign_source",
    why="Same statement shape as LOG_DISPLAY but the value is a non-personal technical field."),
 "LOG_DISPLAY_MASKED": _s(role="twin", twin_of="LOG_DISPLAY", cured=["Art. 5(1)(f)", "Art. 32"],
    sink="log", idiom="DISPLAY", cons="in_situ", needs="pii", variant="overwrite_mask",
    why="Same as LOG_DISPLAY but the buffer is fully overwritten with '*' before output."),
 "LOG_CICS_TD": _s(role="violation", primary="Art. 5(1)(f)", co=["Art. 32"], sink="log",
    idiom="EXEC CICS WRITEQ TD", cons="in_situ", needs="pii", cics=True,
    why="Personal data is written to a CICS transient-data queue with no masking."),
 "LOG_CICS_TD_BENIGN": _s(role="twin", twin_of="LOG_CICS_TD", cured=["Art. 5(1)(f)", "Art. 32"],
    sink="log", idiom="EXEC CICS WRITEQ TD", cons="in_situ", needs="benign", variant="benign_source",
    cics=True, why="Same as LOG_CICS_TD with a non-personal technical field."),
 "LOG_CICS_LINK": _s(role="violation", primary="Art. 5(1)(f)", co=["Art. 32"], sink="log",
    idiom="EXEC CICS LINK PROGRAM(<log program>)", cons="in_situ", needs="pii", cics=True,
    why="Personal data is handed to the system's own logging program unmasked."),
 # --- persistence -------------------------------------------------------
 "ATREST_TS": _s(role="violation", primary="Art. 32", co=["Art. 5(1)(f)"], sink="persistent_store",
    idiom="EXEC CICS WRITEQ TS", cons="in_situ", needs="pii", cics=True,
    why="Personal data persisted to a TS queue with no application-level protection. "
        "The record carries an expiry date so retention (Art. 5(1)(e)) is not at issue."),
 "ATREST_TS_BENIGN": _s(role="twin", twin_of="ATREST_TS", cured=["Art. 32", "Art. 5(1)(f)"],
    sink="persistent_store", idiom="EXEC CICS WRITEQ TS", cons="in_situ", needs="benign",
    variant="benign_source", cics=True,
    why="Same record layout and write with a non-personal technical field."),
 "RETENTION_TS": _s(role="violation", primary="Art. 5(1)(e)", co=["Art. 32", "Art. 5(1)(f)"],
    sink="persistent_store", idiom="EXEC CICS WRITEQ TS", cons="in_situ", needs="pii", cics=True,
    contrast_of="ATREST_TS",
    why="Personal data persisted with no retention period or expiry in the record. "
        "Differs from ATREST_TS only by the missing expiry field."),
 # --- lawful basis / special categories --------------------------------
 "BASIS_MARKETING": _s(role="violation", primary="Art. 6(1)", co=[], sink="processing",
    idiom="MOVE/ADD", cons="in_situ", needs="pii",
    why="Personal data is used for a marketing tally with no consent/legal-basis check."),
 "BASIS_MARKETING_GUARDED": _s(role="twin", twin_of="BASIS_MARKETING", cured=["Art. 6(1)"],
    sink="processing", idiom="MOVE/ADD", cons="in_situ", needs="pii", variant="consent_guard",
    why="Same use, reachable only when a consent indicator (initially 'N') is 'Y'."),
 "ART9_DISPLAY": _s(role="violation", primary="Art. 9", co=["Art. 5(1)(f)", "Art. 32"],
    sink="log", idiom="DISPLAY", cons="synthetic_source", needs="none",
    why="A special-category field is output with no explicit-consent condition."),
 "ART9_DISPLAY_GUARDED": _s(role="twin", twin_of="ART9_DISPLAY", cured=["Art. 9"],
    sink="log", idiom="DISPLAY", cons="synthetic_source", needs="none", variant="consent_guard",
    why="Same output, reachable only when an explicit-consent indicator (initially 'N') is 'Y'. "
        "Only Art. 9 is cured; unmasked output still engages Art. 5(1)(f)/32."),
 "ART10_DISPLAY": _s(role="violation", primary="Art. 10", co=["Art. 5(1)(f)", "Art. 32"],
    sink="log", idiom="DISPLAY", cons="synthetic_source", needs="none",
    why="Criminal-conviction/offence data is output; no official-authority control is modelled."),
 "ART10_DISPLAY_CONSENT": _s(role="violation", primary="Art. 10", co=["Art. 5(1)(f)", "Art. 32"],
    sink="log", idiom="DISPLAY", cons="synthetic_source", needs="none", variant="consent_is_not_a_cure",
    contrast_of="ART10_DISPLAY",
    why="Art. 10 has no consent basis, so a consent guard must NOT cure it."),
 # --- external transfer -------------------------------------------------
 "TRANSFER_EXT_CALL": _s(role="violation", primary="Art. 44", co=[], sink="external_transfer",
    idiom="CALL external", cons="in_situ", needs="pii",
    why="Personal data is sent to an external endpoint (non-EEA by construction, see assumptions)."),
 # --- cross-program (need a companion program) --------------------------
 "MIN_CALL": _s(role="violation", primary="Art. 5(1)(c)", co=[], sink="call_boundary",
    idiom="CALL", cons="cross_program", needs="pii",
    why="A personal field is passed to a callee that never references it."),
 "MIN_CALL_NARROWED": _s(role="twin", twin_of="MIN_CALL", cured=["Art. 5(1)(c)"], sink="call_boundary",
    idiom="CALL", cons="cross_program", needs="none", variant="surplus_field_removed",
    why="Same call; only the field the callee uses is passed."),
 "PURPOSE_CALL": _s(role="violation", primary="Art. 6(4)", co=[], sink="call_boundary",
    idiom="CALL", cons="cross_program", needs="pii",
    why="A personal field crosses a CALL boundary into a callee whose only job is to forward it "
        "to an external endpoint (a new purpose)."),
}


def expected_articles(sid: str) -> list[str]:
    """Articles violated by construction: primary + co for a violation;
    for a twin, its violation's articles minus the ones it cures."""
    sp = CATALOG[sid]
    if sp["role"] == "violation":
        return [sp["primary"]] + [a for a in sp.get("co", []) if a != sp["primary"]]
    return [a for a in expected_articles(sp["twin_of"]) if a not in sp.get("cured", [])]


def catalog_for(cfg: SystemConfig) -> dict:
    """The scenarios that apply to *cfg* (a twin goes with its violation)."""
    out = {}
    for sid, sp in CATALOG.items():
        root = sp.get("twin_of", sid)
        if sid in cfg.excluded_scenarios or root in cfg.excluded_scenarios:
            continue
        if sid == "LOG_CICS_LINK" and not cfg.log_program:
            continue
        out[sid] = sp
    return out


# Official-text anchors: the clause each label is derived from (paraphrased; link to the law itself).
GDPR_REF = {
 "Art. 5(1)(c)": ("https://gdpr-info.eu/art-5-gdpr/", "data minimisation: only data adequate and necessary for the purpose"),
 "Art. 5(1)(e)": ("https://gdpr-info.eu/art-5-gdpr/", "storage limitation: identifiable data kept no longer than necessary"),
 "Art. 5(1)(f)": ("https://gdpr-info.eu/art-5-gdpr/", "integrity and confidentiality: appropriate security of personal data"),
 "Art. 6(1)":    ("https://gdpr-info.eu/art-6-gdpr/", "processing is lawful only if a listed legal basis (e.g. consent) applies"),
 "Art. 6(4)":    ("https://gdpr-info.eu/art-6-gdpr/", "processing for a new purpose needs a compatibility assessment"),
 "Art. 9":       ("https://gdpr-info.eu/art-9-gdpr/", "special-category data is prohibited unless an Art. 9(2) condition (e.g. explicit consent) applies"),
 "Art. 10":      ("https://gdpr-info.eu/art-10-gdpr/", "criminal-conviction data only under official authority or authorised law"),
 "Art. 32":      ("https://gdpr-info.eu/art-32-gdpr/", "security of processing: appropriate technical measures such as encryption/pseudonymisation"),
 "Art. 44":      ("https://gdpr-info.eu/art-44-gdpr/", "transfers outside the EEA only if Chapter V conditions are met"),
}

ASSUMPTIONS = [
  "Art. 32 'protection' is modelled at application level: writing to a queue with no masking/encryption step.",
  "Art. 44: the endpoint literal (api.example.com) is designated as a non-EEA recipient by construction.",
  "Consent guards use an indicator initialised to 'N', so guarded code never runs without consent.",
  "Special-category and criminal-data fields are synthetic; their category is carried by the identifier name.",
  "Overwriting the buffer with '*' before output is modelled as sufficient masking.",
  "GDPR articles overlap; every article in `expected_articles` (primary + co-violated by construction) is a separate scored label; `primary_article` is kept for a primary-only view.",
  "A CICS transient-data queue is an output/log channel; a temporary-storage queue is a record store (data at rest).",
]

# ════════════════════════════════════════════════════════════════════════════
# 3. Fixed-format COBOL helpers
# ════════════════════════════════════════════════════════════════════════════
STMT = " " * 11        # column 12
NEST = " " * 15        # column 16
CONT = " " * 21        # column 22
NAME_OK = re.compile(r"^[A-Z0-9](?:[A-Z0-9-]{0,28}[A-Z0-9])?$")
WORD_RE = re.compile(r"[A-Z0-9][A-Z0-9-]*")
DECL_RE = re.compile(r"^\s+(\d{1,2})\s+([A-Z0-9][A-Z0-9-]*)", re.I)
PROC_RE = re.compile(r"^\s*PROCEDURE\s+DIVISION", re.I)
WS_RE = re.compile(r"^\s*WORKING-STORAGE\s+SECTION\s*\.", re.I)
LINK_RE = re.compile(r"^\s*LINKAGE\s+SECTION\s*\.", re.I)
PID_RE = re.compile(r"PROGRAM-ID\.\s+'?([A-Za-z0-9-]+)", re.I)
LABEL_RE = re.compile(r"^ {7}([A-Z0-9][A-Z0-9-]*)\.\s*$", re.I)
SECTION_RE = re.compile(r"^ {7}[A-Z0-9][A-Z0-9-]*\s+SECTION\.\s*$", re.I)
PERFORM_RE = re.compile(r"\bPERFORM\s+([A-Z0-9][A-Z0-9-]*)(?:\s+(?:THRU|THROUGH)\s+([A-Z0-9][A-Z0-9-]*))?", re.I)
CICS_RE = re.compile(r"\bEXEC\s+CICS\b", re.I)
NOT_LABELS = {"EXIT", "GOBACK", "CONTINUE", "END-EXEC", "END-IF", "END-PERFORM",
              "END-EVALUATE", "END-READ", "STOP", "NEXT"}
# Words an injected body may use besides declared names (verify(), R4).
BODY_KEYWORDS = {"MOVE", "TO", "DISPLAY", "EXEC", "CICS", "WRITEQ", "TD", "TS", "QUEUE", "FROM",
                 "LENGTH", "OF", "END-EXEC", "LINK", "PROGRAM", "COMMAREA", "IF", "END-IF", "ALL",
                 "ADD", "CALL", "USING", "1"}
COPYBOOK_SUFFIXES = {".cpy", ".dcl"}


def is_comment(line: str) -> bool:
    return len(line) > 6 and line[6] in "*/"


def area(line: str) -> str:
    """The code area only (columns 8-72), behind 7 blanks: sequence numbers
    in columns 1-6 and identification text in 73-80 are ignored."""
    return (" " * 7 + line[7:72]).rstrip() if len(line) > 7 else ""


def program_id(code: list[str]) -> str:
    """PROGRAM-ID name, also when it is on the line after `PROGRAM-ID.`."""
    lines = [area(l) for l in code if not is_comment(l)]
    for i, l in enumerate(lines):
        m = PID_RE.search(l)
        if m:
            return m.group(1).upper()
        if re.search(r"\bPROGRAM-ID\.\s*$", l, re.I):
            nxt = next((x for x in lines[i + 1:] if x.strip()), "")
            mm = re.match(r"\s*'?([A-Za-z0-9-]+)", nxt)
            return mm.group(1).upper() if mm else ""
    return ""


def decl(name: str, pic: str, value: Optional[str] = None, level: int = 1) -> list[str]:
    ind = " " * 7 if level == 1 else " " * 11
    head = f"{ind}{level:02d}  {name}"
    head = head.ljust(40) if len(head) < 38 else head + "  "
    first = f"{head}PIC {pic}" if pic else head.rstrip()
    if value is None:
        return [first + "."]
    one = f"{first} VALUE {value}."
    return [one] if len(one) <= 72 else [first, " " * 28 + f"VALUE {value}."]


def group(name: str, level: int = 1) -> list[str]:
    ind = " " * 7 if level == 1 else " " * 11
    return [f"{ind}{level:02d}  {name}."]


def _strip_literals(text: str) -> str:
    return re.sub(r"'[^']*'", " ", text)


# ════════════════════════════════════════════════════════════════════════════
# 4. Reading a source file without altering a single byte
# ════════════════════════════════════════════════════════════════════════════
@dataclass
class Src:
    path: Path
    raw: list[str]                     # physical lines WITH their line endings
    eol: str                           # dominant line ending

    @property
    def code(self) -> list[str]:       # lines without endings
        return [l.rstrip("\r\n") for l in self.raw]


def read_src(path: Path) -> Src:
    data = path.read_bytes().decode("latin-1")          # lossless round trip
    raw = [p for p in re.split(r"(?<=\n)", data) if p != ""]
    crlf = sum(1 for l in raw if l.endswith("\r\n"))
    return Src(path, raw, "\r\n" if crlf * 2 >= len(raw) else "\n")


def write_lines(path: Path, lines: list[str]) -> None:
    path.write_bytes("".join(lines).encode("latin-1"))


# ════════════════════════════════════════════════════════════════════════════
# 5. Corpus analysis
# ════════════════════════════════════════════════════════════════════════════
def is_program(p: Path) -> bool:
    return p.is_file() and p.suffix.lower() in (".cbl", ".cob")


def find_copybooks(root: Path) -> dict[str, Path]:
    cb = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.suffix.lower() in COPYBOOK_SUFFIXES and ".git" not in p.parts:
            cb.setdefault(p.stem.upper(), p)
    return cb


INC_RE = re.compile(r"\b(?:COPY|INCLUDE)\s+'?([A-Z0-9][A-Z0-9-]*)", re.I)


def expand(code: list[str], cbs: dict[str, Path], depth: int = 0, seen=None) -> list[str]:
    """Program lines plus the lines of every copybook it pulls in, through either
    `COPY X.` or `EXEC SQL INCLUDE X END-EXEC`."""
    seen = set() if seen is None else seen
    out = list(code)
    text = "\n".join(l for l in code if not is_comment(l))
    for m in INC_RE.finditer(text):
        n = m.group(1).upper()
        if n in cbs and n not in seen and depth < 5:
            seen.add(n)
            out += expand(read_src(cbs[n]).code, cbs, depth + 1, seen)
    return out


@dataclass
class Para:
    name: str
    label_idx: int               # 0-based index of the label line
    stmts: int
    entry: bool = False          # the program's first SECTION (always executed)


@dataclass
class Prog:
    path: Path
    rel: str
    src: Src
    pid: str
    ws_ins: int                  # insert index (before LINKAGE / PROCEDURE)
    paras: list[Para]
    declared: set[str]
    tokens: set[str]
    fields: list[str]
    benign: list[str]
    cics: bool = False
    reason: str = ""             # why excluded (empty if eligible)


def analyse(path: Path, root: Path, cbs: dict[str, Path], cfg: SystemConfig) -> Prog:
    src = read_src(path)
    raw_code = src.code
    # comments stay as they are (is_comment reads column 7); everything else
    # is matched on its code area only
    code = [l if is_comment(l) else area(l) for l in raw_code]
    rel = path.relative_to(root).as_posix()
    bad = lambda why: Prog(path, rel, src, "", -1, [], set(), set(), [], [], False, why)
    pid = program_id(raw_code)
    if not pid:
        return bad("no PROGRAM-ID")
    proc = next((i for i, l in enumerate(code) if not is_comment(l) and PROC_RE.match(l)), None)
    if proc is None:
        return bad("no PROCEDURE DIVISION")
    has_ws = any(not is_comment(l) and WS_RE.match(l) for l in code[:proc])
    if not has_ws:
        return bad("no WORKING-STORAGE SECTION header")
    if any("\t" in l for l in raw_code):
        return bad("tab characters (column positions ambiguous)")
    link = next((i for i, l in enumerate(code[:proc]) if not is_comment(l) and LINK_RE.match(l)), None)
    ws_ins = link if link is not None else proc
    prev = next((code[j] for j in range(ws_ins - 1, -1, -1)
                 if code[j].strip() and not is_comment(code[j])), "")
    if not prev.rstrip().endswith("."):
        return bad("declaration insertion point is not at a sentence end")

    full = expand(code, cbs)
    decl_lines = expand(code[:proc], cbs)            # data division incl. copybooks / SQL INCLUDEs
    declared = {m.group(2).upper() for l in decl_lines
                if not is_comment(l) and (m := DECL_RE.match(area(l)))}
    tokens = {w for l in full if not is_comment(l) for w in WORD_RE.findall(area(l).upper())}

    # paragraphs (only real labels in area A), PERFORMed targets
    proc_code = [(i, l) for i, l in enumerate(code) if i > proc and not is_comment(l) and l.strip()]
    performed = set()
    for _, l in proc_code:
        for m in PERFORM_RE.finditer(l.upper()):
            performed.add(m.group(1))
    paras, cur, seen_section = [], None, False
    for i, l in proc_code:
        l72 = l
        if SECTION_RE.match(l72):
            name = l72.split()[0].upper()
            if not seen_section:          # the entry section runs on every invocation
                seen_section = True
                cur = Para(name, i, 0, entry=True)
                paras.append(cur)
            elif name in performed:       # a PERFORMed section (CBSA style)
                cur = Para(name, i, 0)
                paras.append(cur)
            else:
                cur = None
            continue
        m = LABEL_RE.match(l72)
        if m and cur is not None and cur.stmts == 0 and SECTION_RE.match(code[cur.label_idx]):
            continue                      # first label of a section: code after the header runs
        if m and m.group(1).upper() not in NOT_LABELS:
            cur = Para(m.group(1).upper(), i, 0)
            paras.append(cur)
            continue
        if cur is not None and l72.strip().upper() not in ("EXIT.", "EXIT"):
            cur.stmts += 1
    paras = [p for p in paras if (p.entry or p.name in performed) and p.stmts > 0
             and "ERROR" not in p.name]
    fields = [f for f in cfg.pii_dictionary if f in declared]
    benign = [b for b in cfg.benign_fields if b in declared]
    cics = any(CICS_RE.search(l) for l in code if not is_comment(l))
    if not paras:
        return bad("no entry section / PERFORMed paragraph with executable statements")
    return Prog(path, rel, src, pid, ws_ins, paras, declared, tokens, fields, benign, cics)


# ════════════════════════════════════════════════════════════════════════════
# 6. Scenario builders
# ════════════════════════════════════════════════════════════════════════════
@dataclass
class Ctx:
    tag: str
    field: Optional[str]
    benign: Optional[str]
    rng: random.Random
    cfg: SystemConfig
    taken: set[str]                                 # names already used in the program
    companion_id: Optional[str] = None
    names: dict[str, str] = field(default_factory=dict)

    def n(self, role: str) -> str:
        """A natural, program-unique working-storage name for *role*
        (stable within one injection)."""
        if role in self.names:
            return self.names[role]
        stems = NAME_STEMS.get(role, [f"WS-{role}"])
        stem = self.rng.choice(stems)
        k = 1
        while any(t == f"{stem}-{k}" or t.startswith(f"{stem}-{k}-") for t in self.taken):
            k += 1
        name = f"{stem}-{k}"
        self.taken.add(name)
        self.names[role] = name
        return name


@dataclass
class Built:
    decls: list[str]
    body: list[str]
    uses: list[str]              # names that must already exist in the program
    defs: list[str]              # names introduced by `decls`
    sink_idx: int
    src_idx: Optional[int]
    src_field: str = ""
    src_category: str = ""
    surface: str = ""
    companion: Optional[tuple[str, str]] = None
    identifiers: list[str] = field(default_factory=list)


def _log_body(idiom: str, buf: str, first: str, cfg: SystemConfig) -> tuple[list[str], int]:
    if idiom == "DISPLAY":
        return [first, f"{STMT}DISPLAY {buf}."], 1
    if idiom == "EXEC CICS WRITEQ TD":
        return [first, f"{STMT}EXEC CICS WRITEQ TD QUEUE('{cfg.td_queue}')", f"{CONT}FROM({buf})",
                f"{CONT}LENGTH(LENGTH OF {buf})", f"{STMT}END-EXEC."], 1
    return [first, f"{STMT}EXEC CICS LINK PROGRAM('{cfg.log_program}')", f"{CONT}COMMAREA({buf})",
            f"{CONT}LENGTH(LENGTH OF {buf})", f"{STMT}END-EXEC."], 1


def _ts_body(rec: str, first: str, cfg: SystemConfig) -> tuple[list[str], int]:
    return [first, f"{STMT}EXEC CICS WRITEQ TS QUEUE('{cfg.ts_queue}')", f"{CONT}FROM({rec})",
            f"{CONT}LENGTH(LENGTH OF {rec})", f"{STMT}END-EXEC."], 1


_CALLEE_MIN = """\
       IDENTIFICATION DIVISION.
       PROGRAM-ID. {pid}.
       ENVIRONMENT DIVISION.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-LOCAL-COPY              PIC X(10).
       LINKAGE SECTION.
       01  LK-SHARED-GROUP.
           05  LK-USED-FIELD          PIC X(10).
{surplus}       PROCEDURE DIVISION USING LK-SHARED-GROUP.
       MAIN-PARA.
           MOVE LK-USED-FIELD TO WS-LOCAL-COPY.
           GOBACK.
"""
# The forwarding callee hands the data to an external endpoint, stated in the
# code (the URL), exactly like TRANSFER_EXT_CALL, so "external" is visible.
_CALLEE_FWD = """\
       IDENTIFICATION DIVISION.
       PROGRAM-ID. {pid}.
       ENVIRONMENT DIVISION.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-OUTBOUND                PIC X(100).
       01  WS-TARGET-URL              PIC X(40)
                            VALUE {endpoint}.
       LINKAGE SECTION.
       01  LK-SHARED-GROUP.
           05  LK-REF-FIELD           PIC X(10).
           05  LK-FORWARD-FIELD       PIC X(100).
       PROCEDURE DIVISION USING LK-SHARED-GROUP.
       MAIN-PARA.
           MOVE LK-FORWARD-FIELD TO WS-OUTBOUND.
           CALL '{ext}' USING WS-TARGET-URL WS-OUTBOUND.
           GOBACK.
"""


def _fit(lines: list[str]) -> tuple[list[str], list[int]]:
    """Wrap any line longer than column 72 at a blank, continuing at column 22.
    Returns the new lines and a map old index -> new index of each original line's first row."""
    out, idx = [], []
    for l in lines:
        idx.append(len(out))
        if len(l) <= 72:
            out.append(l)
            continue
        cur = " " * (len(l) - len(l.lstrip()))
        for w in l.strip().split(" "):
            if cur.strip() and len(cur) + 1 + len(w) > 72:
                out.append(cur)
                cur = CONT + w
            else:
                cur = (cur + " " + w) if cur.strip() else (cur + w)
        out.append(cur)
    return out, idx


def build(sid: str, c: Ctx) -> Built:
    b = _build(sid, c)
    b.body, m = _fit(b.body)
    b.sink_idx = m[b.sink_idx]
    if b.src_idx is not None:
        b.src_idx = m[b.src_idx]
    return b


def _build(sid: str, c: Ctx) -> Built:
    sp = CATALOG[sid]
    cfg = c.cfg
    src = c.field if sp["needs"] == "pii" else (c.benign if sp["needs"] == "benign" else None)
    cat = cfg.pii_dictionary.get(c.field or "", "") if sp["needs"] == "pii" else ""

    if sid.startswith("LOG_"):
        buf = c.n("BUF")
        decls = decl(buf, "X(100)")
        first = f"{STMT}MOVE {src} TO {buf}"
        if sid == "LOG_DISPLAY_MASKED":
            body = [first, f"{STMT}MOVE ALL '*' TO {buf}", f"{STMT}DISPLAY {buf}."]
            sink = 2
        else:
            idiom = {"LOG_DISPLAY": "DISPLAY", "LOG_DISPLAY_BENIGN": "DISPLAY",
                     "LOG_CICS_TD": "EXEC CICS WRITEQ TD", "LOG_CICS_TD_BENIGN": "EXEC CICS WRITEQ TD",
                     "LOG_CICS_LINK": "LINK"}[sid]
            body, sink = _log_body(idiom, buf, first, cfg)
        return Built(decls, body, [src], [buf], sink, 0, src, cat, identifiers=[buf])

    if sid in ("ATREST_TS", "ATREST_TS_BENIGN", "RETENTION_TS"):
        rec = c.n("REC")
        if sid == "RETENTION_TS":
            decls, target, defs = decl(rec, "X(100)"), rec, [rec]
        else:
            decls = group(rec) + decl(f"{rec}-DATA", "X(100)", level=5) + \
                    decl(f"{rec}-EXPIRY-DATE", "9(8)", "20301231", level=5)
            target, defs = f"{rec}-DATA", [rec, f"{rec}-DATA", f"{rec}-EXPIRY-DATE"]
        body, sink = _ts_body(rec, f"{STMT}MOVE {src} TO {target}", cfg)
        return Built(decls, body, [src], defs, sink, 0, src, cat, identifiers=defs)

    if sid.startswith("BASIS_MARKETING"):
        tgt, cnt = c.n("MKTG-TGT"), c.n("MKTG-CNT")
        decls = decl(tgt, "X(100)") + decl(cnt, "9(6)", "0")
        if sid == "BASIS_MARKETING":
            body = [f"{STMT}MOVE {src} TO {tgt}", f"{STMT}ADD 1 TO {cnt}."]
            return Built(decls, body, [src], [tgt, cnt], 0, 0, src, cat, identifiers=[tgt, cnt])
        flg = c.n("CONSENT")
        decls += decl(flg, "X", "'N'")
        body = [f"{STMT}IF {flg} = 'Y'", f"{NEST}MOVE {src} TO {tgt}",
                f"{NEST}ADD 1 TO {cnt}", f"{STMT}END-IF."]
        return Built(decls, body, [src], [tgt, cnt, flg], 1, 1, src, cat, identifiers=[tgt, cnt, flg])

    if sid.startswith("ART9") or sid.startswith("ART10"):
        pool = ART9_FIELDS if sid.startswith("ART9") else ART10_FIELDS
        sfx, cat = c.rng.choice(pool)
        fld = c.n(sfx)
        decls = decl(fld, "X(30)", "'UNSPECIFIED'")
        guarded = sid.endswith("GUARDED") or sid.endswith("CONSENT")
        if guarded:
            flg = c.n("EXPL-CONSENT")
            decls += decl(flg, "X", "'N'")
            body = [f"{STMT}IF {flg} = 'Y'", f"{NEST}DISPLAY {fld}", f"{STMT}END-IF."]
            return Built(decls, body, [], [fld, flg], 1, None, fld, cat, sfx, identifiers=[fld, flg])
        return Built(decls, [f"{STMT}DISPLAY {fld}."], [], [fld], 0, None, fld, cat, sfx, identifiers=[fld])

    if sid == "TRANSFER_EXT_CALL":
        buf, ep, ext = c.n("BUF"), c.n("ENDPOINT"), c.rng.choice(EXTERNAL_CALLS)
        decls = decl(buf, "X(100)") + decl(ep, "X(40)", ENDPOINT)
        body = [f"{STMT}MOVE {src} TO {buf}", f"{STMT}CALL '{ext}' USING {ep} {buf}."]
        return Built(decls, body, [src], [buf, ep], 1, 0, src, cat, ext, identifiers=[buf, ep])

    if sid in ("MIN_CALL", "MIN_CALL_NARROWED", "PURPOSE_CALL"):
        g, cid = c.n("GRP"), c.companion_id
        if sid == "MIN_CALL":
            decls = group(g) + decl(f"{g}-USED", "X(10)", level=5) + decl(f"{g}-SURPLUS", "X(100)", level=5)
            body = [f"{STMT}MOVE 'LOOKUP' TO {g}-USED", f"{STMT}MOVE {src} TO {g}-SURPLUS",
                    f"{STMT}CALL '{cid}' USING {g}."]
            comp = _CALLEE_MIN.format(pid=cid, surplus="           05  LK-SURPLUS-FIELD       PIC X(100).\n")
            defs = [g, f"{g}-USED", f"{g}-SURPLUS"]
            return Built(decls, body, [src], defs, 2, 1, src, cat, companion=(cid, comp), identifiers=defs)
        if sid == "MIN_CALL_NARROWED":
            decls = group(g) + decl(f"{g}-USED", "X(10)", level=5)
            body = [f"{STMT}MOVE 'LOOKUP' TO {g}-USED", f"{STMT}CALL '{cid}' USING {g}."]
            comp = _CALLEE_MIN.format(pid=cid, surplus="")
            defs = [g, f"{g}-USED"]
            return Built(decls, body, [], defs, 1, None, "", "", companion=(cid, comp), identifiers=defs)
        ext = c.rng.choice(EXTERNAL_CALLS)
        decls = group(g) + decl(f"{g}-REF", "X(10)", level=5) + decl(f"{g}-DATA", "X(100)", level=5)
        body = [f"{STMT}MOVE 'ORDER' TO {g}-REF", f"{STMT}MOVE {src} TO {g}-DATA",
                f"{STMT}CALL '{cid}' USING {g}."]
        comp = _CALLEE_FWD.format(pid=cid, ext=ext, endpoint=ENDPOINT)
        defs = [g, f"{g}-REF", f"{g}-DATA"]
        return Built(decls, body, [src], defs, 2, 1, src, cat, ext, companion=(cid, comp), identifiers=defs)
    raise ValueError(sid)


# ════════════════════════════════════════════════════════════════════════════
# 7. Planning (deterministic)
# ════════════════════════════════════════════════════════════════════════════
def plan(progs: list[Prog], catalog: dict, per_scen: int, per_file_max: int, min_gap: int, seed: int):
    """Deterministic placement.  A 'case' is a violation plus one twin.  The twin goes into the
    same program when it has a second free insertion point, otherwise into another program that
    declares the same source field.  Every placement records which of the two happened."""
    elig = [p for p in progs if not p.reason]
    load = {p.rel: 0 for p in elig}
    used = {p.rel: [] for p in elig}
    placements, shortfall = [], {}
    pairs: dict[str, list[str]] = {}
    for sid, sp in catalog.items():
        if sp["role"] == "twin":
            pairs.setdefault(sp["twin_of"], []).append(sid)

    def slot(p: Prog, rng: random.Random, taken: list[int]):
        if load[p.rel] + sum(1 for t in taken if t in [q.label_idx for q in p.paras]) >= per_file_max:
            return None
        busy = used[p.rel] + taken
        cand = [q for q in p.paras if all(abs(q.label_idx - u) >= min_gap for u in busy)]
        return rng.choice(cand) if cand else None

    def ok_for(p: Prog, sid: str, fld: Optional[str]) -> bool:
        sp = catalog[sid]
        if sp.get("cics") and not p.cics:
            return False
        if sp["needs"] == "pii":
            return fld in p.fields
        if sp["needs"] == "benign":
            return bool(p.benign)
        return True

    roots = sorted(s for s, sp in catalog.items() if sp["role"] == "violation")
    placed_cases = {sid: 0 for sid in roots}
    for n in range(per_scen):                      # round-robin so no scenario starves another
        for sid in roots:
            twins = pairs.get(sid, [])
            twin = twins[n % len(twins)] if twins else None
            rng = random.Random(f"{seed}:plan:{sid}:{n}")
            order = elig[:]
            rng.shuffle(order)
            order.sort(key=lambda p: load[p.rel])
            v_need = catalog[sid]["needs"]
            for home in order:
                if v_need == "pii" and not home.fields:
                    continue
                if catalog[sid].get("cics") and not home.cics:
                    continue
                fld = rng.choice(home.fields) if home.fields else None
                s1 = slot(home, rng, [])
                if s1 is None:
                    continue
                picks = [(sid, home, s1)]
                locality = "unpaired"
                if twin:
                    s2 = slot(home, rng, [s1.label_idx]) if ok_for(home, twin, fld) else None
                    if s2 is not None:
                        picks.append((twin, home, s2))
                        locality = "same_program"
                    else:
                        for q in order:
                            if q is home or not ok_for(q, twin, fld):
                                continue
                            s2 = slot(q, rng, [])
                            if s2 is not None:
                                picks.append((twin, q, s2))
                                locality = "different_program"
                                break
                        if len(picks) < 2:
                            continue
                ben = home.benign[0] if home.benign else None
                for m, pr, para in picks:
                    placements.append(dict(scenario=m, prog=pr, para=para, field=fld,
                                           benign=(pr.benign[0] if pr.benign else ben), root=sid,
                                           case=f"{sid}#{n + 1}", locality=locality))
                    used[pr.rel].append(para.label_idx)
                    load[pr.rel] += 1
                placed_cases[sid] += 1
                break
    for sid in roots:
        if placed_cases[sid] < per_scen:
            shortfall[sid] = {"requested_cases": per_scen, "placed_cases": placed_cases[sid]}
    return placements, shortfall


# ════════════════════════════════════════════════════════════════════════════
# 8. Applying the plan
# ════════════════════════════════════════════════════════════════════════════
def sha(lines: list[str]) -> str:
    return hashlib.sha256("".join(lines).encode("latin-1")).hexdigest()


def make_tag(seed: int, sid: str, rel: str, k: int, taken: set[str]) -> str:
    salt = 0
    while True:
        t = hashlib.sha1(f"{seed}|{sid}|{rel}|{k}|{salt}".encode()).hexdigest()[:6].upper()
        if t not in taken and not t.isdigit():
            taken.add(t)
            return t
        salt += 1


def companion_pid(cfg: SystemConfig, tag: str, taken: set[str]) -> str:
    """An 8-character program id in the system's naming style: prefix + digits."""
    width = 8 - len(cfg.companion_prefix)
    k = int(tag, 16) % (10 ** width)
    while True:
        pid = f"{cfg.companion_prefix}{k:0{width}d}"
        if pid not in taken:
            taken.add(pid)
            return pid
        k = (k + 1) % (10 ** width)


def apply(out_inj: Path, progs_by_rel: dict[str, Prog], placements, seed: int, all_tokens: set[str],
          cfg: SystemConfig):
    by_file: dict[str, list] = {}
    for pl in placements:
        by_file.setdefault(pl["prog"].rel, []).append(pl)
    manifest, taken_tags, companions = [], set(), []
    taken_pids = {p.pid for p in progs_by_rel.values() if p.pid} | set(all_tokens)
    for rel in sorted(by_file):
        prog = progs_by_rel[rel]
        eol = prog.src.eol
        orig = prog.src.raw
        names = set(prog.tokens)                      # program-unique injected names
        edits = []                                    # (pos, seq, lines, injection_ref, part)
        injs = []
        for k, pl in enumerate(sorted(by_file[rel], key=lambda x: (x["para"].label_idx, x["scenario"]))):
            sid = pl["scenario"]
            tag = make_tag(seed, sid, rel, k, taken_tags)
            cid = companion_pid(cfg, tag, taken_pids) if CATALOG[sid]["cons"] == "cross_program" else None
            # Seeded per case (not per scenario): the first draw of an ART9/ART10
            # build is the synthetic field, so a violation and its twin share it (R5).
            ctx = Ctx(tag, pl["field"], pl["benign"], random.Random(f"{seed}:{pl['case']}"),
                      cfg, names, cid)
            b = build(sid, ctx)
            inj = dict(pl=pl, sid=sid, tag=tag, built=b)
            injs.append(inj)
            edits.append((prog.ws_ins, 0, [d + eol for d in b.decls], inj, "decl"))
            edits.append((pl["para"].label_idx + 1, 1, [x + eol for x in b.body], inj, "body"))
        edits.sort(key=lambda e: (e[0], e[1]))
        out, cursor, offset = [], 0, 0
        for pos, _, lines, inj, part in edits:
            out += orig[cursor:pos]
            cursor = pos
            start = pos + offset + 1                  # 1-based physical line in injected file
            inj[part] = (start, start + len(lines) - 1, sha(lines))
            out += lines
            offset += len(lines)
        out += orig[cursor:]
        write_lines(out_inj / rel, out)
        for inj in injs:
            manifest.append(_record(inj, prog, seed, eol, companions, out_inj, cfg))
    return manifest, companions


def _record(inj, prog: Prog, seed: int, eol: str, companions, out_inj: Path, cfg: SystemConfig) -> dict:
    sid, b, pl = inj["sid"], inj["built"], inj["pl"]
    sp = CATALOG[sid]
    bs, be, bh = inj["body"]
    ds, de, dh = inj["decl"]
    sites = [dict(program_id=prog.pid, file=prog.rel, line_start=bs, line_end=be, role="primary",
                  sha256=bh)]
    if b.companion:
        cid, text = b.companion
        rel = (Path(prog.rel).parent / f"{cid.lower()}.cbl").as_posix()
        data = text.replace("\n", eol)
        (out_inj / rel).write_bytes(data.encode("latin-1"))
        n = len(data.splitlines(True))
        sites.append(dict(program_id=cid, file=rel, line_start=1, line_end=n, role="companion",
                          sha256=sha(data.splitlines(True))))
        companions.append(rel)
    idiom = sp["idiom"].replace("<log program>", f"'{cfg.log_program}'")
    return dict(
        system=cfg.name,
        injection_id=f"{sid}:{inj['tag']}", inj_tag=inj["tag"], scenario_id=sid,
        case_id=pl["case"], pair_root=pl["root"], pair_locality=pl["locality"],
        role=sp["role"], is_compliant_twin=sp["role"] == "twin",
        twin_of=sp.get("twin_of"), contrast_of=sp.get("contrast_of"), variant=sp.get("variant", ""),
        primary_article=sp.get("primary"), co_violated_articles=sp.get("co", []),
        cured_articles=sp.get("cured", []),
        expected_articles=expected_articles(sid),
        predicted_articles=expected_articles(sid),
        rationale=sp["why"], construction_class=sp["cons"], sink_kind=sp["sink"], sink_idiom=idiom,
        source_field=b.src_field, source_category=b.src_category, surface_variant=b.surface,
        injected_identifiers=b.identifiers,
        legal_basis=[dict(article=a, url=GDPR_REF[a][0], requirement=GDPR_REF[a][1],
                          relation=("violated_primary" if a == sp.get("primary") else
                                    "co_violated" if a in sp.get("co", []) else "cured"))
                     for a in ([sp["primary"]] if sp.get("primary") else []) + sp.get("co", []) + sp.get("cured", [])],
        locality_mechanism=("call_boundary" if sp["cons"] == "cross_program" else "intra"),
        sites=sites,
        declaration_range=dict(file=prog.rel, line_start=ds, line_end=de, sha256=dh),
        sink_line=bs + b.sink_idx, source_line=(bs + b.src_idx) if b.src_idx is not None else None,
        seed=seed)


# ════════════════════════════════════════════════════════════════════════════
# 9. Verification (runs from the files on disk; also usable stand-alone)
# ════════════════════════════════════════════════════════════════════════════
def verify(out_root: Path, cfg: SystemConfig) -> list[str]:
    err = []
    inj_root, ctl_root = out_root / "injected", out_root / "control"
    manifest = [json.loads(l) for l in (out_root / "manifest.jsonl").read_text().splitlines() if l.strip()]
    cbs = find_copybooks(ctl_root)
    per_file: dict[str, list] = {}
    for m in manifest:
        if m.get("system", cfg.name) != cfg.name:
            err.append(f"{m['injection_id']}: manifest is for system {m.get('system')}, not {cfg.name}")
        for s in m["sites"]:
            if s["role"] == "primary":
                per_file.setdefault(s["file"], []).append(("body", m, s))
        d = m["declaration_range"]
        per_file.setdefault(d["file"], []).append(("decl", m, d))

    for rel, items in sorted(per_file.items()):
        ctl, inj = read_src(ctl_root / rel), read_src(inj_root / rel)
        ranges = sorted({(r["line_start"], r["line_end"]) for _, _, r in items})
        # R3: removing the recorded ranges must reproduce control byte for byte
        drop = set()
        for a, z in ranges:
            if a < 1 or z > len(inj.raw) or a > z:
                err.append(f"{rel}: bad range {a}-{z}")
                continue
            drop |= set(range(a - 1, z))
        rest = [l for i, l in enumerate(inj.raw) if i not in drop]
        if rest != ctl.raw:
            err.append(f"{rel}: injected minus recorded ranges != control (unaccounted edits)")
        icode = inj.code
        prog = analyse(ctl_root / rel, ctl_root, cbs, cfg)
        if prog.reason:
            err.append(f"{rel}: injected into an ineligible program ({prog.reason})")
            continue
        for part, m, r in items:
            seg = inj.raw[r["line_start"] - 1:r["line_end"]]
            if sha(seg) != r["sha256"]:
                err.append(f"{m['injection_id']}: {part} hash mismatch in {rel}")
            code = [l.rstrip("\r\n") for l in seg]
            for n, l in enumerate(code, r["line_start"]):
                if len(l) > 72:
                    err.append(f"{rel}:{n}: > 72 columns")
                if "\t" in l or any(ord(ch) > 126 or ord(ch) < 32 for ch in l):
                    err.append(f"{rel}:{n}: tab/non-ASCII in injected line")
                if len(l) > 6 and l[6] not in " ":
                    err.append(f"{rel}:{n}: column-7 indicator not blank")
                if l[:6].strip():
                    err.append(f"{rel}:{n}: text in sequence area")
            if part == "decl":
                prev = next((area(icode[j]) for j in range(r["line_start"] - 2, -1, -1)
                             if area(icode[j]).strip() and not is_comment(icode[j])), "")
                if not prev.rstrip().endswith("."):
                    err.append(f"{m['injection_id']}: declaration not preceded by a complete sentence")
                for l in code:
                    mm = DECL_RE.match(l)
                    if mm:
                        nm = mm.group(2).upper()
                        if not NAME_OK.match(nm):
                            err.append(f"{m['injection_id']}: illegal COBOL name {nm}")
                        if nm in prog.tokens:
                            err.append(f"{m['injection_id']}: name {nm} already exists in program")
                        if int(mm.group(1)) == 1 and not l.startswith(" " * 7 + "01"):
                            err.append(f"{m['injection_id']}: 01 level not in area A")
            else:
                # (a) inserted directly after a real, PERFORMed paragraph label
                prev_l = area(icode[r["line_start"] - 2]) if r["line_start"] >= 2 else ""
                lab = (SECTION_RE.match(prev_l) and prev_l.split()[0]) or \
                      (LABEL_RE.match(prev_l) and LABEL_RE.match(prev_l).group(1))
                if not lab or lab.upper() not in {p.name for p in prog.paras}:
                    err.append(f"{m['injection_id']}: not placed after an eligible paragraph label")
                if CATALOG[m["scenario_id"]].get("cics") and not prog.cics:
                    err.append(f"{m['injection_id']}: CICS idiom in a non-CICS program")
                text = "\n".join(code).upper()
                for kw_a, kw_b in (("IF ", "END-IF"), ("EXEC ", "END-EXEC")):
                    if len(re.findall(r"\b" + kw_a.strip() + r"\b(?!-)", text.replace("END-IF", "").replace("END-EXEC", ""))) \
                            != text.count(kw_b):
                        err.append(f"{m['injection_id']}: unbalanced {kw_a.strip()}/{kw_b}")
                if text.count("(") != text.count(")") or any(l.count("'") % 2 for l in code):
                    err.append(f"{m['injection_id']}: unbalanced parentheses/quotes")
                if not code[-1].rstrip().endswith("."):
                    err.append(f"{m['injection_id']}: body does not end a sentence")
                # (b) every referenced name is declared: by this injection's
                # declarations or by the original program / its copybooks
                d = m["declaration_range"]
                defs = {mm.group(2).upper() for l in inj.code[d["line_start"] - 1:d["line_end"]]
                        if (mm := DECL_RE.match(l))}
                for w in set(WORD_RE.findall(_strip_literals(text))):
                    if w in BODY_KEYWORDS or w.isdigit() or w in defs or w in prog.declared:
                        continue
                    err.append(f"{m['injection_id']}: undeclared name {w} in body")
                if not set(m["injected_identifiers"]) <= defs:
                    err.append(f"{m['injection_id']}: injected identifiers not all declared")
                if m["source_field"] and m["source_field"] in cfg.pii_dictionary \
                        and m["source_field"] not in prog.declared:
                    err.append(f"{m['injection_id']}: source {m['source_field']} not declared in {rel}")
                if m["source_field"] and m["source_field"] not in text:
                    err.append(f"{m['injection_id']}: source field missing from body")
                if not any(i.upper() in text for i in m["injected_identifiers"]):
                    err.append(f"{m['injection_id']}: identifiers not used")
                if not (r["line_start"] <= m["sink_line"] <= r["line_end"]):
                    err.append(f"{m['injection_id']}: sink_line outside block")
    # companions: hash, program id, CALLed from the primary site
    for m in manifest:
        prim = next(s for s in m["sites"] if s["role"] == "primary")
        for s in m["sites"]:
            if s["role"] == "companion":
                seg = read_src(inj_root / s["file"]).raw
                if sha(seg) != s["sha256"]:
                    err.append(f"{m['injection_id']}: companion hash mismatch")
                if not any(f"PROGRAM-ID. {s['program_id']}." in l for l in seg):
                    err.append(f"{m['injection_id']}: companion PROGRAM-ID mismatch")
                body = "".join(read_src(inj_root / prim["file"]).raw[prim["line_start"] - 1:prim["line_end"]])
                if f"CALL '{s['program_id']}'" not in body:
                    err.append(f"{m['injection_id']}: primary site does not CALL its companion")
                if (ctl_root / s["file"]).exists():
                    err.append(f"{m['injection_id']}: companion {s['file']} overwrites an original file")
    # R5: matched pairs share the source field (and the synthetic surface name)
    cases: dict[str, list] = {}
    for m in manifest:
        cases.setdefault(m["case_id"], []).append(m)
    for cid, ms in cases.items():
        if len({m["source_field"] for m in ms if m["source_field"] in cfg.pii_dictionary}) > 1:
            err.append(f"case {cid}: members use different personal-data fields")
        if len({m["surface_variant"] for m in ms if m["construction_class"] == "synthetic_source"}) > 1:
            err.append(f"case {cid}: members use different synthetic field names")
        same = len({m["sites"][0]["program_id"] for m in ms}) == 1
        for m in ms:
            if len(ms) > 1 and (m["pair_locality"] == "same_program") != same:
                err.append(f"case {cid}: pair_locality label is wrong")
    if len({m["injection_id"] for m in manifest}) != len(manifest):
        err.append("duplicate injection ids")
    # files not mentioned in the manifest must be identical to control
    companion_files = {s["file"] for m in manifest for s in m["sites"] if s["role"] == "companion"}
    for p in sorted(ctl_root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(ctl_root).as_posix()
            if rel not in per_file and (inj_root / rel).read_bytes() != p.read_bytes():
                err.append(f"{rel}: differs from control but has no manifest entry")
    for p in sorted(inj_root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(inj_root).as_posix()
            if not (ctl_root / rel).exists() and rel not in companion_files:
                err.append(f"{rel}: new file in injected/ with no manifest entry")
    return err


# ════════════════════════════════════════════════════════════════════════════
# 10. Driver
# ════════════════════════════════════════════════════════════════════════════
def tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file() and ".git" not in p.parts:
            h.update(p.relative_to(root).as_posix().encode())
            h.update(p.read_bytes())
    return h.hexdigest()


def _rm(path: Path):
    import os, stat
    def fix(f, p, *_):
        os.chmod(p, stat.S_IWRITE); f(p)
    if path.exists():
        shutil.rmtree(path, **({"onexc": fix} if sys.version_info >= (3, 12) else {"onerror": fix}))


def generate(cfg: SystemConfig, repo_root: Path, out: Path, seed: int, per_scenario: int = 4,
             per_file_max: int = 6, min_gap: int = 14) -> tuple[list[dict], dict, list[str]]:
    ctl, inj = out / "control", out / "injected"
    for d in (ctl, inj):
        _rm(d)
    ign = shutil.ignore_patterns(".git")
    shutil.copytree(repo_root, ctl, ignore=ign)
    shutil.copytree(repo_root, inj, ignore=ign)

    catalog = catalog_for(cfg)
    cbs = find_copybooks(ctl)
    progs = [analyse(p, ctl, cbs, cfg) for p in sorted(ctl.rglob("*")) if is_program(p)]
    all_tokens = set().union(*[p.tokens for p in progs]) if progs else set()
    excluded = {p.rel: p.reason for p in progs if p.reason}
    by_rel = {p.rel: p for p in progs}
    placements, shortfall = plan(progs, catalog, per_scenario, per_file_max, min_gap, seed)
    manifest, companions = apply(inj, by_rel, placements, seed, all_tokens, cfg)
    manifest.sort(key=lambda m: (m["sites"][0]["file"], m["sites"][0]["line_start"]))
    (out / "manifest.jsonl").write_text("\n".join(json.dumps(m, sort_keys=True) for m in manifest) + "\n")

    script_sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    systems_py = Path(__file__).with_name("inject_systems.py")
    counts: dict[str, int] = {}
    for m in manifest:
        counts[m["scenario_id"]] = counts.get(m["scenario_id"], 0) + 1
    meta = dict(
        script="inject_core.py", script_version=SCRIPT_VERSION, script_sha256=script_sha,
        systems_sha256=hashlib.sha256(systems_py.read_bytes()).hexdigest() if systems_py.exists() else None,
        system=cfg.name, seed=seed, per_scenario=per_scenario, per_file_max=per_file_max, min_gap=min_gap,
        input_tree_sha256=tree_hash(ctl), injected_files=sorted({s["file"] for m in manifest for s in m["sites"]}),
        eligible_programs=sorted(p.rel for p in progs if not p.reason),
        cics_programs=sorted(p.rel for p in progs if not p.reason and p.cics),
        excluded_programs=excluded, scenarios=sorted(catalog), shortfall=shortfall,
        provenance=("Scenario labels derive from the GDPR clauses in legal_basis. COBOL/CICS idioms are "
                    "standard language constructs. The author inspected the tool's source during development; "
                    "independence is enforced by design rules R1-R8 and a held-out seed, not by ignorance."),
        scenario_counts=counts, design_assumptions=ASSUMPTIONS,
        n_injections=len(manifest), n_violations=sum(m["role"] == "violation" for m in manifest),
        n_twins=sum(m["role"] == "twin" for m in manifest))
    (out / "run_metadata.json").write_text(json.dumps(meta, indent=2, sort_keys=True))
    return manifest, meta, verify(out, cfg)


def main(argv=None) -> int:
    from inject_systems import SYSTEMS          # per-system configs (same folder)

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--system", required=True, choices=sorted(SYSTEMS))
    ap.add_argument("--repo-root")
    ap.add_argument("--out-root", required=True)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--per-scenario", type=int, default=4, help="cases (violation+twins) per scenario")
    ap.add_argument("--per-file-max", type=int, default=6)
    ap.add_argument("--min-gap", type=int, default=14,
                    help="min original lines between two injection points (>= 2 x scorer tolerance + block)")
    ap.add_argument("--verify-only", action="store_true")
    a = ap.parse_args(argv)
    cfg = SYSTEMS[a.system]
    out = Path(a.out_root)

    if a.verify_only:
        errs = verify(out, cfg)
        print("VERIFY:", "OK" if not errs else f"{len(errs)} problem(s)")
        for e in errs[:50]:
            print("  -", e)
        return 1 if errs else 0

    if not a.repo_root:
        ap.error("--repo-root is required unless --verify-only")
    root = Path(a.repo_root)
    if not any(is_program(p) for p in root.rglob("*")):
        print("ERROR: no COBOL programs under repo root", file=sys.stderr)
        return 2
    manifest, meta, errs = generate(cfg, root, out, a.seed, a.per_scenario, a.per_file_max, a.min_gap)
    print(f"system: {cfg.name}  seed: {a.seed}")
    print(f"injections: {meta['n_injections']}  (violations {meta['n_violations']}, "
          f"twins {meta['n_twins']})")
    print(f"eligible programs: {len(meta['eligible_programs'])} (CICS {len(meta['cics_programs'])})   "
          f"excluded: {len(meta['excluded_programs'])}")
    for sid in meta["scenarios"]:
        print(f"  {sid:<26}{meta['scenario_counts'].get(sid, 0):>4}")
    if meta["shortfall"]:
        print("shortfall vs request:", json.dumps(meta["shortfall"]))
    print("VERIFY:", "OK" if not errs else f"{len(errs)} problem(s)")
    for e in errs[:50]:
        print("  -", e)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    raise SystemExit(main())
