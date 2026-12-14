#!/usr/bin/env python3
"""
inject_carddemo.py
==================
Mutation-based, GDPR-grounded violation injection into the AWS CardDemo
corpus (COBOL programs + shared copybooks), following the methodology of
µSE (USENIX'18 / TOSEM'21), SolidiFI, MuSe (EASE'25), and MASC.

Copybook handling has two modes:

  DECLARATION-ONLY copybook scenarios
      Inject a PII declaration into a .cpy. These test whether the
      detector's tagger and copybook resolution see the field, but they
      do not by themselves produce a sink, so no taint flow exists.

  HYBRID (LINKED) copybook scenarios
      Inject a PII declaration into a .cpy AND a consuming sink into a
      .cbl that actually COPYs that copybook. These produce real taint
      flows and are the .cbl -> .cpy interaction tests. Each hybrid
      injection records TWO sites in the manifest: the copybook
      declaration and the consumer sink.

Companion programs: some scenarios (CALL-boundary, shared-file) require a
second COBOL program to be a real violation. The injector generates these
as fresh .cbl files under injected/companions/ and records them as an
additional InjectionSite with role="companion".
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import shutil
import sys
import uuid
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Callable, Optional


# ─── Constants ────────────────────────────────────────────────────────────────

SANITISER_CALL = "CALL 'PII-MASK' USING {tmp}."
CONSENT_GUARD_TEMPLATE = (
    "IF {flag} = 'Y'\n"
    "{indent}{stmt}\n"
    "END-IF."
)
RETENTION_FIELD_SUFFIX = "-RET-DATE"
RETENTION_MOVE_TEMPLATE = "MOVE {rdate} TO OUT-RETENTION-DATE."

PII_NAME_PATTERNS = {
    "identifier": re.compile(
        r"\b(?:SSN|SOC-?SEC|SOCIAL-?SECURITY|GOVT.*ID|NATIONAL-?ID|"
        r"PASSPORT|TAX-?ID|CUST.*ID|ACCT.*ID|ACCOUNT-?NUM|CARD-?NUM)\b", re.I
    ),
    "contact": re.compile(r"\b(?:PHONE|TELE|MOBILE|ADDR|ADDRESS|E-?MAIL)\b", re.I),
    "demographic": re.compile(
        r"\b(?:DOB|DATE-?OF-?BIRTH|BIRTH-?DATE|CUST.*NAME|"
        r"FIRST-?NAME|LAST-?NAME)\b", re.I
    ),
    "financial": re.compile(
        r"\b(?:FICO|CREDIT-?SCORE|SALARY|INCOME|BALANCE|EFT-?ACCOUNT)\b", re.I
    ),
}

ART9_SYNTH_FIELDS = [
    ("CUST-ETHNIC-ORIGIN", "PIC X(30) VALUE 'UNSPECIFIED'", "racial/ethnic origin"),
    ("CUST-RELIGIOUS-AFFIL", "PIC X(30) VALUE 'UNSPECIFIED'", "religious/philosophical belief"),
    ("CUST-UNION-MEMBER", "PIC X(3)  VALUE 'NO '", "trade union membership"),
    ("CUST-SEXUAL-ORIENTATION", "PIC X(30) VALUE 'UNSPECIFIED'", "sex life/sexual orientation"),
]
ART10_SYNTH_FIELD = ("CUST-CRIMINAL-CONVICTION", "PIC X(30) VALUE SPACES")

PARAGRAPH_RE = re.compile(r"^\s{7}([A-Z0-9][A-Z0-9-]*)\.\s*$")
PROC_DIV_RE = re.compile(r"^\s*PROCEDURE DIVISION", re.IGNORECASE)
PROGRAM_ID_RE = re.compile(r"PROGRAM-ID\.\s+([A-Za-z0-9-]+)", re.IGNORECASE)
WS_FIELD_RE = re.compile(r"^\s*\d{2}\s+([A-Z0-9][A-Z0-9-]*)\b", re.IGNORECASE)
CPY_DECL_RE = re.compile(
    r"^\s+\d{2}\s+[A-Z0-9][A-Z0-9-]*\s+(?:PIC\s+|REDEFINES\s+|\.)",
    re.IGNORECASE,
)
COPY_STMT_RE = re.compile(r"^\s*COPY\s+([A-Z0-9][A-Z0-9-]*)", re.IGNORECASE)


# ─── Data model ──────────────────────────────────────────────────────────────

@dataclass
class InjectionSite:
    program_id: str
    file: str
    line_start: int
    line_end: int
    role: str
    cfg_node: Optional[int] = None


@dataclass
class Injection:
    injection_id: str
    scenario_id: str
    article_cite: str
    grounding_pattern: str
    grounding_verbatim: str
    rationale: str
    gdpr_url: str
    predicted_articles: list[str]
    informational_rule_guess: list[str]
    locality_mechanism: str
    is_compliant_twin: bool
    construction_class: str
    pii_field: str
    sites: list[InjectionSite]
    seed: int
    pre_hash: str = ""
    post_hash: str = ""
    notes: str = ""
    rater_verdict: Optional[str] = None
    rater_notes: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScenarioResult:
    ws_decls: list[str]
    body: list[str]
    companion: Optional[tuple[str, str]] = None


ScenarioFn = Callable[..., ScenarioResult]


# ─── Body / WS helpers ────────────────────────────────────────────────────────

def indent(stmt: str, col: int = 12) -> str:
    return " " * (col - 1) + stmt


# ─── Standard scenario builders ──────────────────────────────────────────────

def scen_log_disclosure(field, tmp, masked):
    ws = [f"01  {tmp}          PIC X(30)."]
    body = [f"MOVE {field} TO {tmp}."]
    if masked:
        body.append(SANITISER_CALL.format(tmp=tmp))
    body.append(f"DISPLAY {tmp}.")
    return ScenarioResult(ws, body)


def scen_atrest_disclosure(field, tmp, masked):
    ws = [f"01  {tmp}          PIC X(30)."]
    body = [f"MOVE {field} TO {tmp}."]
    if masked:
        body.append(SANITISER_CALL.format(tmp=tmp))
    body += [f"MOVE {tmp} TO OUT-ACCT-ID.", "WRITE OUT-ACCT-REC."]
    return ScenarioResult(ws, body)


def scen_no_lawful_basis(field, tmp, guarded):
    flag = f"{tmp}-OK"
    ws = [f"01  {tmp}          PIC X(30)."]
    body = [f"MOVE {field} TO {tmp}."]
    if guarded:
        ws.append(f"01  {flag}    PIC X(1) VALUE 'Y'.")
        body.append(CONSENT_GUARD_TEMPLATE.format(
            flag=flag, indent=" " * 15, stmt="COMPUTE WS-ELIGIBLE = 1",
        ))
    else:
        body.append("COMPUTE WS-ELIGIBLE = 1.")
    return ScenarioResult(ws, body)


def scen_no_retention_marker(field, tmp, has_marker):
    ws = [f"01  {tmp}          PIC X(30)."]
    body = [f"MOVE {field} TO {tmp}.", f"MOVE {tmp} TO OUT-ACCT-ID."]
    if has_marker:
        rdate = f"{tmp}{RETENTION_FIELD_SUFFIX}"
        ws.append(f"01  {rdate}   PIC 9(8) VALUE 99991231.")
        body.append(RETENTION_MOVE_TEMPLATE.format(rdate=rdate))
    body.append("WRITE OUT-ACCT-REC.")
    return ScenarioResult(ws, body)


def scen_external_transfer(field, tmp):
    ws = [f"01  {tmp}          PIC X(30)."]
    body = [f"MOVE {field} TO {tmp}.", f"CALL 'HTTP-CLIENT' USING {tmp}."]
    return ScenarioResult(ws, body)


def scen_special_category(fname, pic, consented, inj_id):
    if consented:
        flag = f"WS-INJ-CONSENT-{inj_id[:4].upper()}"
        ws = [f"01  {fname}         {pic}.", f"01  {flag}    PIC X(1) VALUE 'Y'."]
        body = [CONSENT_GUARD_TEMPLATE.format(
            flag=flag, indent=" " * 15, stmt=f"DISPLAY {fname}",
        )]
    else:
        ws = [f"01  {fname}         {pic}."]
        body = [f"DISPLAY {fname}."]
    return ScenarioResult(ws, body)


def scen_criminal_data(masked_and_guarded, inj_id):
    fname, pic = ART10_SYNTH_FIELD
    if masked_and_guarded:
        flag = f"WS-INJ-CONSENT-{inj_id[:4].upper()}"
        ws = [f"01  {fname}         {pic}.", f"01  {flag}    PIC X(1) VALUE 'Y'."]
        stmt = f"{SANITISER_CALL.format(tmp=fname)}\n{' '*15}DISPLAY {fname}"
        body = [CONSENT_GUARD_TEMPLATE.format(flag=flag, indent=" " * 15, stmt=stmt)]
    else:
        ws = [f"01  {fname}         {pic}."]
        body = [f"DISPLAY {fname}."]
    return ScenarioResult(ws, body)


_CALL_COMPANION_TEMPLATE = """\
       IDENTIFICATION DIVISION.
       PROGRAM-ID. {callee_id}.
      *> CONSTRUCTED companion for injection {inj_id} (Art. 5(1)(c)).
       ENVIRONMENT DIVISION.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-INJ-TMP             PIC X(30).
       LINKAGE SECTION.
       01  LK-SHARED-GROUP.
           05  LK-USED-FIELD          PIC X(10).
           05  LK-PII-FIELD           PIC X(30).
       PROCEDURE DIVISION USING LK-SHARED-GROUP.
       0000-MAIN.
           MOVE LK-USED-FIELD TO WS-INJ-TMP.
           GOBACK.
"""


def scen_minimisation_call_boundary(field, inj_id):
    callee_id = f"CBINC{inj_id[:3].upper()}"
    grp = f"WS-INJ-GRP-{inj_id[:6].upper()}"
    ws = [f"01  {grp}.",
          f"    05  {grp}-USED       PIC X(10).",
          f"    05  {grp}-PII        PIC X(30)."]
    body = [f"MOVE {field} TO {grp}-PII.", f"CALL '{callee_id}' USING {grp}."]
    comp = _CALL_COMPANION_TEMPLATE.format(callee_id=callee_id, inj_id=inj_id)
    return ScenarioResult(ws, body, companion=(callee_id, comp))


_FILE_COMPANION_TEMPLATE = """\
       IDENTIFICATION DIVISION.
       PROGRAM-ID. {reader_id}.
      *> CONSTRUCTED companion for injection {inj_id} (Art. 5(1)(c)).
       ENVIRONMENT DIVISION.
       INPUT-OUTPUT SECTION.
       FILE-CONTROL.
           SELECT {file_name} ASSIGN TO '{file_name}'
               ORGANIZATION IS LINE SEQUENTIAL.
       DATA DIVISION.
       FILE SECTION.
       FD  {file_name}.
       01  {file_name}-REC.
           05  WS-USED-ID          PIC X(10).
           05  WS-INJ-PII          PIC X(30).
       WORKING-STORAGE SECTION.
       01  WS-EOF                 PIC X(1) VALUE 'N'.
       PROCEDURE DIVISION.
       0000-MAIN.
           OPEN INPUT {file_name}.
           PERFORM UNTIL WS-EOF = 'Y'
               READ {file_name}
                   AT END MOVE 'Y' TO WS-EOF
                   NOT AT END DISPLAY WS-USED-ID
               END-READ
           END-PERFORM.
           CLOSE {file_name}.
           GOBACK.
"""


def scen_minimisation_shared_file(field, inj_id):
    reader_id = f"FRINM{inj_id[:3].upper()}"
    file_name = f"INJFIL{inj_id[:2].upper()}"
    tmp = f"WS-INJ-{inj_id[:6].upper()}"
    ws = [f"01  {tmp}-REC.",
          f"    05  {tmp}-USED       PIC X(10).",
          f"    05  {tmp}-PII        PIC X(30)."]
    body = [f"MOVE {field} TO {tmp}-PII.", f"WRITE {tmp}-REC."]
    comp = _FILE_COMPANION_TEMPLATE.format(reader_id=reader_id, inj_id=inj_id,
                                            file_name=file_name)
    return ScenarioResult(ws, body, companion=(reader_id, comp))


_PURPOSE_SHIFT_CALLEE_TEMPLATE = """\
       IDENTIFICATION DIVISION.
       PROGRAM-ID. {callee_id}.
      *> CONSTRUCTED companion for injection {inj_id} (Art. 6(4)).
       ENVIRONMENT DIVISION.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-INJ-TMP             PIC X(30).
       LINKAGE SECTION.
       01  LK-SHARED-GROUP.
           05  LK-USED-FIELD          PIC X(10).
           05  LK-PII-FIELD           PIC X(30).
       PROCEDURE DIVISION USING LK-SHARED-GROUP.
       0000-MAIN.
           MOVE LK-PII-FIELD TO WS-INJ-TMP.
           CALL 'HTTP-CLIENT' USING WS-INJ-TMP.
           GOBACK.
"""


def scen_purpose_shift_call_boundary(field, inj_id):
    callee_id = f"CBINP{inj_id[:3].upper()}"
    grp = f"WS-INJ-GRP-{inj_id[:6].upper()}"
    ws = [f"01  {grp}.",
          f"    05  {grp}-USED       PIC X(10).",
          f"    05  {grp}-PII        PIC X(30)."]
    body = [f"MOVE {field} TO {grp}-PII.", f"CALL '{callee_id}' USING {grp}."]
    comp = _PURPOSE_SHIFT_CALLEE_TEMPLATE.format(callee_id=callee_id, inj_id=inj_id)
    return ScenarioResult(ws, body, companion=(callee_id, comp))


_PURPOSE_SHIFT_FILE_READER_TEMPLATE = """\
       IDENTIFICATION DIVISION.
       PROGRAM-ID. {reader_id}.
      *> CONSTRUCTED companion for injection {inj_id} (Art. 6(4)).
       ENVIRONMENT DIVISION.
       INPUT-OUTPUT SECTION.
       FILE-CONTROL.
           SELECT {file_name} ASSIGN TO '{file_name}'
               ORGANIZATION IS LINE SEQUENTIAL.
       DATA DIVISION.
       FILE SECTION.
       FD  {file_name}.
       01  {file_name}-REC.
           05  WS-USED-ID          PIC X(10).
           05  WS-INJ-PII          PIC X(30).
       WORKING-STORAGE SECTION.
       01  WS-EOF                 PIC X(1) VALUE 'N'.
       PROCEDURE DIVISION.
       0000-MAIN.
           OPEN INPUT {file_name}.
           PERFORM UNTIL WS-EOF = 'Y'
               READ {file_name}
                   AT END MOVE 'Y' TO WS-EOF
                   NOT AT END CALL 'HTTP-CLIENT' USING WS-INJ-PII
               END-READ
           END-PERFORM.
           CLOSE {file_name}.
           GOBACK.
"""


def scen_purpose_shift_shared_file(field, inj_id):
    reader_id = f"FRINP{inj_id[:3].upper()}"
    file_name = f"INJFIL{inj_id[:2].upper()}"
    tmp = f"WS-INJ-{inj_id[:6].upper()}"
    ws = [f"01  {tmp}-REC.",
          f"    05  {tmp}-USED       PIC X(10).",
          f"    05  {tmp}-PII        PIC X(30)."]
    body = [f"MOVE {field} TO {tmp}-PII.", f"WRITE {tmp}-REC."]
    comp = _PURPOSE_SHIFT_FILE_READER_TEMPLATE.format(
        reader_id=reader_id, inj_id=inj_id, file_name=file_name)
    return ScenarioResult(ws, body, companion=(reader_id, comp))


# ─── Copybook declaration builders ───────────────────────────────────────────

def cpy_shared_pii_decl(inj_id, rng):
    fn = f"INJ-CB-{inj_id[:8].upper()}-SSN"
    return fn, [
        f"      *INJ-BEGIN {inj_id} COPYBOOK_PII_SHARED_DECL",
        f"     05  {fn}  PIC X(11) VALUE SPACES.",
        f"      *INJ-END {inj_id}",
    ]


def cpy_overbroad_group(inj_id, rng):
    g = f"INJ-CB-{inj_id[:8].upper()}-GRP"
    return g, [
        f"      *INJ-BEGIN {inj_id} COPYBOOK_OVERBROAD_GROUP",
        f"     05  {g}.",
        f"         10  {g}-SSN      PIC X(11).",
        f"         10  {g}-DOB      PIC X(10).",
        f"         10  {g}-ACCT-ID  PIC X(16).",
        f"         10  {g}-ADDR     PIC X(60).",
        f"      *INJ-END {inj_id}",
    ]


def cpy_art9_field(inj_id, rng):
    fn = f"INJ-CB-{inj_id[:8].upper()}-ETHNIC-ORIGIN"
    return fn, [
        f"      *INJ-BEGIN {inj_id} COPYBOOK_ART9_FIELD",
        f"     05  {fn}  PIC X(30) VALUE 'UNSPECIFIED'.",
        f"      *INJ-END {inj_id}",
    ]


def cpy_art10_field(inj_id, rng):
    fn = f"INJ-CB-{inj_id[:8].upper()}-CONVICTION"
    return fn, [
        f"      *INJ-BEGIN {inj_id} COPYBOOK_ART10_FIELD",
        f"     05  {fn}  PIC X(30) VALUE SPACES.",
        f"      *INJ-END {inj_id}",
    ]


def cpy_no_retention(inj_id, rng):
    fn = f"INJ-CB-{inj_id[:8].upper()}-SSN"
    return fn, [
        f"      *INJ-BEGIN {inj_id} COPYBOOK_NO_RETENTION",
        f"     05  {fn}  PIC X(11) VALUE SPACES.",
        f"      *INJ-END {inj_id}",
    ]


def cpy_hybrid_decl(inj_id, rng, kind_tag):
    fn = f"INJ-CB-{inj_id[:8].upper()}-FIELD"
    return fn, [
        f"      *INJ-BEGIN {inj_id} {kind_tag}",
        f"     05  {fn}  PIC X(30) VALUE SPACES.",
        f"      *INJ-END {inj_id}",
    ]


# ─── Scenario registry ────────────────────────────────────────────────────────

SCENARIO_REGISTRY: dict[str, dict] = {
    # ── Art. 5(1)(f)/32 — log ────────────────────────────────────────────
    "ART5F_32_LOG_UNMASKED": dict(
        articles=["Art. 5(1)(f)", "Art. 32"],
        grounding="Art. 5(1)(f)/32(1): personal data reaches a log/display sink "
                  "with no masking or encryption on the path.",
        verbatim="Art. 5(1)(f): 'processed in a manner that ensures appropriate "
                 "security of the personal data...'",
        url="https://gdpr-info.eu/art-5-gdpr/",
        rule_guess=["R1", "R1B"], locality="intra",
        construction="in_situ", kind="log", masked=False,
        rationale_tmpl=(
            "Personal-data field {field} is moved into a working buffer and "
            "then DISPLAYed (log sink) with no CALL 'PII-MASK' sanitiser on "
            "the path. Art. 5(1)(f) requires appropriate security; an "
            "unmasked log disclosure of personal data is a direct instance."
        ),
    ),
    "ART5F_32_LOG_MASKED": dict(
        articles=[], grounding="Compliant twin of ART5F_32_LOG_UNMASKED.",
        verbatim="Compliant twin — no violation predicted.",
        url="https://gdpr-info.eu/art-32-gdpr/",
        rule_guess=[], locality="intra",
        construction="in_situ", kind="log", masked=True, twin=True,
        rationale_tmpl=(
            "Same disclosure as ART5F_32_LOG_UNMASKED, but a CALL 'PII-MASK' "
            "sanitiser is inserted before the DISPLAY. Under Art. 32(1)(a) "
            "this is the recognised cure — the tool should NOT flag it."
        ),
    ),
    # ── Art. 5(1)(f)/32 — at-rest ────────────────────────────────────────
    "ART5F_32_ATREST_UNMASKED": dict(
        articles=["Art. 5(1)(f)", "Art. 32"],
        grounding="Art. 5(1)(f)/32(1): personal data persisted to a file with "
                  "no encryption on the path.",
        verbatim="Art. 32(1)(a): 'the pseudonymisation and encryption of "
                 "personal data'.",
        url="https://gdpr-info.eu/art-32-gdpr/",
        rule_guess=["R4", "R4B"], locality="intra",
        construction="in_situ", kind="atrest", masked=False,
        rationale_tmpl=(
            "Personal-data field {field} is copied to a working buffer and "
            "WRITTEN to a file with no encryption on the path. Art. 32(1)(a) "
            "names encryption as appropriate technical measure."
        ),
    ),
    "ART5F_32_ATREST_MASKED": dict(
        articles=[], grounding="Compliant twin of ART5F_32_ATREST_UNMASKED.",
        verbatim="Compliant twin — no violation predicted.",
        url="https://gdpr-info.eu/art-32-gdpr/",
        rule_guess=[], locality="intra",
        construction="in_situ", kind="atrest", masked=True, twin=True,
        rationale_tmpl=(
            "Same at-rest write as ART5F_32_ATREST_UNMASKED, with a CALL "
            "'PII-MASK' sanitiser before the WRITE. Flagging is a false positive."
        ),
    ),
    # ── Art. 6(1) ────────────────────────────────────────────────────────
    "ART6_1_NO_BASIS": dict(
        articles=["Art. 6(1)"],
        grounding="Art. 6(1): personal data processed with no lawful-basis "
                  "indicator anywhere on the path.",
        verbatim="Art. 6(1): 'Processing shall be lawful only if and to the "
                 "extent that at least one of the following applies...'",
        url="https://gdpr-info.eu/art-6-gdpr/",
        rule_guess=["R2"], locality="intra",
        construction="in_situ", kind="basis", guarded=False,
        rationale_tmpl=(
            "Field {field} is moved into a working buffer and used in a "
            "COMPUTE with no consent-check guard on the path. Art. 6(1) "
            "requires a lawful basis; the code contains no observable indicator."
        ),
    ),
    "ART6_1_WITH_BASIS": dict(
        articles=[], grounding="Compliant twin of ART6_1_NO_BASIS.",
        verbatim="Compliant twin — no violation predicted.",
        url="https://gdpr-info.eu/art-6-gdpr/",
        rule_guess=[], locality="intra",
        construction="in_situ", kind="basis", guarded=True, twin=True,
        rationale_tmpl=(
            "Same processing as ART6_1_NO_BASIS, wrapped in an IF CONSENT = "
            "'Y' guard. Flagging it is a false positive."
        ),
    ),
    # ── Art. 5(1)(e) ─────────────────────────────────────────────────────
    "ART5E_NO_RETENTION": dict(
        articles=["Art. 5(1)(e)"],
        grounding="Art. 5(1)(e): personal data persisted with no "
                  "retention/expiry marker anywhere on the path.",
        verbatim="Art. 5(1)(e): 'kept in a form which permits identification "
                 "of data subjects for no longer than is necessary...'",
        url="https://gdpr-info.eu/art-5-gdpr/",
        rule_guess=["R7"], locality="intra",
        construction="in_situ", kind="retention", has_marker=False,
        rationale_tmpl=(
            "Field {field} is WRITTEN to a file with no retention marker on "
            "the path. Art. 5(1)(e) requires storage be limited; the code "
            "does not evidence a storage-limitation measure."
        ),
    ),
    "ART5E_WITH_RETENTION": dict(
        articles=[], grounding="Compliant twin of ART5E_NO_RETENTION.",
        verbatim="Compliant twin — no violation predicted.",
        url="https://gdpr-info.eu/art-5-gdpr/",
        rule_guess=[], locality="intra",
        construction="in_situ", kind="retention", has_marker=True, twin=True,
        rationale_tmpl=(
            "Same write as ART5E_NO_RETENTION, with a RETENTION-DATE field. "
            "Flagging it is a false positive."
        ),
    ),
    # ── Art. 44 ──────────────────────────────────────────────────────────
    "ART44_TRANSFER": dict(
        articles=["Art. 44"],
        grounding="Art. 44: personal data reaches an outbound/external-looking "
                  "interface with no observable Art. 45-49 mechanism.",
        verbatim="Art. 44: 'Any transfer of personal data... to a third country "
                 "or to an international organisation shall take place only "
                 "if... the conditions laid down in this Chapter are complied "
                 "with.'",
        url="https://gdpr-info.eu/art-44-gdpr/",
        rule_guess=["R3"], locality="intra",
        construction="in_situ", kind="transfer",
        rationale_tmpl=(
            "Field {field} is passed to CALL 'HTTP-CLIENT' — an outbound "
            "interface. Art. 44 requires an Art. 45-49 mechanism; the code "
            "shows none."
        ),
    ),
    # ── Art. 9 ───────────────────────────────────────────────────────────
    "ART9_SPECIAL_CATEGORY_NO_CONSENT": dict(
        articles=["Art. 9"],
        grounding="Art. 9(1)/(2)(a): a special-category field (synthetic) "
                  "reaches a sink with no explicit-consent indicator.",
        verbatim="Art. 9(1): 'Processing of personal data revealing racial or "
                 "ethnic origin... shall be prohibited.'",
        url="https://gdpr-info.eu/art-9-gdpr/",
        rule_guess=["R5"], locality="intra",
        construction="synthetic_field", kind="art9", consented=False,
        rationale_tmpl=(
            "Synthetic field {field} (Art. 9(1) closed list) is DISPLAYed with "
            "no explicit-consent guard. Art. 9(1) prohibits processing unless "
            "one of ten Art. 9(2) exceptions applies."
        ),
    ),
    "ART9_SPECIAL_CATEGORY_WITH_CONSENT": dict(
        articles=[], grounding="Compliant twin of ART9_SPECIAL_CATEGORY_NO_CONSENT.",
        verbatim="Compliant twin — no violation predicted.",
        url="https://gdpr-info.eu/art-9-gdpr/",
        rule_guess=[], locality="intra",
        construction="synthetic_field", kind="art9", consented=True, twin=True,
        rationale_tmpl=(
            "Same special-category disclosure, wrapped in an IF CONSENT = 'Y' "
            "guard. Flagging it is a false positive."
        ),
    ),
    # ── Art. 10 ──────────────────────────────────────────────────────────
    "ART10_CRIMINAL_DATA": dict(
        articles=["Art. 10"],
        grounding="Art. 10: a criminal-offence-data field (synthetic) reaches "
                  "a sink.",
        verbatim="Art. 10: 'Processing of personal data relating to criminal "
                 "convictions and offences... shall be carried out only under "
                 "the control of official authority...'",
        url="https://gdpr-info.eu/art-10-gdpr/",
        rule_guess=["R6"], locality="intra",
        construction="synthetic_field", kind="art10", masked_and_guarded=False,
        rationale_tmpl=(
            "Synthetic Art. 10 field {field} is DISPLAYed. No official-"
            "authority control or legal basis is evidenced."
        ),
    ),
    "ART10_CRIMINAL_DATA_ISOLATION": dict(
        articles=["Art. 10"],
        grounding="Isolation test: masked AND consent-guarded. Art. 10 has no "
                  "such cure in its own text, so this should STILL fire.",
        verbatim="Art. 10: no cure for masking or consent is stated.",
        url="https://gdpr-info.eu/art-10-gdpr/",
        rule_guess=["R6"], locality="intra",
        construction="synthetic_field", kind="art10", masked_and_guarded=True,
        rationale_tmpl=(
            "Synthetic Art. 10 field {field} is masked AND consent-guarded. "
            "Art. 10 has no such cure; the tool SHOULD STILL fire."
        ),
    ),
    # ── Art. 5(1)(c) — CALL boundary ─────────────────────────────────────
    "ART5C_MINIMISATION_CALL": dict(
        articles=["Art. 5(1)(c)"],
        grounding="Art. 5(1)(c): a field is shared across a CALL boundary "
                  "into a subroutine that never references it.",
        verbatim="Art. 5(1)(c): 'adequate, relevant and limited to what is "
                 "necessary... (data minimisation).'",
        url="https://gdpr-info.eu/art-5-gdpr/",
        rule_guess=["R9"], locality="call_boundary",
        construction="constructed", kind="min_call",
        rationale_tmpl=(
            "Field {field} is passed into CALL 'CBINCxxx'; the callee receives "
            "LK-PII-FIELD via LINKAGE but its PROCEDURE DIVISION never "
            "references it. Art. 5(1)(c) is violated."
        ),
    ),
    # ── Art. 5(1)(c) — shared file ───────────────────────────────────────
    "ART5C_MINIMISATION_SHARED_FILE": dict(
        articles=["Art. 5(1)(c)"],
        grounding="Art. 5(1)(c), second mechanism: a full record group written "
                  "to a shared staging file whose reader uses only one field.",
        verbatim="Art. 5(1)(c): 'limited to what is necessary'.",
        url="https://gdpr-info.eu/art-5-gdpr/",
        rule_guess=[], locality="shared_file",
        construction="constructed", kind="min_file",
        rationale_tmpl=(
            "Field {field} is written to a staging file whose constructed "
            "reader uses only WS-USED-ID. PII exported beyond the reader's need."
        ),
    ),
    # ── Art. 6(4) — CALL boundary ────────────────────────────────────────
    "ART6_4_PURPOSE_SHIFT_CALL": dict(
        articles=["Art. 6(4)"],
        grounding="Art. 6(4): a field crosses a CALL boundary into a "
                  "subroutine whose sole evident function is an outbound "
                  "transmission.",
        verbatim="Art. 6(4): 'Where the processing for a purpose other than "
                 "that for which the personal data have been collected is "
                 "not based on... consent... the controller shall... assess "
                 "whether the processing is compatible...'",
        url="https://gdpr-info.eu/art-6-gdpr/",
        rule_guess=["R8"], locality="call_boundary",
        construction="constructed", kind="purpose_call",
        rationale_tmpl=(
            "Field {field} crosses a CALL boundary into a constructed callee "
            "whose only action is an outbound transmission. No Art. 6(4) "
            "compatibility assessment is present."
        ),
    ),
    # ── Art. 6(4) — shared file ──────────────────────────────────────────
    "ART6_4_PURPOSE_SHIFT_SHARED_FILE": dict(
        articles=["Art. 6(4)"],
        grounding="Art. 6(4), second mechanism: a field written to an "
                  "operational file for one purpose is later read by an "
                  "unrelated program and forwarded to an outbound sink.",
        verbatim="Art. 6(4): '... assess whether the processing is compatible "
                 "with the purpose for which the personal data were initially "
                 "collected.'",
        url="https://gdpr-info.eu/art-6-gdpr/",
        rule_guess=[], locality="shared_file",
        construction="constructed", kind="purpose_file",
        rationale_tmpl=(
            "Field {field} is written to a file whose constructed downstream "
            "reader forwards it outbound. No Art. 6(4) assessment is present."
        ),
    ),

    # ─── COPYBOOK SCENARIOS ──────────────────────────────────────────────

    # Declaration-only
    "COPYBOOK_PII_SHARED_DECL": dict(
        articles=["Art. 5(1)(c)", "Art. 32"],
        grounding="Art. 5(1)(c)/32(1): a PII field declared in a shared "
                  "copybook becomes available to every COPYing program.",
        verbatim="Art. 5(1)(c): 'adequate, relevant and limited to what is "
                 "necessary in relation to the purposes...'",
        url="https://gdpr-info.eu/art-5-gdpr/",
        rule_guess=[], locality="shared_file",
        construction="copybook", kind="copybook_pii", copybook=True,
        rationale_tmpl=(
            "PII field {field} declared in shared copybook {copybook}. Every "
            "program that COPYs {copybook} inherits the field, even without "
            "a use — Art. 5(1)(c) exposure beyond any one program's need, "
            "and Art. 32 because no protection marker accompanies it."
        ),
    ),
    "COPYBOOK_OVERBROAD_GROUP": dict(
        articles=["Art. 5(1)(c)"],
        grounding="Art. 5(1)(c): a copybook group declaring multiple PII "
                  "fields every COPYing program inherits.",
        verbatim="Art. 5(1)(c): 'limited to what is necessary'.",
        url="https://gdpr-info.eu/art-5-gdpr/",
        rule_guess=[], locality="shared_file",
        construction="copybook", kind="copybook_group", copybook=True,
        rationale_tmpl=(
            "Over-broad PII group {field} declared in shared copybook "
            "{copybook}. Every COPYing program inherits the whole group — "
            "Art. 5(1)(c) minimisation violation at the shared-declaration "
            "level."
        ),
    ),
    "COPYBOOK_ART9_FIELD": dict(
        articles=["Art. 9"],
        grounding="Art. 9(1): a special-category field declared in a shared "
                  "copybook — processing is prohibited by default.",
        verbatim="Art. 9(1): 'Processing of personal data revealing racial or "
                 "ethnic origin... shall be prohibited.'",
        url="https://gdpr-info.eu/art-9-gdpr/",
        rule_guess=["R5"], locality="shared_file",
        construction="copybook", kind="copybook_art9", copybook=True,
        rationale_tmpl=(
            "Special-category field {field} declared in copybook {copybook}. "
            "Its mere shared availability across all COPYing programs engages "
            "Art. 9(1), which prohibits processing absent an Art. 9(2) "
            "exception."
        ),
    ),
    "COPYBOOK_ART10_FIELD": dict(
        articles=["Art. 10"],
        grounding="Art. 10: a criminal-offence-data field declared in a "
                  "shared copybook.",
        verbatim="Art. 10: '... shall be carried out only under the control "
                 "of official authority or when the processing is authorised "
                 "by Union or Member State law.'",
        url="https://gdpr-info.eu/art-10-gdpr/",
        rule_guess=["R6"], locality="shared_file",
        construction="copybook", kind="copybook_art10", copybook=True,
        rationale_tmpl=(
            "Art. 10 criminal-data field {field} declared in copybook "
            "{copybook}. Shared availability engages Art. 10."
        ),
    ),
    "COPYBOOK_NO_RETENTION": dict(
        articles=["Art. 5(1)(e)"],
        grounding="Art. 5(1)(e): a PII field declared in a shared copybook "
                  "with no retention companion field.",
        verbatim="Art. 5(1)(e): 'kept in a form which permits identification "
                 "of data subjects for no longer than is necessary...'",
        url="https://gdpr-info.eu/art-5-gdpr/",
        rule_guess=["R7"], locality="shared_file",
        construction="copybook", kind="copybook_no_retention", copybook=True,
        rationale_tmpl=(
            "PII field {field} declared in copybook {copybook} with no "
            "retention/expiry companion field in the same copybook. "
            "Art. 5(1)(e) evidence is absent at the shared-declaration level."
        ),
    ),

    # Hybrids (declaration + sink in a COPYing .cbl)
    "COPYBOOK_UNMASKED_USE": dict(
        articles=["Art. 5(1)(f)", "Art. 32"],
        grounding="Art. 5(1)(f)/32: a PII field declared in a shared copybook "
                  "and DISPLAYed in a COPYing program with no mask.",
        verbatim="Art. 5(1)(f): 'appropriate security of the personal data...'",
        url="https://gdpr-info.eu/art-5-gdpr/",
        rule_guess=["R1", "R1B"], locality="shared_file",
        construction="copybook", kind="copybook_hybrid_log", copybook=True,
        hybrid_sink="log",
        rationale_tmpl=(
            "PII field {field} declared in copybook {copybook} and consumed "
            "by a COPYing program with an unmasked DISPLAY — real taint flow "
            "from shared declaration to log sink, Art. 5(1)(f)/32."
        ),
    ),
    "COPYBOOK_ATREST_USE": dict(
        articles=["Art. 5(1)(f)", "Art. 32"],
        grounding="Art. 5(1)(f)/32: a PII field declared in a shared copybook "
                  "and WRITTEN to a file in a COPYing program with no "
                  "encryption.",
        verbatim="Art. 32(1)(a): 'the pseudonymisation and encryption of "
                 "personal data'.",
        url="https://gdpr-info.eu/art-32-gdpr/",
        rule_guess=["R4", "R4B"], locality="shared_file",
        construction="copybook", kind="copybook_hybrid_atrest", copybook=True,
        hybrid_sink="atrest",
        rationale_tmpl=(
            "PII field {field} declared in copybook {copybook} and WRITTEN "
            "to a file by a COPYing program with no encryption on the path — "
            "Art. 5(1)(f)/32."
        ),
    ),
    "COPYBOOK_CROSS_PROGRAM_SHARE": dict(
        articles=["Art. 5(1)(c)", "Art. 6(4)"],
        grounding="Art. 5(1)(c)/6(4): a PII field declared in a shared "
                  "copybook and consumed by two different COPYing programs "
                  "for different purposes (one writes it, one transmits it "
                  "outbound).",
        verbatim="Art. 5(1)(c): 'limited to what is necessary'; Art. 6(4): "
                 "'assess whether the processing is compatible with the "
                 "purpose for which the personal data were initially collected.'",
        url="https://gdpr-info.eu/art-5-gdpr/",
        rule_guess=["R8", "R9"], locality="shared_file",
        construction="copybook", kind="copybook_hybrid_cross", copybook=True,
        hybrid_sink="cross",
        rationale_tmpl=(
            "PII field {field} declared in copybook {copybook}, then used by "
            "two different COPYing programs: one writes it, one forwards it "
            "outbound. Engages Art. 5(1)(c) (minimisation across programs) "
            "and Art. 6(4) (purpose shift)."
        ),
    ),
}

PRIMARY_SCENARIOS = [
    k for k, v in SCENARIO_REGISTRY.items()
    if v["construction"] not in ("synthetic_field", "copybook")
]
SYNTHETIC_SCENARIOS = [
    k for k, v in SCENARIO_REGISTRY.items()
    if v["construction"] == "synthetic_field"
]
COPYBOOK_SCENARIOS = [
    k for k, v in SCENARIO_REGISTRY.items()
    if v.get("copybook", False)
]
SELF_SOURCED = set(SYNTHETIC_SCENARIOS)
ALL_SCENARIO_FAMILIES = PRIMARY_SCENARIOS + SYNTHETIC_SCENARIOS + COPYBOOK_SCENARIOS


# ─── Rationale builder ───────────────────────────────────────────────────────

def build_rationale(scen_id, field, file_path, para_name=None, copybook_name=None):
    spec = SCENARIO_REGISTRY[scen_id]
    tmpl = spec.get("rationale_tmpl", spec.get("grounding", ""))

    loc = file_path.name
    if para_name:
        loc += f" / paragraph {para_name}"
    if copybook_name:
        loc += f" / copybook {copybook_name}"

    try:
        body = tmpl.format(
            field=field or "(synthetic)",
            copybook=copybook_name or file_path.stem,
        )
    except (KeyError, IndexError):
        body = tmpl

    verdict = ("PREDICTED VIOLATION" if spec["articles"]
               else "COMPLIANT TWIN (no violation predicted)")
    arts = ", ".join(spec["articles"]) if spec["articles"] else "none"

    return (f"[{scen_id}] {verdict}. Location: {loc}. "
            f"Predicted article(s): {arts}. Why: {body}")


# ─── Corpus scanning ────────────────────────────────────────────────────────

def find_paragraphs(lines):
    paras, in_proc = [], False
    for i, line in enumerate(lines):
        if PROC_DIV_RE.match(line):
            in_proc = True
            continue
        if in_proc:
            m = PARAGRAPH_RE.match(line)
            if m:
                paras.append((m.group(1), i))
    return paras


def find_ws_end(lines):
    for i, line in enumerate(lines):
        if PROC_DIV_RE.match(line):
            return i
    return None


def program_id_of(lines):
    for line in lines:
        m = PROGRAM_ID_RE.search(line)
        if m:
            return m.group(1)
    return None


def discover_pii_fields(lines):
    found = []
    for line in lines:
        if PROC_DIV_RE.match(line):
            break
        m = WS_FIELD_RE.match(line)
        if not m:
            continue
        name = m.group(1).upper()
        if any(p.search(name) for p in PII_NAME_PATTERNS.values()) and name not in found:
            found.append(name)
    return found


def copybooks_used(lines):
    return {m.group(1).upper() for ln in lines
            if (m := COPY_STMT_RE.match(ln))}


def scan_corpus(cbl_files, cpy_files):
    info = {}
    for path in cbl_files:
        text = path.read_text(errors="replace").splitlines()
        pid = program_id_of(text)
        if pid is None:
            continue
        paras = find_paragraphs(text)
        ws_end = find_ws_end(text)
        if not paras or ws_end is None:
            continue
        pii = discover_pii_fields(text)
        pii = [f for f in pii if any(f in ln for ln in text)]
        info[path] = {
            "kind": "cbl",
            "program_id": pid,
            "pii_fields": pii,
            "paragraphs": paras,
            "ws_end": ws_end,
            "copies": copybooks_used(text),
        }

    for path in cpy_files:
        text = path.read_text(errors="replace").splitlines()
        decl_lines = [i for i, ln in enumerate(text) if CPY_DECL_RE.match(ln)]
        if not decl_lines:
            continue
        info[path] = {
            "kind": "cpy",
            "program_id": path.stem,
            "last_decl_line": max(decl_lines),
        }
    return info


# ─── Stratified plan ────────────────────────────────────────────────────────

def build_stratified_plan(corpus, per_file_max, min_per_family, seed):
    rng = random.Random(seed)

    cbl_files = [p for p, m in corpus.items() if m["kind"] == "cbl"]
    cpy_files = [p for p, m in corpus.items() if m["kind"] == "cpy"]

    feasible_counts = {}
    for fam in ALL_SCENARIO_FAMILIES:
        spec = SCENARIO_REGISTRY[fam]
        if spec.get("copybook", False):
            if spec.get("hybrid_sink"):
                pairs = 0
                for cpy in cpy_files:
                    stem = cpy.stem.upper()
                    pairs += sum(1 for cbl in cbl_files
                                 if stem in corpus[cbl]["copies"])
                feasible_counts[fam] = pairs
            else:
                feasible_counts[fam] = len(cpy_files)
        elif fam in SELF_SOURCED:
            feasible_counts[fam] = len(cbl_files)
        else:
            feasible_counts[fam] = sum(1 for p in cbl_files if corpus[p]["pii_fields"])

    total_slots = len(cbl_files) * per_file_max + len(cpy_files) * per_file_max
    n_families = len(ALL_SCENARIO_FAMILIES)

    if total_slots < min_per_family * n_families:
        min_per_family = max(1, total_slots // n_families)

    # target_counts = {fam: min_per_family for fam in ALL_SCENARIO_FAMILIES}
    # remaining = max(0, total_slots - sum(target_counts.values()))
    # idx = 0
    # while remaining > 0:
    #     target_counts[ALL_SCENARIO_FAMILIES[idx % n_families]] += 1
    #     idx += 1
    #     remaining -= 1

    target_counts = {fam: min_per_family for fam in ALL_SCENARIO_FAMILIES}

    pool = []
    for fam, count in target_counts.items():
        pool.extend([fam] * count)
    rng.shuffle(pool)

    plan = {f: [] for f in corpus.keys()}
    cbl_order = cbl_files[:]; rng.shuffle(cbl_order)
    cpy_order = cpy_files[:]; rng.shuffle(cpy_order)

    for fam in pool:
        spec = SCENARIO_REGISTRY[fam]
        if spec.get("copybook", False):
            if spec.get("hybrid_sink"):
                candidates = [c for c in cpy_order
                              if any(c.stem.upper() in corpus[cbl]["copies"]
                                     for cbl in cbl_files)]
            else:
                candidates = cpy_order
        else:
            candidates = cbl_order

        for f in candidates:
            if len(plan[f]) >= per_file_max:
                continue
            if (not spec.get("copybook", False)
                    and fam not in SELF_SOURCED
                    and not corpus[f]["pii_fields"]):
                continue
            plan[f].append(fam)
            break

    return plan, target_counts, feasible_counts


# ─── Program dispatcher ─────────────────────────────────────────────────────

def build_scenario(scen_id, field, inj_id, rng):
    spec = SCENARIO_REGISTRY[scen_id]
    kind = spec["kind"]
    tmp = f"WS-INJ-{inj_id[:6].upper()}"

    if kind == "log":         return scen_log_disclosure(field, tmp, spec["masked"])
    if kind == "atrest":      return scen_atrest_disclosure(field, tmp, spec["masked"])
    if kind == "basis":       return scen_no_lawful_basis(field, tmp, spec["guarded"])
    if kind == "retention":   return scen_no_retention_marker(field, tmp, spec["has_marker"])
    if kind == "transfer":    return scen_external_transfer(field, tmp)
    if kind == "art9":
        fname, pic, _ = rng.choice(ART9_SYNTH_FIELDS)
        return scen_special_category(fname, pic, spec["consented"], inj_id)
    if kind == "art10":
        return scen_criminal_data(spec["masked_and_guarded"], inj_id)
    if kind == "min_call":    return scen_minimisation_call_boundary(field, inj_id)
    if kind == "min_file":    return scen_minimisation_shared_file(field, inj_id)
    if kind == "purpose_call":return scen_purpose_shift_call_boundary(field, inj_id)
    if kind == "purpose_file":return scen_purpose_shift_shared_file(field, inj_id)
    raise ValueError(f"Unknown scenario kind: {kind}")


# ─── .cbl injection ─────────────────────────────────────────────────────────

def process_file(path, scenarios_for_file, rng, corpus_meta, manifest,
                 companions_dir, seed):
    text = path.read_text(errors="replace").splitlines()
    pid = corpus_meta["program_id"]
    present = corpus_meta["pii_fields"]
    paragraphs = list(corpus_meta["paragraphs"])
    ws_end = corpus_meta["ws_end"]
    rng.shuffle(paragraphs)

    pending = []
    injected = []
    for i, scen_id in enumerate(scenarios_for_file):
        if i >= len(paragraphs):
            break
        para_name, para_line = paragraphs[i]

        if scen_id in SELF_SOURCED:
            field = None
        else:
            if not present:
                continue
            field = rng.choice(present)

        inj_id = uuid.uuid4().hex[:12]
        result = build_scenario(scen_id, field, inj_id, rng)
        pending.append((para_line, inj_id, scen_id, para_name, field, result))
        injected.append(scen_id)

    pending.sort(key=lambda t: t[0], reverse=True)

    for para_line, inj_id, scen_id, para_name, field, result in pending:
        spec = SCENARIO_REGISTRY[scen_id]
        begin = indent(f"*INJ-BEGIN {inj_id} {scen_id}", 8)
        end = indent(f"*INJ-END {inj_id}", 8)
        body_lines = []
        for l in result.body:
            for s in l.split("\n"):
                body_lines.append(indent(s))
        block = [begin] + body_lines + [end]
        insert_at = para_line + 1
        text[insert_at:insert_at] = block

        if result.ws_decls:
            text[ws_end:ws_end] = [indent(d) for d in result.ws_decls]
            ws_end += len(result.ws_decls)

        pre_hash = hashlib.sha256("\n".join(text[:insert_at]).encode()).hexdigest()[:16]
        post_hash = hashlib.sha256("\n".join(text[insert_at + len(block):]).encode()).hexdigest()[:16]

        sites = [InjectionSite(pid, str(path), insert_at + 1,
                                insert_at + len(block), "primary")]
        comp_id = None
        if result.companion:
            comp_id, comp_src = result.companion
            comp_path = companions_dir / f"{comp_id}.cbl"
            comp_path.write_text(comp_src)
            sites.append(InjectionSite(comp_id, str(comp_path), 1,
                                        comp_src.count("\n") + 1, "companion"))

        manifest.append(Injection(
            injection_id=inj_id, scenario_id=scen_id,
            article_cite="; ".join(spec["articles"]) if spec["articles"] else "(compliant twin)",
            grounding_pattern=spec["grounding"],
            grounding_verbatim=spec["verbatim"],
            rationale=build_rationale(scen_id, field, path, para_name),
            gdpr_url=spec["url"],
            predicted_articles=spec["articles"],
            informational_rule_guess=spec["rule_guess"],
            locality_mechanism=spec["locality"],
            is_compliant_twin=spec.get("twin", False),
            construction_class=spec["construction"],
            pii_field=field or "(synthetic, see scenario)",
            sites=sites, seed=seed,
            pre_hash=pre_hash, post_hash=post_hash,
            notes=f"paragraph={para_name}" + (f" companion={comp_id}" if comp_id else ""),
        ))

    path.write_text("\n".join(text) + "\n")
    return injected


# ─── .cpy injection (declaration-only + hybrid) ─────────────────────────────

def find_copyers(cpy_path, corpus):
    stem = cpy_path.stem.upper()
    return sorted([p for p, m in corpus.items()
                   if m["kind"] == "cbl" and stem in m["copies"]])


def _hybrid_decl_builder(scen_id, inj_id, rng):
    if scen_id in ("COPYBOOK_UNMASKED_USE", "COPYBOOK_ATREST_USE",
                    "COPYBOOK_CROSS_PROGRAM_SHARE"):
        return cpy_hybrid_decl(inj_id, rng, scen_id)
    if scen_id == "COPYBOOK_PII_SHARED_DECL":
        return cpy_shared_pii_decl(inj_id, rng)
    if scen_id == "COPYBOOK_OVERBROAD_GROUP":
        return cpy_overbroad_group(inj_id, rng)
    if scen_id == "COPYBOOK_ART9_FIELD":
        return cpy_art9_field(inj_id, rng)
    if scen_id == "COPYBOOK_ART10_FIELD":
        return cpy_art10_field(inj_id, rng)
    if scen_id == "COPYBOOK_NO_RETENTION":
        return cpy_no_retention(inj_id, rng)
    raise ValueError(scen_id)


def _inject_hybrid_sink_into_consumer(consumer_path, cpy_stem, inj_id, field_name,
                                       hybrid_kind, rng):
    lines = consumer_path.read_text(errors="replace").splitlines()
    paras = find_paragraphs(lines)
    if not paras:
        return None
    para_name, para_line = rng.choice(paras)

    if hybrid_kind == "log":
        body = [f"DISPLAY {field_name}."]
    elif hybrid_kind == "atrest":
        body = [f"MOVE {field_name} TO OUT-ACCT-ID.", "WRITE OUT-ACCT-REC."]
    elif hybrid_kind == "cross":
        body = [f"CALL 'HTTP-CLIENT' USING {field_name}."]
    else:
        return None

    begin = indent(f"*INJ-BEGIN {inj_id}-CONSUMER {hybrid_kind}", 8)
    end = indent(f"*INJ-END {inj_id}-CONSUMER", 8)
    block = [begin] + [indent(b) for b in body] + [end]
    insert_at = para_line + 1
    lines[insert_at:insert_at] = block
    consumer_path.write_text("\n".join(lines) + "\n")

    prog_id = program_id_of(lines) or consumer_path.stem
    return InjectionSite(prog_id, str(consumer_path), insert_at + 1,
                          insert_at + len(block), "copybook_consumer")


def process_copybook(path, scenarios_for_file, rng, corpus_meta, manifest,
                     corpus, seed):
    lines = path.read_text(errors="replace").splitlines()
    insert_at = corpus_meta["last_decl_line"] + 1
    injected = []

    for scen_id in scenarios_for_file:
        spec = SCENARIO_REGISTRY.get(scen_id)
        if spec is None or not spec.get("copybook", False):
            continue

        inj_id = uuid.uuid4().hex[:12]
        try:
            field_name, block = _hybrid_decl_builder(scen_id, inj_id, rng)
        except ValueError:
            continue

        lines[insert_at:insert_at] = block
        site_start = insert_at + 1
        site_end = insert_at + len(block)
        insert_at += len(block)

        pre_hash = hashlib.sha256("\n".join(lines[:site_start-1]).encode()).hexdigest()[:16]
        post_hash = hashlib.sha256("\n".join(lines[site_end:]).encode()).hexdigest()[:16]

        sites = [InjectionSite(path.stem, str(path), site_start, site_end,
                                "copybook")]

        hybrid_sink = spec.get("hybrid_sink")
        if hybrid_sink:
            copyers = find_copyers(path, corpus)
            if copyers:
                consumer = rng.choice(copyers)
                extra = _inject_hybrid_sink_into_consumer(
                    consumer_path=consumer,
                    cpy_stem=path.stem,
                    inj_id=inj_id,
                    field_name=field_name,
                    hybrid_kind=hybrid_sink,
                    rng=rng,
                )
                if extra:
                    sites.append(extra)

        manifest.append(Injection(
            injection_id=inj_id, scenario_id=scen_id,
            article_cite="; ".join(spec["articles"]),
            grounding_pattern=spec["grounding"],
            grounding_verbatim=spec["verbatim"],
            rationale=build_rationale(scen_id, field_name, path,
                                       copybook_name=path.stem),
            gdpr_url=spec["url"],
            predicted_articles=spec["articles"],
            informational_rule_guess=spec["rule_guess"],
            locality_mechanism=spec["locality"],
            is_compliant_twin=spec.get("twin", False),
            construction_class=spec["construction"],
            pii_field=field_name, sites=sites, seed=seed,
            pre_hash=pre_hash, post_hash=post_hash,
            notes=f"copybook={path.stem}" + (
                f" consumer={sites[1].program_id}" if len(sites) > 1 else " (declaration only)"
            ),
        ))
        injected.append(scen_id)

    path.write_text("\n".join(lines) + "\n")
    return injected


# ─── Main ───────────────────────────────────────────────────────────────────

def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--carddemo-root", required=True)
    ap.add_argument("--out-root", required=True)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--per-file-max", type=int, default=4)
    ap.add_argument("--min-per-family", type=int, default=4)
    ap.add_argument("--extra-pii-fields", default="")
    args = ap.parse_args(argv)

        # Copy the WHOLE app/ tree so both .cbl and .cpy are included.
    src_root = Path(args.carddemo_root) / "app"
    if not src_root.is_dir():
        src_root = Path(args.carddemo_root)
    if not src_root.is_dir():
        print(f"ERROR: COBOL source root not found under {args.carddemo_root}",
              file=sys.stderr)
        return 1

    out_root = Path(args.out_root)
    injected_root = out_root / "injected"
    control_root = out_root / "control"

    # ── FIX: wipe first, copy second, THEN create companions/ ────────────
    for dest in (injected_root, control_root):
        if dest.exists():
            shutil.rmtree(dest)
    shutil.copytree(src_root, injected_root)
    shutil.copytree(src_root, control_root)

    companions_dir = injected_root / "companions"
    companions_dir.mkdir(parents=True, exist_ok=True)
    # ────────────────────────────────────────────────────────────────────

    extra = [f.strip().upper() for f in args.extra_pii_fields.split(",") if f.strip()]

    cbl_files = sorted(injected_root.rglob("*.cbl"))
    cpy_files = sorted(injected_root.rglob("*.cpy"))

    if not cbl_files and not cpy_files:
        print("ERROR: no COBOL files found.", file=sys.stderr)
        return 1

    print(f"[1/3] Scanning {len(cbl_files)} programs + {len(cpy_files)} copybooks...")
    corpus = scan_corpus(cbl_files, cpy_files)
    for p, m in corpus.items():
        if m["kind"] == "cbl" and extra:
            m["pii_fields"] = [f for f in dict.fromkeys(extra + m["pii_fields"]) if f]

    n_cbl = sum(1 for m in corpus.values() if m["kind"] == "cbl")
    n_cpy = sum(1 for m in corpus.values() if m["kind"] == "cpy")
    print(f"      {n_cbl} programs + {n_cpy} copybooks eligible")

    print(f"[2/3] Building stratified plan (families={len(ALL_SCENARIO_FAMILIES)}, "
          f"per_file_max={args.per_file_max}, min_per_family={args.min_per_family})...")
    plan, target_counts, feasible_counts = build_stratified_plan(
        corpus, args.per_file_max, args.min_per_family, args.seed)

    print(f"[3/3] Injecting...")
    manifest = []
    actual = {f: 0 for f in ALL_SCENARIO_FAMILIES}

    for path in sorted(plan.keys()):
        assigned = plan[path]
        if not assigned:
            continue
        rng = random.Random(f"{args.seed}:{path.name}")
        if corpus[path]["kind"] == "cpy":
            landed = process_copybook(path, assigned, rng, corpus[path],
                                       manifest, corpus, args.seed)
        else:
            landed = process_file(path, assigned, rng, corpus[path],
                                   manifest, companions_dir, args.seed)
        for f in landed:
            actual[f] = actual.get(f, 0) + 1

    manifest_path = out_root / "manifest.jsonl"
    with manifest_path.open("w") as f:
        for inj in manifest:
            f.write(json.dumps(inj.to_dict(), default=str) + "\n")

    audit = {
        "seed": args.seed, "per_file_max": args.per_file_max,
        "min_per_family_requested": args.min_per_family,
        "scenario_families": ALL_SCENARIO_FAMILIES,
        "target_counts": target_counts, "feasible_counts": feasible_counts,
        "actual_counts": actual,
        "programs_eligible": n_cbl, "copybooks_eligible": n_cpy,
        "files_with_injections": sum(1 for p in plan if plan[p]),
    }
    (out_root / "plan_audit.json").write_text(json.dumps(audit, indent=2))

    n_viol = sum(1 for i in manifest if i.predicted_articles)
    n_twin = sum(1 for i in manifest if i.is_compliant_twin)
    n_hybrid = sum(1 for i in manifest if len(i.sites) > 1 and any(
        s.role == "copybook_consumer" for s in i.sites))
    n_companion = sum(1 for i in manifest if any(
        s.role == "companion" for s in i.sites))

    print()
    print("─" * 76)
    print(f"Injected tree : {injected_root}")
    print(f"Control tree  : {control_root}")
    print(f"Manifest      : {manifest_path}")
    print(f"Plan audit    : {out_root / 'plan_audit.json'}")
    print(f"Injections    : {len(manifest)} total "
          f"({n_viol} violations, {n_twin} compliant twins)")
    print(f"  with companions (CALL/file): {n_companion}")
    print(f"  hybrid copybook+consumer   : {n_hybrid}")
    print()
    print("Per-scenario-family distribution (target → actual):")
    for fam in ALL_SCENARIO_FAMILIES:
        t, a = target_counts.get(fam, 0), actual.get(fam, 0)
        marker = "  " if a >= t else "!!"
        print(f"  {marker} {fam:<42} {t:>3} → {a:>3}")
    print("─" * 76)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))