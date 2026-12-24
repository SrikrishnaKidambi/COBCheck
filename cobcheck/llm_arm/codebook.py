"""
cobcheck/llm_arm/codebook.py
──────────────────────────────
Per-rule codebook for the LLM-only arm (Arm 1): one entry for each of the
11 detections R1, R1B, R2, R3, R4, R4B, R5, R6, R7, R8, R9. Each entry is
written from cobcheck/gdpr/rules.py (the source of truth for rule ->
article, decision D1) and the GDPR article text, never from the injectors.

Each entry gives the LLM what a human rater would see: the article, the
code-level condition, and what clears it. It does NOT give recovered flow
facts: Arm 1 measures whether an LLM given only source plus the obligation
definition can decide the same question the full pipeline decides from
CPG/taint facts.

Prompt layout (for Groq prompt caching): the system prompt is the same for
every rule; the user message is the program bundle FIRST and the rule text
LAST, so the 11 requests for one program share their long prefix.

Bump CODEBOOK_VERSION whenever any text here changes. It goes into the
cache key and the output metadata.
"""

from __future__ import annotations
from dataclasses import dataclass

CODEBOOK_VERSION = "codebook-v2"


@dataclass(frozen=True)
class CodebookEntry:
    rule_id: str
    article: str
    fires_when: str
    neutralised_by: str
    locality: str          # "intra_program" | "cross_program" | "either"
    severity: str          # matches rules.py's per-rule severity


_PERSONAL_DATA = (
    "Personal data (Art. 4(1)) is any information relating to an identified "
    "or identifiable natural person: names, customer/account/card/policy "
    "numbers, national identifiers, contact details, dates of birth, "
    "financial, employment or health data, and similar."
)

_LOG_SINK = (
    "a log or display output: a DISPLAY statement, a write to a log, audit "
    "or report file, a CICS transient-data (TD) queue, or a LINK/CALL to a "
    "program whose job is to log or report"
)

_AT_REST_SINK = (
    "persistent storage: a WRITE/REWRITE to a file, a CICS WRITE/REWRITE "
    "FILE, a CICS temporary-storage (TS) queue, or a database "
    "INSERT/UPDATE (EXEC SQL, IMS/DL-I)"
)

_SANITISER = (
    "a masking, encryption, hashing or tokenising operation that is applied "
    "to the data on its path before the sink, including overwriting the "
    "whole field with a constant (e.g. MOVE ALL '*') before it is output"
)

_CONSENT_GUARD = (
    "the output or write happens only inside the THEN branch of an IF/EVALUATE "
    "that tests a consent / permission / opt-in indicator for the data subject"
)


CODEBOOK: dict[str, CodebookEntry] = {

    "R1": CodebookEntry(
        rule_id="R1", article="Art. 5(1)(f)",
        fires_when=(
            "Personal data reaches " + _LOG_SINK + " without masking. This is "
            "the integrity and confidentiality PRINCIPLE (Art. 5(1)(f))."
        ),
        neutralised_by=_SANITISER + ".",
        locality="either", severity="high",
    ),

    "R1B": CodebookEntry(
        rule_id="R1B", article="Art. 32",
        fires_when=(
            "Personal data reaches " + _LOG_SINK + " without masking. This is "
            "the concrete SECURITY-OF-PROCESSING obligation (Art. 32(1), e.g. "
            "pseudonymisation/encryption) that implements Art. 5(1)(f); it is "
            "reported as its own finding, separately from the principle."
        ),
        neutralised_by=_SANITISER + ".",
        locality="either", severity="high",
    ),

    "R2": CodebookEntry(
        rule_id="R2", article="Art. 6(1)",
        fires_when=(
            "Personal data is processed into any sink (log/display, file, "
            "database, queue, transfer, or a CALL/LINK to another program) "
            "and no lawful-basis indicator is checked first. The only basis "
            "code can show is a consent/permission check, so this is an "
            "absence-of-evidence finding: consent is one of the six Art. 6(1) "
            "bases."
        ),
        neutralised_by=_CONSENT_GUARD + ".",
        locality="either", severity="medium",
    ),

    "R3": CodebookEntry(
        rule_id="R3", article="Art. 44",
        fires_when=(
            "Personal data reaches a sink through which it leaves the "
            "processing system: a transfer to an external system, endpoint, "
            "URL or partner (export, FTP/HTTP, transmission), a message queue "
            "(MQ), or a call to an external content/service interface. Art. 44 "
            "requires an Art. 45-49 mechanism for any transfer to a third "
            "country; code cannot show which applies, so the transfer itself "
            "is reported."
        ),
        neutralised_by=(
            "Nothing in the code clears it: it is reported whenever personal "
            "data reaches such an external sink, for a human to check the "
            "transfer mechanism."
        ),
        locality="either", severity="critical",
    ),

    "R4": CodebookEntry(
        rule_id="R4", article="Art. 5(1)(f)",
        fires_when=(
            "Personal data is written to " + _AT_REST_SINK + " in the clear, "
            "with no encryption on its path. This is the integrity and "
            "confidentiality PRINCIPLE (Art. 5(1)(f)), at-rest context."
        ),
        neutralised_by=_SANITISER + " before the write.",
        locality="either", severity="high",
    ),

    "R4B": CodebookEntry(
        rule_id="R4B", article="Art. 32",
        fires_when=(
            "Personal data is written to " + _AT_REST_SINK + " in the clear, "
            "with no encryption on its path. This is the concrete "
            "SECURITY-OF-PROCESSING obligation (Art. 32(1)(a), encryption of "
            "personal data) that implements Art. 5(1)(f); it is reported as "
            "its own finding, separately from the principle."
        ),
        neutralised_by=_SANITISER + " before the write.",
        locality="either", severity="high",
    ),

    "R5": CodebookEntry(
        rule_id="R5", article="Art. 9",
        fires_when=(
            "A field holding a SPECIAL CATEGORY of personal data from Art. "
            "9(1)'s closed list (racial or ethnic origin, political opinions, "
            "religious or philosophical beliefs, trade union membership, "
            "genetic data, biometric data, health data, sex life or sexual "
            "orientation) reaches any sink. Such processing is prohibited by "
            "default."
        ),
        neutralised_by=(
            "Only an EXPLICIT-consent check (Art. 9(2)(a)): "
            + _CONSENT_GUARD + ". Masking or encryption does NOT clear it: "
            "the prohibition is on the processing itself."
        ),
        locality="either", severity="critical",
    ),

    "R6": CodebookEntry(
        rule_id="R6", article="Art. 10",
        fires_when=(
            "A field holding personal data relating to CRIMINAL CONVICTIONS or "
            "OFFENCES (convictions, offences, criminal records, sentences, "
            "related security measures) reaches any sink. Art. 10 allows this "
            "only under official authority or a specific legal basis, which "
            "code cannot show."
        ),
        neutralised_by=(
            "Nothing in the code clears it: it is reported whenever such a "
            "field reaches a sink, for legal review."
        ),
        locality="either", severity="high",
    ),

    "R7": CodebookEntry(
        rule_id="R7", article="Art. 5(1)(e)",
        fires_when=(
            "Personal data is written to " + _AT_REST_SINK + " and nothing on "
            "its path, and nothing in the record written, indicates how long "
            "it is kept: no retention period, expiry/purge date, or "
            "time-to-live. This is the STORAGE-LIMITATION principle."
        ),
        neutralised_by=(
            "A retention or expiry marker on the path or in the stored record "
            "(e.g. an expiry/purge/retain-until date or a retention period set "
            "on the record before the write)."
        ),
        locality="either", severity="medium",
    ),

    "R8": CodebookEntry(
        rule_id="R8", article="Art. 6(4)",
        fires_when=(
            "Personal data originates in one program and crosses a PROGRAM "
            "boundary (CALL ... USING, CICS LINK/XCTL with COMMAREA) to a "
            "different program, where it reaches a sink whose function looks "
            "materially different from ordinary record-keeping: an external "
            "transfer, a messaging operation, or a database write. This is "
            "the closest code-level sign of further processing for a "
            "different purpose."
        ),
        neutralised_by=(
            "Nothing in the code clears it: it is reported for a human "
            "purpose-compatibility assessment."
        ),
        locality="cross_program", severity="medium",
    ),

    "R9": CodebookEntry(
        rule_id="R9", article="Art. 5(1)(c)",
        fires_when=(
            "A field holding personal data is passed from a caller to a callee "
            "program via CALL ... USING (as part of a parameter or record) and "
            "the callee never uses that field: it was shared but not needed. "
            "This is the DATA-MINIMISATION principle. Deciding it needs both "
            "the caller's CALL and the callee's procedure body."
        ),
        neutralised_by=(
            "The callee referencing the field in its PROCEDURE DIVISION (a "
            "MOVE, COMPUTE, IF, WRITE FROM, or EXEC statement using it)."
        ),
        locality="cross_program", severity="medium",
    ),
}

ALL_RULES = ["R1", "R1B", "R2", "R3", "R4", "R4B", "R5", "R6", "R7", "R8", "R9"]
DEFAULT_RULES = list(ALL_RULES)

SYSTEM_PROMPT = (
    "You are a GDPR compliance analyst reviewing raw COBOL source code. You "
    "are given ONE program with its copybooks already expanded inline. You "
    "have NOT been given any data-flow graph, taint analysis or call graph: "
    "read the source yourself to trace how fields move. Programs it calls "
    "are not shown.\n\n"
    + _PERSONAL_DATA + "\n\n"
    "Line references: a line prefixed '  123|' is line 123 of the program; "
    "a line prefixed '[NAME:n]' is line n of copybook NAME. Report "
    "source_line and sink_line as the line's reference: an integer for a "
    "program line, or the string \"NAME:n\" for a copybook line. Use null if "
    "the line is not in the source shown (e.g. inside a called program). "
    "source_program and sink_program are the program shown, unless the data "
    "is passed to another program, which you then name.\n\n"
    "You decide ONE obligation per request; it is given at the end of the "
    "user message. For each finding output one JSON object with these exact "
    "keys: verdict (\"VIOLATION\" or \"INSUFFICIENT_EVIDENCE\"), pii_field, "
    "pii_category, source_program, source_line, sink_program, sink_line, "
    "sink_kind, rationale, remediation. Do not output fields you traced and "
    "found compliant. Respond with a JSON array only (no prose, no markdown "
    "fences); [] if there is nothing to report."
)


def build_rule_prompt(entry: CodebookEntry) -> str:
    """The rule part of the user message (placed after the source)."""
    return (
        f"Obligation to decide: {entry.rule_id} ({entry.article}).\n"
        f"Fires when: {entry.fires_when}\n"
        f"Cleared by: {entry.neutralised_by}\n"
        f"Decide {entry.rule_id} for every personal-data field in the program "
        "above."
    )


def build_system_prompt(entry: CodebookEntry | None = None) -> str:
    """Kept for callers of the old API; the system prompt no longer depends on the rule."""
    return SYSTEM_PROMPT
