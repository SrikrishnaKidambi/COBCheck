"""X-COBOL filter for the wild set (task 2.2).

Keeps a repository when it is
  (1) multi-program: >= 2 COBOL programs (files with a PROGRAM-ID), and at least
      one literal CALL / EXEC CICS LINK / XCTL from one of them to a PROGRAM-ID
      of the same repo (a file ASSIGNed in two programs alone is not enough:
      exercise and puzzle collections share input files without calling);
  (2) holds personal data: declared data names (programs + copybooks) hit at
      least TWO categories of the keyword list below (GDPR Art. 4(1) examples:
      name, contact, birth date, national id, financial account, health,
      employment).

Independent of the tool on purpose: it never imports cobcheck and uses its own
keyword list, so the selection does not favour what the tool's tagger knows.
Deterministic: sorted walks, no clocks.

Usage:
  python evaluation/wild_filter.py --root testbeds/wild/xcobol --out evaluation/wild_filter.csv
"""
from __future__ import annotations

import argparse
import csv
import re
import sys
from pathlib import Path

PROGRAM_EXT = {".cbl", ".cob"}
COPY_EXT = {".cpy"}

CATEGORIES = {
    "name": r"(FIRST|LAST|SUR|GIVEN|FAMILY|MIDDLE|FULL|CUST(OMER)?|CLIENT|EMP(LOYEE)?|PATIENT|PERSON|MEMBER|HOLDER|STUDENT)[-_]?NAME",
    "contact": r"(^|[-_])(HOME|STREET|MAIL|POSTAL|CUST(OMER)?|CLIENT|EMP(LOYEE)?|PATIENT|BILLING)?[-_]?ADDR(ESS)?([-_]?(LINE)?[-_]?[0-9])?$|STREET|CITY|ZIP|POST(AL)?[-_]?CODE|PHONE|TEL(EPHONE)?|MOBILE|E[-_]?MAIL",
    "birth": r"BIRTH|(^|[-_])DOB($|[-_])|(^|[-_])AGE$|GENDER|(^|[-_])SEX$",
    "national_id": r"SSN|SOC(IAL)?[-_]?SEC|PASSPORT|NATIONAL[-_]?ID|TAX[-_]?ID|NIR\b|DRIVER|LICEN[CS]E[-_]?(NO|NUM)",
    "financial": r"ACC(OU)?N?T[-_]?(NO|NUM|ID)|ACCT|CARD[-_]?(NO|NUM)|IBAN|BALANCE|SALARY|WAGE|INCOME|CREDIT",
    "health": r"PATIENT|DIAGNOS|MEDIC|HEALTH|ILLNESS|DISEASE|PRESCRIPT|BLOOD",
    "employment": r"EMP(LOYEE)?[-_]?(ID|NO|NUM)|EMPLOYER|PAYROLL|JOB[-_]?TITLE",
}
CAT_RE = {k: re.compile(v) for k, v in CATEGORIES.items()}

DECL_RE = re.compile(r"^\s*(0[1-9]|[1-4][0-9]|77)\s+([A-Z0-9][A-Z0-9-]*)", re.I)
PROGID_RE = re.compile(r"PROGRAM-ID\.?\s+['\"]?([A-Z0-9][A-Z0-9-]*)", re.I)
CALL_RE = re.compile(r"\bCALL\s+['\"]([A-Z0-9][A-Z0-9-]*)['\"]", re.I)
CICS_RE = re.compile(r"\b(LINK|XCTL)\b[^.]*?PROGRAM\s*\(\s*['\"]([A-Z0-9#@$-]+)['\"]", re.I)
ASSIGN_RE = re.compile(r"\bASSIGN\s+(?:TO\s+)?['\"]?([A-Z0-9][A-Z0-9_./-]*)", re.I)


DEVICES = {"KEYBOARD", "DISPLAY", "PRINTER", "PRINT", "DYNAMIC", "DISK", "SYSOUT", "SYSIN", "CONSOLE"}


def code_lines(text: str) -> list[str]:
    """Code area of each line: fixed format (cols 8-72) unless the line looks free-format."""
    out = []
    for raw in text.splitlines():
        if len(raw) >= 7 and raw[6] in "*/":
            continue
        line = raw[7:72] if len(raw) > 6 and (raw[:6].strip().isdigit() or raw[:6].strip() == "") else raw
        if line.lstrip().startswith("*>"):
            continue
        out.append(line.split("*>")[0])
    return out


def scan_repo(repo: Path) -> dict:
    programs: dict[str, str] = {}      # PROGRAM-ID -> file
    calls: set[tuple[str, str]] = set()
    assigns: dict[str, set[str]] = {}
    names: set[str] = set()
    n_copy = 0
    for f in sorted(repo.rglob("*"), key=lambda p: str(p).lower()):
        ext = f.suffix.lower()
        if not f.is_file() or ext not in PROGRAM_EXT | COPY_EXT:
            continue
        lines = code_lines(f.read_text(encoding="latin-1", errors="replace"))
        joined = " ".join(lines)
        for l in lines:
            m = DECL_RE.match(l)
            if m:
                names.add(m.group(2).upper())
        if ext in COPY_EXT:
            n_copy += 1
            continue
        m = PROGID_RE.search(joined)
        if not m:
            continue
        pid = m.group(1).upper()
        programs.setdefault(pid, f.relative_to(repo).as_posix())
        for t in CALL_RE.findall(joined):
            calls.add((pid, t.upper()))
        for _, t in CICS_RE.findall(joined):
            calls.add((pid, t.upper()))
        for a in ASSIGN_RE.findall(joined):
            assigns.setdefault(a.upper(), set()).add(pid)
    links = sorted(f"{a}->{b}" for a, b in calls if b in programs and b != a)
    shared = sorted(k for k, v in assigns.items() if len(v) >= 2 and k not in DEVICES)
    hits = {c: sorted(n for n in names if r.search(n)) for c, r in CAT_RE.items()}
    cats = sorted(c for c, v in hits.items() if v)
    multi = len(programs) >= 2 and bool(links)
    return {
        "repo": repo.name,
        "programs": len(programs),
        "copybooks": n_copy,
        "links": len(links),
        "shared_files": len(shared),
        "pd_categories": len(cats),
        "categories": ";".join(cats),
        "multi_program": multi,
        "personal_data": len(cats) >= 2,
        "keep": multi and len(cats) >= 2,
        "link_examples": ";".join(links[:5]),
        "pd_examples": ";".join(f"{c}:{hits[c][0]}" for c in cats),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    rows = [scan_repo(d) for d in sorted(Path(a.root).iterdir(), key=lambda p: p.name.lower()) if d.is_dir()]
    with open(a.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    kept = [r for r in rows if r["keep"]]
    print(f"{len(rows)} repos, multi-program {sum(r['multi_program'] for r in rows)}, "
          f"personal data {sum(r['personal_data'] for r in rows)}, kept {len(kept)}", file=sys.stderr)
    for r in kept:
        print(f"  {r['repo']}: {r['programs']} programs, {r['links']} links, {r['shared_files']} shared files, {r['categories']}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
