# Wild set (task 2.2)

Uninjected real code, used for real-code precision (Phase 4). No ground truth; every arm runs on it unchanged.

## Named repositories (from the brief)

The brief names them without URLs. The GitHub matches below were confirmed by Srikrishna on 2026-12-24; commits are pinned in `testbeds/SOURCES.md`.

| Brief name | Repository | Programs | Copybooks | Note |
|---|---|---|---|---|
| zBANK | Nantero1/zBANK | 7 | 0 | COBOL/VSAM bank account |
| hlasm_cics_cobol_sample | pratikdastw/hlasm_cics_cobol_sample | 2 | 1 | only match on GitHub |
| cobol-banking-system | NSEvent/cobol-banking-system | 55 | 18 | most-starred of ~10 repos with this name |
| Claims Processing app | ajaywal/Claims_Processing_Insurance_App_Cobol | 86 | 218 | exact name; claims + billing, batch and CICS online |

## X-COBOL subset

Source: X-COBOL (Ali, Manjunath, Chimalakonda, RISHA Lab, arXiv 2306.04892), Zenodo record 7968845, 84 repositories.

**Filter** (`evaluation/wild_filter.py`; full per-repo table in `evaluation/wild_filter.csv`). A repository is kept when both hold:

1. **Multi-program:** at least 2 COBOL programs (`.cbl/.cob` with a PROGRAM-ID) and at least one literal `CALL` / `EXEC CICS LINK` / `XCTL` from one to another PROGRAM-ID of the same repository. A file ASSIGNed in two programs alone does not count (puzzle and exercise collections share input files without calling each other).
2. **Personal data:** data names declared in programs and copybooks hit at least **two** categories of a fixed keyword list (name, contact, birth/age/gender, national id, financial account, health, employment; GDPR Art. 4(1) examples).

The filter is independent of the tool: it never imports `cobcheck` and uses its own keyword list, so it does not favour what the tagger recognises. It was tightened twice while being written, before any arm ran on the wild set: (a) generic `*-NAME`, bare `ADDR` and `AGE` suffixes were dropped (they matched `FILE-NAME`, pointer addresses and `PAGE`), device ASSIGNs (`KEYBOARD`, `DISPLAY`, ...) ignored; (b) a CALL/LINK/XCTL is required, not only a shared file.

**Result:** 84 repositories; 25 multi-program; 22 with personal data; **9 kept**, all of them run (no hand-picking).

| Repository | Programs | Links | Personal-data categories | Example names |
|---|---|---|---|---|
| bhbandam_AZ-Legacy-Engineering | 21 | 42 | contact, financial, name, national_id | `contact:CUSTOMER-ADDRESS`, `financial:ACCOUNT-CHK-OD-LINK-ACCT`, `name:CUST-NAME`, `national_id:ACCOUNT-SSN` |
| bmcsoftware_vscode-ispw | 33 | 18 | contact, employment, financial, name | `contact:CITY`, `employment:EMP-NUM`, `financial:EMP-DTL-WAGES`, `name:FIRST-LAST-NAME` |
| debinix_openjensen | 29 | 93 | contact, name | `contact:EMAIL`, `name:FC-USER-FIRSTNAME` |
| debinix_pbs | 10 | 2 | contact, name | `contact:WC-DEBTOR-ADDR`, `name:WC-CUSTNAME` |
| IBM_example-health-apis | 29 | 18 | birth, contact, financial, health, name | `birth:CA-DOB`, `contact:CA-ADDRESS`, `financial:CA-INS-CARD-NUM`, `health:BLOOD-PRESSURE-THRESHOLD`, `name:CA-FIRST-NAME` |
| IBM_idz-utilities | 5 | 3 | contact, name | `contact:CITY`, `name:TEMPNAME` |
| mikebharris_BAMS | 6 | 2 | contact, financial | `contact:EMAILTOSEARCHFOR`, `financial:TOTALINCOME` |
| rightfold_asdf | 8 | 10 | contact, financial | `contact:WS-EMAIL-ADDRESS`, `financial:WS-CREDITOR` |
| wynro_sistemas-legados_practica-1 | 5 | 4 | contact, employment, financial, health, name | `contact:BEMAIL`, `employment:CEMPID`, `financial:PCREDIT`, `health:EPBLOOD`, `name:EEMPNAME` |

Files with the extension `.cobol` (7 in X-COBOL) are not read by the tool; all 7 are in repositories the filter drops (`IonicaBizau_node.cobol`, `navikt_DSF`).

## Runs

Each repository is analysed as its own system (`--src` = `--copybooks` = the repository folder), Arms 2 (`deterministic-flow-only`) and 3 (`full`), outputs in `runs/wild/<repo>/`. LLM arms are run in 2.3 / 2.4. Tool at the 2.2 commit (defect 25 fix included); all 26 runs exit 0 (2026-12-24).

### Parse coverage and results

Regenerate with `python evaluation/tools/wild_coverage.py --out evaluation/baselines/wild_coverage.md` (reads only `runs/wild/`).

| Repository | Files | Parsed (non-empty) | Without syntax errors | Syntax errors | PII fields | Flows (cross) | Full findings |
|---|---|---|---|---|---|---|---|
| ajaywal Claims Processing | 86 | 86 | 47 | 2452 | 2141 | 600 (1) | 2229 |
| NSEvent cobol-banking-system | 55 | 55 | 43 | 714 | 2958 | 1900 (0) | 8698 |
| bmcsoftware vscode-ispw | 35 | 35 | 34 | 58 | 122 | 52 (0) | 157 |
| IBM example-health-apis | 29 | 29 | 29 | 0 | 436 | 193 (47) | 536 |
| debinix openjensen | 29 | **0** | 0 | 1130 | 0 | 0 | 0 |
| bhbandam AZ-Legacy-Engineering | 21 | 21 | 21 | 0 | 646 | 17 (0) | 35 |
| debinix pbs | 10 | 7 | 6 | 5 | 22 | 38 (1) | 143 |
| rightfold asdf | 8 | 6 | 5 | 7 | 2 | 1 (0) | 4 |
| mikebharris BAMS | 7 | 3 | 2 | 9 | 5 | 3 (0) | 9 |
| Nantero1 zBANK | 7 | 1 | 1 | 6 | 5 | 0 | 0 |
| IBM idz-utilities | 5 | 5 | 5 | 0 | 19 | 4 (0) | 12 |
| wynro sistemas-legados practica-1 | 5 | 5 | 0 | 843 | 24 | 8 (0) | 24 |
| pratikdastw hlasm_cics_cobol_sample | 2 | 2 | 1 | 20 | 31 | 0 | 0 |
| **Total** | **299** | **255 (85%)** | **194 (65%)** | 5244 | 6411 | 2816 (49) | 11847 |

Per-rule counts are in `evaluation/baselines/wild_coverage.md`. Wild findings are unscored; their precision is judged in Phase 4.

### Parse limitations (recorded, not fixed)

- **openjensen 0/29:** GnuCOBOL + OCESQL web programs (lower-case, `*>` in the code area, OCESQL `EXEC SQL` declare sections, copy names with `_`). Accepting `_` in copy names alone still parses 0/29; making it parse means another dialect grammar.
- **BAMS 3/7, pbs 7/10, rightfold 6/8:** GnuCOBOL-only syntax (screen section, `when` clauses, etc.).
- **zBANK 1/7:** the other 6 `.cbl` files are JCL, not COBOL; empty is correct.
- **wynro, Claims, NSEvent:** programs parse, but with many syntax errors (dialect constructs); one syntax error can cut the rest of a statement or paragraph.
- **One syntax error can still empty a program** (the ANTLR start rule fails), so coverage is reported per file in each output's `parse` report.

### Observations (no tuning; wild code is never used to change the tool)

- NSEvent: every flow is a DISPLAY-type output in its many `TEST-*` programs (R1/R1B/R2 = 1900 each), and R9 fires 2998 times on whole records passed by `CALL ... USING` with fields the callee never reads. Both are precision questions for Phase 4.
- Cross-program flows are rare outside IBM example-health-apis (47 of 193), which uses CICS LINK with COMMAREA.

