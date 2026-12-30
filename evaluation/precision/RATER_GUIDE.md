# Rater guide: COBCheck real-code precision study

## What you do
Every row is one finding a tool reported on real COBOL code. Decide whether the finding is **correct**, meaning its rule's test (below) really holds in the code.

You are judging the finding only. You are not judging whether the whole system is GDPR compliant.

## Your files
- **Practice:** `practice/labels_<your name>.xlsx`, 9 items. These do not count.
- **Real sheet:** `labels_<your name>.xlsx`, 100 items.
- **Do NOT open `sample_key.csv`.**
- Do not discuss any item with the other rater until both real sheets are finished.

## Columns
| Column | Meaning |
|---|---|
| `rule`, `gdpr_article` | What the finding claims (see the tests below) |
| `pii_field`, `pii_category` | The data field the tool says is personal data |
| `source` | Where that field comes from |
| `sink` | The program and line where it ends up |
| `sink_kind` | Log/screen, file, database, queue, external system... |
| `path` | Programs crossed, if any |
| `excerpt` | The code around the sink line. The sink line is marked `>` |
| `file` | The full file, if you need more context |

## Labels (fill `label` from the dropdown; use `notes` for a one-line reason)
| Label | Use when |
|---|---|
| `violation` | The rule's test holds in the code. |
| `not_a_violation` | The test does not hold. For example: the field is not personal data, the data never reaches the sink, it is masked or encrypted, a consent check guards it, or the reported line does not exist. |
| `insufficient_evidence` | You cannot decide even after reading the file, for example because the needed code is in a missing copybook or program. |

## Steps for each row
1. Is `pii_field` really personal data about a person (name, address, ID, account or card number, date of birth, health data, and so on)? If not, the label is `not_a_violation`.
2. Does that data actually reach the sink line (directly, or through MOVEs, CALLs or LINKs)? If not, the label is `not_a_violation`.
3. Apply the rule's test below.

**Do the steps in order and stop at the first one that fails.** For example, if the field is not personal data, the label is `not_a_violation`, even if you cannot see the rest of the code. Use `insufficient_evidence` only when step 1 passes and you still cannot decide.

## The rule tests
| Rule | Article | Violation if... | Not a violation if... |
|---|---|---|---|
| R1 | 5(1)(f) | Personal data goes to a log, DISPLAY or screen unmasked | It is masked, hashed or overwritten (e.g. `MOVE ALL '*'`) first |
| R1B | 32 | Same test as R1 (judge it separately) | Same as R1 |
| R2 | 6(1) | Personal data goes to any sink with **no** consent/permission check before it | The sink is inside an IF that checks consent/permission/opt-in |
| R3 | 44 | Personal data leaves the system: external system, URL, FTP/HTTP, MQ or partner interface | The sink is internal (own file, own DB, a screen) |
| R4 | 5(1)(f) | Personal data is written to a file, database or persistent queue in the clear | It is encrypted before the write |
| R4B | 32 | Same test as R4 (judge it separately) | Same as R4 |
| R5 | 9 | A special-category field (health, race/ethnicity, religion, politics, union, genetic, biometric, sex life) reaches a sink | An explicit-consent check guards it (masking does not count) |
| R6 | 10 | A criminal conviction or offence field reaches a sink | Never cleared by code |
| R7 | 5(1)(e) | Personal data is stored with no retention, expiry or purge date on its path or in the record | The record carries an expiry or retention field |
| R8 | 6(4) | Personal data passes to **another program** (CALL/LINK/XCTL) and there goes to an external transfer, queue or DB write | No real program boundary, or the sink is ordinary record-keeping |
| R9 | 5(1)(c) | A personal-data field passed by CALL ... USING is **never used** by the called program | The called program uses the field |

## Rules of thumb
- Judge from the code shown, plus the file if needed. Do not guess what the tool "meant".
- A wrong field, a wrong line or a non-existent line makes the finding `not_a_violation`.
- Be consistent: the same situation always gets the same label.
- Each row should take about 1–3 minutes. When you finish, send the `.xlsx` back unchanged except for `label` and `notes`.
