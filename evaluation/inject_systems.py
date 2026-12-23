"""
Per-system configuration for evaluation/inject_core.py (one injection protocol
for every system, decision D6).

Each personal-data dictionary was reviewed by hand against the system's
copybooks (GDPR Art. 4(1): information relating to an identified or
identifiable natural person). Technical fields (pointers, lengths, policy or
transaction numbers, status flags, request ids, merchant data) are
deliberately NOT listed. Like the core, this file never imports COBCheck.
"""
from __future__ import annotations

from inject_core import SystemConfig

# ─── IBM cics-genapp ─────────────────────────────────────────────────────────
# Reviewed against LGCMAREA.cpy (CA-*) and the DB2 host variables (DB2-*).
GENAPP = SystemConfig(
    name="genapp",
    pii_dictionary={
        "CA-FIRST-NAME": "name", "CA-LAST-NAME": "name", "CA-DOB": "date_of_birth",
        "CA-HOUSE-NAME": "address", "CA-HOUSE-NUM": "address", "CA-POSTCODE": "address",
        "CA-PHONE-MOBILE": "contact", "CA-PHONE-HOME": "contact",
        "CA-EMAIL-ADDRESS": "contact", "CA-CUSTOMER-NUM": "identifier",
        "DB2-FIRSTNAME": "name", "DB2-LASTNAME": "name", "DB2-DATEOFBIRTH": "date_of_birth",
        "DB2-HOUSENAME": "address", "DB2-HOUSENUMBER": "address", "DB2-POSTCODE": "address",
        "DB2-PHONE-MOBILE": "contact", "DB2-PHONE-HOME": "contact",
        "DB2-EMAIL-ADDRESS": "contact",
    },
    benign_fields=("WS-TRANSID", "WS-TERMID"),
    td_queue="GENAERRS",
    ts_queue="GENACUST",
    log_program="LGSTSQ",          # GenApp's own message-logging program
    companion_prefix="LGX",
)

# ─── AWS CardDemo ────────────────────────────────────────────────────────────
# Reviewed against CVCUS01Y / CUSTREC (customer), CVACT01Y (account),
# CVACT02Y (card), CVACT03Y (card cross-reference), COCOM01Y (COMMAREA),
# CSUSR01Y (application user), and the authorization sub-application's
# CIPAUDTY / CCPAURQY / CIPAUSMY. A card number, account id or customer id
# identifies the cardholder; balances and credit limits are financial data
# of that person.
CARDDEMO = SystemConfig(
    name="carddemo",
    pii_dictionary={
        # customer (CVCUS01Y / CUSTREC)
        "CUST-ID": "identifier", "CUST-FIRST-NAME": "name", "CUST-MIDDLE-NAME": "name",
        "CUST-LAST-NAME": "name", "CUST-ADDR-LINE-1": "address", "CUST-ADDR-LINE-2": "address",
        "CUST-ADDR-LINE-3": "address", "CUST-ADDR-ZIP": "address",
        "CUST-PHONE-NUM-1": "contact", "CUST-PHONE-NUM-2": "contact",
        "CUST-SSN": "national_id", "CUST-GOVT-ISSUED-ID": "national_id",
        "CUST-DOB-YYYY-MM-DD": "date_of_birth", "CUST-DOB-YYYYMMDD": "date_of_birth",
        "CUST-EFT-ACCOUNT-ID": "financial", "CUST-FICO-CREDIT-SCORE": "financial",
        # account (CVACT01Y)
        "ACCT-ID": "identifier", "ACCT-CURR-BAL": "financial", "ACCT-CREDIT-LIMIT": "financial",
        "ACCT-ADDR-ZIP": "address",
        # card (CVACT02Y) and cross-reference (CVACT03Y)
        "CARD-NUM": "financial", "CARD-CVV-CD": "financial", "CARD-EMBOSSED-NAME": "name",
        "XREF-CARD-NUM": "financial", "XREF-CUST-ID": "identifier", "XREF-ACCT-ID": "identifier",
        # COMMAREA (COCOM01Y)
        "CDEMO-CUST-ID": "identifier", "CDEMO-CUST-FNAME": "name", "CDEMO-CUST-MNAME": "name",
        "CDEMO-CUST-LNAME": "name", "CDEMO-ACCT-ID": "identifier", "CDEMO-CARD-NUM": "financial",
        # application user (CSUSR01Y)
        "SEC-USR-FNAME": "name", "SEC-USR-LNAME": "name",
        # pending authorizations (CIPAUDTY / CCPAURQY / CIPAUSMY)
        "PA-CARD-NUM": "financial", "PA-RQ-CARD-NUM": "financial",
        "PA-ACCT-ID": "identifier", "PA-CUST-ID": "identifier",
        "PA-CREDIT-BALANCE": "financial",
    },
    benign_fields=("WS-TRANID", "WS-PGMNAME", "LIT-THISPGM", "LIT-THISTRANID",
                   "CDEMO-FROM-TRANID", "CDEMO-FROM-PROGRAM"),
    td_queue="CARDERRS",
    ts_queue="CARDCUST",
    log_program=None,              # CardDemo has no logging program to LINK to
    companion_prefix="CBX",
)

# ─── IBM CICS Banking Sample Application (CBSA) ──────────────────────────────
# Reviewed against CUSTOMER.cpy (customer record), ACCOUNT.cpy (account record),
# the customer COMMAREAs CRECUST / INQCUST / UPDCUST / DELCUS (all describe the
# same customer: number, name, address, date of birth, credit score), the
# account COMMAREAs CREACC / INQACC / INQACCCU / UPDACC / DELACC, and XFRFUN /
# PAYDBCR. As for CardDemo, a bank account of a natural person (number,
# balances) relates to that person. Sort codes identify the bank branch, not a
# person; eye-catchers, dates opened/statement dates, interest rates, the CICS
# user/terminal ids in PAYDBCR's COMM-ORIGIN and the abend record are technical.
CBSA = SystemConfig(
    name="cbsa",
    pii_dictionary={
        # customer record (CUSTOMER.cpy)
        "CUSTOMER-NUMBER": "identifier", "CUSTOMER-NAME": "name",
        "CUSTOMER-ADDRESS": "address", "CUSTOMER-DATE-OF-BIRTH": "date_of_birth",
        "CUSTOMER-CREDIT-SCORE": "financial",
        # customer COMMAREAs (CRECUST / INQCUST / UPDCUST / DELCUS)
        "COMM-NAME": "name", "COMM-ADDRESS": "address", "COMM-ADDR": "address",
        "COMM-DATE-OF-BIRTH": "date_of_birth", "COMM-DOB": "date_of_birth",
        "COMM-CUSTNO": "identifier", "COMM-CREDIT-SCORE": "financial",
        "INQCUST-CUSTNO": "identifier", "INQCUST-NAME": "name", "INQCUST-ADDR": "address",
        "INQCUST-DOB": "date_of_birth", "INQCUST-CREDIT-SCORE": "financial",
        # account record (ACCOUNT.cpy) and account COMMAREAs
        "ACCOUNT-CUST-NO": "identifier", "ACCOUNT-NUMBER": "financial",
        "ACCOUNT-AVAILABLE-BALANCE": "financial", "ACCOUNT-ACTUAL-BALANCE": "financial",
        "COMM-ACCNO": "financial", "COMM-AVAIL-BAL": "financial", "COMM-ACT-BAL": "financial",
        "COMM-ACTUAL-BAL": "financial",
        "INQACC-CUSTNO": "identifier", "INQACC-ACCNO": "financial",
        "DELACC-CUSTNO": "identifier", "DELACC-ACCNO": "financial",
        # transfers (XFRFUN)
        "COMM-FACCNO": "financial", "COMM-TACCNO": "financial",
    },
    benign_fields=("ABND-TRANID", "ABND-PROGRAM", "ABND-APPLID", "WS-ABEND-PGM"),
    td_queue="CBSAERRS",
    ts_queue="CBSACUST",
    log_program="ABNDPROC",        # CBSA's abend-logging program (LINKed with a COMMAREA)
    companion_prefix="CBS",
)

SYSTEMS = {c.name: c for c in (GENAPP, CARDDEMO, CBSA)}
