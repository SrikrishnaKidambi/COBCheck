# Corpus sources

Raw systems are cloned here and are not committed (`testbeds/` is gitignored). To reproduce,
clone the URL and check out the commit listed.

| Folder | Repository | Commit | Commit date | Programs (.cbl) | Copybooks (.cpy) | Fetched |
|---|---|---|---|---|---|---|
| `genapp_raw` | https://github.com/cicsdev/cics-genapp | `f6f3f4b2580d31b7d8dcc31ce3e3676f4cceaaaa` | 2026-07-10 | 31 (all in `base/src`) | 13 | 2026-12-15 |
| `carddemo_raw` | https://github.com/aws-samples/aws-mainframe-modernization-carddemo | `59cc6c2fd7ebd7ef7925cad552a01a4b8b6e4d5e` | 2025-10-16 | 44 (`app/cbl` 31, `app-authorization-ims-db2-mq` 8, `app-transaction-type-db2` 3, `app-vsam-mq` 2) | 62 | 2026-12-15 |
| `cbsa_raw` | https://github.com/cicsdev/cics-banking-sample-application-cbsa | `46cbda52051d5cded017d72ad653df68b8ec1b60` | 2026-04-01 | 29 (`src/base/cobol_src`) | 37 (`src/base/cobol_copy`) | 2026-12-23 |
| `wild/Nantero1_zBANK` | https://github.com/Nantero1/zBANK | `e860cb7643ccb9a9fba39977b090f4c88b91ff72` | 2026-03-04 | 7 | 0 | 2026-12-24 |
| `wild/pratikdastw_hlasm_cics_cobol_sample` | https://github.com/pratikdastw/hlasm_cics_cobol_sample | `65c28042cf1292faaee15f051c09f965d0587744` | 2025-04-03 | 2 | 1 | 2026-12-24 |
| `wild/NSEvent_cobol-banking-system` | https://github.com/NSEvent/cobol-banking-system | `03ea874c84b5c00b11b78c6ca1498ec1a9cb7bb4` | 2026-02-28 | 55 (`.cob`) | 18 | 2026-12-24 |
| `wild/ajaywal_Claims_Processing_Insurance_App_Cobol` | https://github.com/ajaywal/Claims_Processing_Insurance_App_Cobol | `e855f169c2f45c3a72786cd4727609fb92446053` | 2026-10-27 | 86 | 218 | 2026-12-24 |
| `wild/xcobol` | X-COBOL dataset (RISHA Lab), Zenodo record 7968845, `X-COBOL.zip` sha256 `4682be35b248ebdb249d94e12845f6ec2a12d4151e3835d4d1f44ea4f2473fa7` | – | – | 84 repos, 844 `.cbl/.cob` | 244 | 2026-12-24 |
| `sample` | hand-written 2-program fixture (committed) | – | – | 2 | 1 | – |

```
git clone https://github.com/cicsdev/cics-genapp testbeds/genapp_raw
git -C testbeds/genapp_raw checkout f6f3f4b2580d31b7d8dcc31ce3e3676f4cceaaaa
git clone https://github.com/aws-samples/aws-mainframe-modernization-carddemo testbeds/carddemo_raw
git -C testbeds/carddemo_raw checkout 59cc6c2fd7ebd7ef7925cad552a01a4b8b6e4d5e
git clone https://github.com/cicsdev/cics-banking-sample-application-cbsa testbeds/cbsa_raw
git -C testbeds/cbsa_raw checkout 46cbda52051d5cded017d72ad653df68b8ec1b60
git clone https://github.com/Nantero1/zBANK testbeds/wild/Nantero1_zBANK
git -C testbeds/wild/Nantero1_zBANK checkout e860cb7643ccb9a9fba39977b090f4c88b91ff72
git clone https://github.com/pratikdastw/hlasm_cics_cobol_sample testbeds/wild/pratikdastw_hlasm_cics_cobol_sample
git -C testbeds/wild/pratikdastw_hlasm_cics_cobol_sample checkout 65c28042cf1292faaee15f051c09f965d0587744
git clone https://github.com/NSEvent/cobol-banking-system testbeds/wild/NSEvent_cobol-banking-system
git -C testbeds/wild/NSEvent_cobol-banking-system checkout 03ea874c84b5c00b11b78c6ca1498ec1a9cb7bb4
git clone https://github.com/ajaywal/Claims_Processing_Insurance_App_Cobol testbeds/wild/ajaywal_Claims_Processing_Insurance_App_Cobol
git -C testbeds/wild/ajaywal_Claims_Processing_Insurance_App_Cobol checkout e855f169c2f45c3a72786cd4727609fb92446053
curl -L -o X-COBOL.zip https://zenodo.org/api/records/7968845/files/X-COBOL.zip/content
# extract X-COBOL/COBOL_Files/<repo>/... to testbeds/wild/xcobol/<repo>/...
```

Wild-set note: the brief names four repositories without URLs; the GitHub matches above were confirmed by Srikrishna on 2026-12-24 (see `evaluation/wild_set.md`).

CBSA note: the repository was archived on 2026-07-01 and its later commits ("Sunset of CBSA") delete all code; `46cbda5` ("1 q2026 refresh") is the last release with source. Its COBOL is identical to the temporary restore `51c72e0`.
