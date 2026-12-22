# Corpus sources

Raw systems are cloned here and are not committed (`testbeds/` is gitignored). To reproduce,
clone the URL and check out the commit listed.

| Folder | Repository | Commit | Commit date | Programs (.cbl) | Copybooks (.cpy) | Fetched |
|---|---|---|---|---|---|---|
| `genapp_raw` | https://github.com/cicsdev/cics-genapp | `f6f3f4b2580d31b7d8dcc31ce3e3676f4cceaaaa` | 2026-07-10 | 31 (all in `base/src`) | 13 | 2026-12-15 |
| `carddemo_raw` | https://github.com/aws-samples/aws-mainframe-modernization-carddemo | `59cc6c2fd7ebd7ef7925cad552a01a4b8b6e4d5e` | 2025-10-16 | 44 (`app/cbl` 31, `app-authorization-ims-db2-mq` 8, `app-transaction-type-db2` 3, `app-vsam-mq` 2) | 62 | 2026-12-15 |
| `sample` | hand-written 2-program fixture (committed) | – | – | 2 | 1 | – |

```
git clone https://github.com/cicsdev/cics-genapp testbeds/genapp_raw
git -C testbeds/genapp_raw checkout f6f3f4b2580d31b7d8dcc31ce3e3676f4cceaaaa
git clone https://github.com/aws-samples/aws-mainframe-modernization-carddemo testbeds/carddemo_raw
git -C testbeds/carddemo_raw checkout 59cc6c2fd7ebd7ef7925cad552a01a4b8b6e4d5e
```
