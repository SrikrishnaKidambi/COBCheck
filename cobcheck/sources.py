"""
cobcheck/sources.py
────────────────────
Discovery of COBOL programs and copybook directories, shared by every arm
so they all analyse exactly the same set of files.
"""

from __future__ import annotations

import os
from pathlib import Path

COBOL_EXTENSIONS = ("*.cbl", "*.CBL", "*.cob", "*.COB")
# *.dcl: DB2 DCLGEN members (e.g. CardDemo app/*/dcl/), for EXEC SQL INCLUDE.
COPYBOOK_EXTENSIONS = ("*.cpy", "*.CPY", "*.dcl", "*.DCL")


def find_cobol_files(src_dirs: list[str]) -> list[Path]:
    """
    Every COBOL program under *src_dirs* (recursive), sorted.

    rglob is case-insensitive on Windows, so '*.cbl' and '*.CBL' return the
    same files; de-duplicate on the normalised path so each program is
    analysed once.
    """
    found: dict[str, Path] = {}
    for src_dir in src_dirs:
        for ext in COBOL_EXTENSIONS:
            for p in Path(src_dir).rglob(ext):
                found.setdefault(os.path.normcase(str(p.resolve())), p)
    return sorted(found.values(), key=lambda p: os.path.normcase(str(p)))


def expand_search_paths(copybook_dirs: list[str], src_dirs: list[str]) -> list[str]:
    """
    Copybook search path: each given directory, followed by every directory
    beneath --copybooks or --src that holds a copybook.

    The resolver only looks in the directories it is given, so a top-level
    source directory with nested copybooks (e.g. GenApp's base/src/) would
    otherwise leave every COPY unresolved.
    """
    expanded: list[str] = []
    seen: set[str] = set()

    def _add(d: Path) -> None:
        key = os.path.normcase(str(d.resolve()))
        if key not in seen:
            seen.add(key)
            expanded.append(str(d))

    for d in list(copybook_dirs) + list(src_dirs):
        dp = Path(d)
        if not dp.exists():
            continue
        _add(dp)
        for ext in COPYBOOK_EXTENSIONS:
            for cpy in sorted(dp.rglob(ext)):
                _add(cpy.parent)
    return expanded
