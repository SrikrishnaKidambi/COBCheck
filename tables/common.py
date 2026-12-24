"""
tables/common.py
────────────────
Shared helpers for the Phase 5 tables. Every table reads ONLY saved outputs:
runs/<system>-eval/manifest.jsonl, runs/<system>-eval/<arm>.json and
<arm>.score.json. Missing arms are skipped (and listed), so the tables can
be regenerated before and after the LLM runs.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
sys.path.insert(0, str(ROOT))

import score as sc  # noqa: E402,F401  (re-exported for the tables)

SYSTEMS = ("genapp", "carddemo", "cbsa")
# Decision D3 order: Arm 1-4, then the extra labelled arm.
ARMS = ("llm-only", "deterministic-flow-only", "full", "hybrid", "llm-flow-only")
ARM_LABEL = {
    "llm-only": "Arm 1 llm-only",
    "deterministic-flow-only": "Arm 2 flow-only",
    "full": "Arm 3 full",
    "hybrid": "Arm 4 hybrid",
    "llm-flow-only": "extra: llm-flow-only",
}
RULE_ARMS = ("llm-only", "full", "hybrid")
FLOW_ARMS = ("deterministic-flow-only", "llm-flow-only")
D1_NOTE = ("D1: R1/R1B and R4/R4B are separate detections; R1 and R4 are scored "
           "against Art. 5(1)(f), R1B and R4B against Art. 32.")
OUT_DIR = ROOT / "tables" / "out"


def run_dir(runs: Path, system: str) -> Path:
    return runs / f"{system}-eval"


def available(runs: Path) -> list[tuple[str, str]]:
    """(system, arm) pairs with a saved arm output."""
    return [(s, a) for s in SYSTEMS for a in ARMS if (run_dir(runs, s) / f"{a}.json").exists()]


def load_json(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def fmt(x, digits: int = 2) -> str:
    return "–" if x is None else f"{x:.{digits}f}"


def ratio(num: int, den: int):
    return num / den if den else None


def md_table(header: list[str], rows: list[list]) -> str:
    out = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def write(name: str, markdown: str, data: dict, out_dir: Path = OUT_DIR) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"{name}.md").write_text(markdown.rstrip() + "\n", encoding="utf-8")
    (out_dir / f"{name}.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
