"""
Phase 5 tables on the committed held-out (seed 2) outputs: the numbers must
equal the Status log of 1.7 / 2.1, and the tables must not need LLM outputs.
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tables"))

import attribution  # noqa: E402
import locality     # noqa: E402
import tolerance    # noqa: E402

RUNS = ROOT / "runs"
pytestmark = pytest.mark.skipif(not (RUNS / "genapp-eval" / "full.score.json").exists(),
                                reason="saved held-out outputs not present")


def _row(rows, system, arm):
    return next(r for r in rows if r["system"] == system and r["arm"] == arm)


def test_locality_matches_status_log():
    rows = locality.build(RUNS)["rows"]
    g = _row(rows, "genapp", "deterministic-flow-only")
    assert (g["cross_program"]["tp"], g["cross_program"]["n"]) == (3, 6)      # 1.7: cross 3/6
    assert (g["intra_program"]["tp"], g["intra_program"]["n"]) == (34, 38)    # intra 34/38
    c = _row(rows, "cbsa", "deterministic-flow-only")
    assert (c["cross_program"]["tp"], c["intra_program"]["tp"]) == (4, 38)    # 2.1: cross 4/8, intra 38/44
    allfull = _row(rows, "all", "full")
    assert allfull["cross_program"]["n"] + allfull["intra_program"]["n"] == 91 + 96 + 104


def test_attribution_counts_only_detected_injections():
    data = attribution.build(RUNS, tol=5)
    full = _row(data["rows"], "genapp", "full")
    assert full["own"]["tp"] == 86 and full["own"]["slots"] == 86             # 1.7: full TP 86
    assert full["arm2"]["injections"] <= full["own"]["injections"]
    assert not any(m.endswith("/hybrid") for m in data["missing"])        # 3.2: hybrid run on all systems


def test_tolerance_rescoring_reproduces_saved_scores_at_5():
    data = tolerance.build(RUNS, [3, 5, 10])
    g = _row(data["rows"], "genapp", "full")
    assert g["5"]["recall"] == pytest.approx(86 / 91)
    assert set(data["conclusions"]) >= {"genapp", "carddemo", "cbsa", "all"}
