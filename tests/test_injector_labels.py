"""
Task 1.3 / 1.6: labels of the shared injector (evaluation/inject_core.py).
Every injection lists the articles it violates by construction
(`expected_articles`); each is scored separately under D1, so an unmasked log
and an unprotected persistent write both expect Art. 5(1)(f) and Art. 32.
Twins expect what their violation does minus what they cure.
"""

import importlib.util
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
_spec = importlib.util.spec_from_file_location("inject_core", ROOT / "evaluation" / "inject_core.py")
inj = importlib.util.module_from_spec(_spec)
sys.modules["inject_core"] = inj          # dataclasses need the module registered
_spec.loader.exec_module(inj)


def test_log_and_atrest_are_symmetric():
    both = {"Art. 5(1)(f)", "Art. 32"}
    for sid in ("LOG_DISPLAY", "LOG_CICS_TD", "LOG_CICS_LINK", "ATREST_TS"):
        assert set(inj.expected_articles(sid)) == both, sid


def test_violations_expect_primary_first_plus_co():
    for sid, sp in inj.CATALOG.items():
        if sp["role"] == "violation":
            exp = inj.expected_articles(sid)
            assert exp[0] == sp["primary"] and set(exp) == {sp["primary"], *sp["co"]}, sid
            assert all(a in inj.GDPR_REF for a in exp), sid


def test_twins_expect_violation_minus_cured():
    for sid, sp in inj.CATALOG.items():
        if sp["role"] == "twin":
            exp = set(inj.expected_articles(sid))
            assert not exp & set(sp["cured"]), sid
    assert inj.expected_articles("LOG_DISPLAY_MASKED") == []
    assert inj.expected_articles("ART9_DISPLAY_GUARDED") == ["Art. 5(1)(f)", "Art. 32"]


def test_injector_never_mentions_tool_rule_ids():
    for name in ("inject_core.py", "inject_systems.py"):
        text = (ROOT / "evaluation" / name).read_text(encoding="utf-8")
        assert "import cobcheck" not in text and "from cobcheck" not in text, name
    # Labels (catalogue, legal anchors, assumptions) carry GDPR articles only,
    # never tool rule IDs such as R1B / R4B. (The docstring's design rules
    # "R1-R8" are the injector's own numbering, so only label data is checked.)
    labels = json.dumps([inj.CATALOG, inj.GDPR_REF, inj.ASSUMPTIONS])
    assert not re.search(r"\bR[1-9]B?\b", labels)


def test_catalog_for_drops_link_scenario_without_a_log_program():
    from inject_systems import SYSTEMS
    assert "LOG_CICS_LINK" in inj.catalog_for(SYSTEMS["genapp"])
    assert "LOG_CICS_LINK" not in inj.catalog_for(SYSTEMS["carddemo"])
