"""
CLI output handling (task 0.4): no crash without --output, stdout stays
valid JSON, output folders are created, CPG export only with --export-cpg.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ["--src", str(ROOT / "testbeds/sample"), "--copybooks", str(ROOT / "testbeds/sample")]


def run_cli(*args: str, cwd: Path) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONPATH": str(ROOT)}
    return subprocess.run(
        [sys.executable, "-m", "cobcheck.cli", *SAMPLE, *args],
        cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", timeout=300,
    )


@pytest.mark.parametrize("arm, key", [("full", "violations"), ("deterministic-flow-only", "flows")])
def test_no_output_prints_valid_json_and_no_cpg(tmp_path, arm, key):
    r = run_cli("--arm", arm, cwd=tmp_path)
    assert r.returncode == 0, r.stderr[-2000:]
    report = json.loads(r.stdout)          # summary table must not pollute stdout
    assert report[key]
    assert not (tmp_path / "cpg").exists()


def test_output_in_new_nested_folder_without_cpg(tmp_path):
    out = tmp_path / "a" / "b" / "full.json"
    r = run_cli("--arm", "full", "--output", str(out), cwd=tmp_path)
    assert r.returncode == 0, r.stderr[-2000:]
    assert json.loads(out.read_text(encoding="utf-8"))["violations"]
    assert sorted(p.name for p in out.parent.iterdir()) == ["full.json"]


def test_export_cpg_default_and_explicit_dir(tmp_path):
    out = tmp_path / "c" / "flow.json"
    r = run_cli("--arm", "deterministic-flow-only", "--output", str(out), "--export-cpg", cwd=tmp_path)
    assert r.returncode == 0, r.stderr[-2000:]
    assert (out.parent / "cpg" / "cpg.json").is_file()

    mine = tmp_path / "mycpg"
    r = run_cli("--arm", "full", "--output", str(tmp_path / "d.json"), "--export-cpg", str(mine), cwd=tmp_path)
    assert r.returncode == 0, r.stderr[-2000:]
    assert {p.name for p in mine.iterdir()} == {"cpg.json", "cpg.html"}
