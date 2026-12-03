"""Tests for the Agent Skill (lite) bundled in ``skill/sast-rules-mini``."""

from __future__ import annotations

import filecmp
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skill" / "sast-rules-mini"
BUNDLED = SKILL / "scripts" / "sast_rules_mini"
SOURCE = ROOT / "src" / "sast_rules_mini"


def test_bundled_scanner_matches_the_package() -> None:
    for bundled in sorted(BUNDLED.glob("*.py")):
        assert filecmp.cmp(bundled, SOURCE / bundled.name, shallow=False), bundled.name


def test_skill_script_reports_a_finding(tmp_path: Path) -> None:
    sample = tmp_path / "sample.py"
    sample.write_text("import subprocess as sp\nsp.run(cmd, shell=True)\n", encoding="utf-8")
    done = subprocess.run(
        [sys.executable, str(SKILL / "scripts" / "sast_scan.py"), str(sample)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 1
    assert "PY002" in done.stdout


def test_skill_script_clean_file(tmp_path: Path) -> None:
    sample = tmp_path / "clean.py"
    sample.write_text("print('hello')\n", encoding="utf-8")
    done = subprocess.run(
        [sys.executable, str(SKILL / "scripts" / "sast_scan.py"), str(sample)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0
    assert "No findings" in done.stdout


def test_skill_frontmatter_name_matches_folder() -> None:
    text = (SKILL / "SKILL.md").read_text(encoding="utf-8")
    assert text.startswith("---\nname: sast-rules-mini\n")
