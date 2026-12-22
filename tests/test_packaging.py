"""The wheel ships the resolver's seed table (built offline, no isolation, into tmp_path)."""

import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_the_wheel_contains_the_seed_table(tmp_path: Path) -> None:
    pytest.importorskip("hatchling")  # installed in .venv only; the oracle venvs skip
    pytest.importorskip("build")
    subprocess.run(
        [sys.executable, "-m", "build", "--wheel", "--no-isolation", "--outdir", str(tmp_path)],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    (wheel,) = tmp_path.glob("loaderlens-*.whl")
    names = zipfile.ZipFile(wheel).namelist()
    assert "loaderlens/data/sinks.toml" in names
    assert "loaderlens/data/recommendations.toml" in names
    assert "loaderlens/data/report_template.html" in names
    assert "loaderlens/resolver.py" in names
