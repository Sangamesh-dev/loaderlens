"""No verdict-logic change: every bench corpus sample and benign model still gets the verdict
vector recorded at master e98702e (tests/golden.py)."""

import json
from pathlib import Path

import pytest
from golden import GOLDEN, section, vectors


def _check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    want = json.loads(GOLDEN.read_text(encoding="utf-8"))[section()]
    got = vectors()
    assert got.keys() == want.keys()
    assert {k for k in want if got[k] != want[k]} == set()


@pytest.mark.skipif(section() != "no-torch", reason="the torch sections run as oracles")
def test_corpus_vectors_match_the_golden(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _check(tmp_path, monkeypatch)


@pytest.mark.oracle
def test_corpus_and_benign_model_vectors_match_the_golden(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("torch")
    _check(tmp_path, monkeypatch)
