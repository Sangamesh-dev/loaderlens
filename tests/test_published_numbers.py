"""Every place that quotes the benchmark must quote bench/results.json as it is now."""

import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "bench"))
RESULTS: dict[str, Any] = json.loads((ROOT / "bench/results.json").read_text(encoding="utf-8"))
OURS = RESULTS["metrics"]["loaderlens"]
MAL, BEN = OURS["malicious_total"], OURS["benign_total"]
CHART = [  # the chart's description, one phrase per bar
    f"{m[k]}/{n} {what}"
    for t, m in RESULTS["metrics"].items()
    if t not in ("loaderlens-ablation", "fickling-cli")
    for k, n, what in [
        ("detected_n", MAL, "malicious samples detected"),
        ("fp_n", BEN, "benign files flagged"),
    ]
]
ZEROS = f"{OURS['missed_malicious']} misses, {OURS['fp_n']} false positives"


@pytest.mark.parametrize(
    ("path", "quotes"),
    [
        ("README.md", [ZEROS, f"{MAL + BEN}-sample", f"{MAL} malicious, {BEN} benign"]),
        ("ui/src/LiveApp.tsx", [ZEROS, f"{MAL + BEN}-sample benchmark"]),
        ("ui/src/invocation.ts", [ZEROS, f"{MAL} malicious, {BEN} benign"]),
        ("bench/RESULTS.md", [f"{MAL} malicious, {BEN} benign models"]),
        ("docs/assets/benchmark-light.svg", CHART),
        ("docs/assets/benchmark-dark.svg", CHART),
    ],
)
def test_quotes_match_the_results(path: str, quotes: list[str]) -> None:
    text = " ".join((ROOT / path).read_text(encoding="utf-8").split())
    assert [q for q in quotes if q not in text] == []


def test_the_only_tool_with_three_zeros() -> None:
    def zeros(m: dict[str, Any]) -> bool:
        return m["missed_malicious"] == m["fp_n"] == m["error_n"] == 0

    assert [t for t, m in RESULTS["metrics"].items() if zeros(m)] == ["loaderlens"]


def test_the_published_corpus_is_the_benchmarked_one(tmp_path: Path) -> None:
    from corpus import generate  # noqa: PLC0415

    made = {s.name for s in generate(tmp_path / "c", tmp_path / "m")}
    listed = {s["name"] for s in RESULTS["samples"]}
    assert made <= listed  # without torch, the benign models are not generated
    assert all(n.startswith("benign_") for n in listed - made)
