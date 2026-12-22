"""report.py (PLAN Task 8): text, JSON and SARIF 2.1.0 renderings of a VerdictVector."""

import hashlib
import json
from pathlib import Path

import pytest
from canaries import canary_reduce, torch_zip, write_torch_case
from test_profiles import MARKER, T1, T2

from loaderlens.report import to_json, to_sarif, to_text
from loaderlens.scan import scan_path

# https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
# downloaded once (tests/data/SOURCE.md); never fetched by a test
SCHEMA = Path(__file__).parent / "data" / "sarif-schema-2.1.0.json"
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"


@pytest.fixture
def canary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    return torch_zip(tmp_path, canary_reduce(MARKER, via="GLOBAL"))


def test_text_has_a_row_per_profile_then_not_applicable_then_worst(canary: Path) -> None:
    lines = to_text(scan_path(canary)).splitlines()
    t2 = next(line for line in lines if line.startswith(T2))
    assert (
        "SINK" in t2 and "COMPLETES" in t2 and "builtins.open" in t2 and "archive/data.pkl@" in t2
    )
    t1 = next(line for line in lines if line.startswith(T1))
    assert "BLOCKED_BY_LOADER" in t1 and "builtins.open" not in t1
    assert lines[-1].startswith("worst: CRITICAL")


def test_json_is_the_full_vector(canary: Path) -> None:
    v = scan_path(canary)
    doc = json.loads(to_json(v))
    assert doc["path"] == v.path and doc["worst"] == "CRITICAL"
    assert doc["not_applicable"] == list(v.not_applicable)
    (t2,) = [d for d in doc["verdicts"] if d["key"] == T2]
    assert (t2["effect"], t2["outcome"], t2["severity"]) == ("SINK", "COMPLETES", "CRITICAL")
    (f,) = t2["findings"]
    assert (f["module"], f["name"], f["cls"], f["member"]) == (
        "builtins",
        "open",
        "direct_sink",
        "archive/data.pkl",
    )
    assert isinstance(f["pos"], int)


def test_sarif_one_result_per_profile_and_finding(canary: Path) -> None:
    v = scan_path(canary)
    doc = json.loads(to_sarif(v))
    assert doc["version"] == "2.1.0"
    results = doc["runs"][0]["results"]
    want = [(p.key, f) for p in v.verdicts for f in p.findings]
    assert len(results) == len(want) >= 2  # T2 and T8 default reach builtins.open
    for r, (key, f) in zip(results, want, strict=True):
        assert r["ruleId"] == f.cls and r["level"] == "error"
        assert r["properties"]["profile"] == key
        loc = r["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == f.member and loc["region"]["byteOffset"] == f.pos
        assert doc["runs"][0]["artifacts"][loc["artifactLocation"]["index"]]["parentIndex"] == 0


def test_sarif_reports_unanalyzable_profiles_that_have_no_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A profile the CLI exits 2 on must still produce a SARIF alert, or code-scanning shows clean.
    monkeypatch.chdir(tmp_path)
    v = scan_path(write_torch_case(tmp_path / "x.pt", "refused_layout"))
    results = json.loads(to_sarif(v))["runs"][0]["results"]
    un = [r for r in results if r["ruleId"] == "unanalyzable"]
    assert un and all(r["level"] == "warning" for r in un)
    assert any("ContainerError" in r["message"]["text"] for r in un)


def test_sarif_validates_against_the_official_schema(canary: Path) -> None:
    jsonschema = pytest.importorskip("jsonschema")  # in .venv only (approved dependency)
    raw = SCHEMA.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SCHEMA_SHA256
    schema = json.loads(raw)
    jsonschema.Draft4Validator(schema).validate(json.loads(to_sarif(scan_path(canary))))
