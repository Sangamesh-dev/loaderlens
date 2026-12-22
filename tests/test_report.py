"""report.py (PLAN Task 8): text, JSON and SARIF 2.1.0 renderings of a VerdictVector."""

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from canaries import canary_reduce, torch_zip, write_torch_case
from test_profiles import MARKER, T1, T2

from loaderlens.report import to_html, to_json, to_sarif, to_text
from loaderlens.scan import scan_path
from loaderlens.verdict import VerdictVector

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


# --- the size cap ---------------------------------------------------------------------------------

LOOKUP = b"cfoo\nb\n0"  # a benign global nobody calls: one finding each


@pytest.fixture(scope="module")
def many(tmp_path_factory: pytest.TempPathFactory) -> VerdictVector:
    """200,000 lookups, then a sink that only the last of them would show."""
    path = tmp_path_factory.mktemp("many") / "many.pkl"
    path.write_bytes(b"\x80\x02" + LOOKUP * 200_000 + b"cos\nsystem\n)R.")
    return scan_path(path, keys=["P1"])


def _html_vector(html: str) -> dict[str, Any]:
    block = html.split('id="loaderlens-data"', 1)[1].split(">", 1)[1].split("</script>", 1)[0]
    return json.loads(block)["vector"]  # type: ignore[no-any-return]


def test_reports_of_a_file_with_200_000_lookups_are_small_with_true_counts(
    many: VerdictVector,
) -> None:
    (p,) = many.verdicts
    total = len(p.findings)
    assert total > 200_000
    sarif = to_sarif(many)
    html = to_html(many, sarif=sarif)
    assert max(map(len, (to_json(many), sarif, html))) < 20 * 10**6
    for doc in (json.loads(to_json(many)), _html_vector(html)):
        (d,) = doc["verdicts"]
        assert d["finding_count"] == total and len(d["findings"]) == 1000
        assert d["more"] == f"{total - 1000:,} more findings not shown"
        assert (d["effect"], d["outcome"]) == (p.effect.value, p.outcome.value)
        assert doc["worst"] == "CRITICAL"


def test_sinks_are_listed_first_when_the_list_is_cut(many: VerdictVector) -> None:
    (d,) = json.loads(to_json(many))["verdicts"]
    sinks = sum(f.cls == "direct_sink" for f in many.verdicts[0].findings)
    assert sinks >= 1
    classes = [f["cls"] for f in d["findings"]]
    assert classes == ["direct_sink"] * sinks + ["unknown"] * (1000 - sinks)
    results = json.loads(to_sarif(many))["runs"][0]["results"]
    assert [r["ruleId"] for r in results] == classes


def test_sarif_says_how_many_findings_it_leaves_out(many: VerdictVector, canary: Path) -> None:
    doc = json.loads(to_sarif(many))
    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.validate(doc, json.loads(SCHEMA.read_text(encoding="utf-8")))
    ((note,),) = [i["toolExecutionNotifications"] for i in doc["runs"][0]["invocations"]]
    total = len(many.verdicts[0].findings)
    assert note["message"]["text"].endswith(f"{total - 1000:,} more findings not shown")
    assert note["properties"]["finding_count"] == total
    assert "invocations" not in json.loads(to_sarif(scan_path(canary)))["runs"][0]


def test_a_list_that_fits_is_complete_and_in_load_order(canary: Path) -> None:
    v = scan_path(canary)
    f = next(p for p in v.verdicts if p.findings).findings[0]
    some = tuple(replace(f, cls=c, pos=i) for i, c in enumerate(["unknown", "direct_sink"] * 500))
    v = replace(v, verdicts=tuple(replace(p, findings=some) for p in v.verdicts))
    for d in json.loads(to_json(v))["verdicts"]:
        assert [x["pos"] for x in d["findings"]] == list(range(1000))
        assert d["finding_count"] == 1000 and d["more"] is None


@pytest.mark.parametrize("field", ["module", "name", "member"])
def test_reports_stay_small_when_every_name_is_long(canary: Path, field: str) -> None:
    v = scan_path(canary)
    f = next(p for p in v.verdicts if p.findings).findings[0]
    long = {field: "\x01" * (60_000 if field == "member" else 1000)}
    some = tuple(replace(f, cls="unknown", pos=i, **long) for i in range(5000))  # type: ignore[arg-type]
    v = replace(v, verdicts=tuple(replace(p, findings=some) for p in v.verdicts))
    sarif = to_sarif(v)
    assert max(map(len, (to_json(v), sarif, to_html(v, sarif=sarif)))) < 20 * 10**6
    for d in json.loads(to_json(v))["verdicts"]:
        shown = len(d["findings"])
        assert d["finding_count"] == 5000 and shown >= 1
        assert d["more"] == f"{5000 - shown:,} more findings not shown"
