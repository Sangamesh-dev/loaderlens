"""cli.py (PLAN Task 8, B4): `loaderlens scan` end to end, through main() and the real entry point.

Exit codes, checked in this order: 3 no profile applies; 1 a SINK or UNKNOWN_CALLABLE effect;
2 an UNANALYZABLE outcome or an unreadable file; else 0."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from canaries import canary_reduce, torch_zip, write_torch_case
from test_profiles import MARKER

from loaderlens import __version__
from loaderlens.cli import main


@pytest.fixture(autouse=True)
def _in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):  # type: ignore[no-untyped-def]
    monkeypatch.chdir(tmp_path)
    yield
    assert not (tmp_path / MARKER).exists(), "a scan ran a canary"


def cli(*args: str) -> subprocess.CompletedProcess[str]:
    """The real entry point: python -m loaderlens, in a fresh process."""
    return subprocess.run(
        [sys.executable, "-m", "loaderlens", *args], capture_output=True, text=True, timeout=120
    )


def test_no_args_prints_version() -> None:
    r = cli()
    assert (r.returncode, r.stdout.strip()) == (0, __version__)


def test_stack_global_canary_exits_1(tmp_path: Path) -> None:
    path = torch_zip(tmp_path, canary_reduce(MARKER, via="STACK_GLOBAL"))
    r = cli("scan", str(path))
    assert r.returncode == 1, r.stderr
    assert "SINK" in r.stdout and "worst: CRITICAL" in r.stdout


def test_refused_container_exits_2(tmp_path: Path) -> None:
    r = cli("scan", str(write_torch_case(tmp_path / "x.pt", "duplicate_data_pkl")))
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "UNANALYZABLE" in r.stdout


def test_non_pickle_file_exits_3(tmp_path: Path) -> None:
    path = tmp_path / "notes.txt"
    path.write_bytes(b"\xff\xfe not a pickle")
    r = cli("scan", str(path))
    assert r.returncode == 3, (r.stdout, r.stderr)


def test_unreadable_file_exits_2(tmp_path: Path) -> None:
    r = cli("scan", str(tmp_path / "missing.pt"))
    assert r.returncode == 2 and "cannot read" in r.stderr


def test_ablation_is_one_generic_profile_that_still_flags_a_sink(tmp_path: Path) -> None:
    path = tmp_path / "canary.pkl"
    path.write_bytes(canary_reduce(MARKER, via="GLOBAL"))
    r = cli("scan", str(path), "--ablation", "--json")
    assert r.returncode == 1, r.stderr
    v = json.loads(r.stdout)
    assert [p["key"] for p in v["verdicts"]] == ["ABLATION"]
    assert v["verdicts"][0]["effect"] == "SINK"


def test_html_report_is_written_with_embedded_vector_and_bench(tmp_path: Path) -> None:
    path = tmp_path / "canary.pkl"
    path.write_bytes(canary_reduce(MARKER, via="GLOBAL"))
    bench = tmp_path / "bench.json"
    bench.write_text(json.dumps({"samples": [], "metrics": {}, "tools": []}), encoding="utf-8")
    out = tmp_path / "report.html"
    r = cli("scan", str(path), "--html", str(out), "--bench-json", str(bench))
    assert r.returncode == 1, r.stderr  # the canary is a sink
    html = out.read_text(encoding="utf-8")
    assert "loaderlens-data" in html and '"bench":' in html
    assert "__LOADERLENS_DATA__" not in html  # placeholder was filled


def test_ablation_keeps_the_storage_allowlist_so_a_benign_model_is_clean(tmp_path: Path) -> None:
    from canaries import clean_state_dict

    path = torch_zip(tmp_path, clean_state_dict())
    r = cli("scan", str(path), "--ablation")
    assert r.returncode == 0, (r.stdout, r.stderr)


def test_json_and_sarif_outputs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = torch_zip(tmp_path, canary_reduce(MARKER, via="GLOBAL"))
    sarif = tmp_path / "out.sarif"
    assert main(["scan", str(path), "--json", "--sarif", str(sarif)]) == 1
    assert json.loads(capsys.readouterr().out)["worst"] == "CRITICAL"
    assert json.loads(sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_profiles_option_limits_the_vector(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = torch_zip(tmp_path, canary_reduce(MARKER, via="GLOBAL"))
    assert main(["scan", str(path), "--profiles", "T1", "--json"]) == 0  # blocked: LOW only
    assert [d["row"] for d in json.loads(capsys.readouterr().out)["verdicts"]] == ["T1"]
    with pytest.raises(SystemExit) as e:
        main(["scan", str(path), "--profiles", "T99"])
    assert e.value.code == 2


def test_sarif_is_written_before_text_and_a_render_crash_is_exit_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # SARIF (the machine output CI uploads) must land even if printing the text then fails,
    # and an unexpected crash must read as error (2), never as a found sink (1).
    import loaderlens.cli as cli_mod

    path = torch_zip(tmp_path, canary_reduce(MARKER, via="GLOBAL"))
    sarif = tmp_path / "out.sarif"

    def boom(_v: object) -> str:
        raise ValueError("text render blew up")

    monkeypatch.setattr(cli_mod, "to_text", boom)
    assert main(["scan", str(path), "--sarif", str(sarif)]) == 2
    assert json.loads(sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_every_benign_model_exits_0(tmp_path: Path) -> None:
    torch = pytest.importorskip("torch")  # the torch venvs: torch.save only, nothing is loaded
    from test_benign_models import benign_objects

    for name, obj in benign_objects().items():
        path = tmp_path / f"{name}.pt"
        torch.save(obj, path)
        r = cli("scan", str(path))
        assert r.returncode == 0, (name, r.stdout, r.stderr)
