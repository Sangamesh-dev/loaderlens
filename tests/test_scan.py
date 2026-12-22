"""scan.py (PLAN Task 6): path -> container inventory -> profile fan-out -> VerdictVector."""

from pathlib import Path

import pytest
from canaries import canary_reduce, clean_state_dict, torch_zip, write_torch_case
from test_profiles import MARKER, P1, T1, T2, T8, T8W

from loaderlens import scan
from loaderlens.scan import scan_path
from loaderlens.verdict import Effect, Outcome, Severity

TORCH = (T1, T2, T8W, T8)
NONE, SAFE, SINK = Effect.NONE, Effect.SAFE_ONLY, Effect.SINK
DONE, BLOCKED, UNAN = Outcome.COMPLETES, Outcome.BLOCKED_BY_LOADER, Outcome.UNANALYZABLE


@pytest.fixture(autouse=True)
def _in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):  # type: ignore[no-untyped-def]
    monkeypatch.chdir(tmp_path)
    yield
    assert not (tmp_path / MARKER).exists(), "a scan ran a canary"


def pairs(v):  # type: ignore[no-untyped-def]
    return {p.key: (p.effect, p.outcome) for p in v.verdicts}


def test_stack_global_canary_vector(tmp_path: Path) -> None:
    v = scan_path(torch_zip(tmp_path, canary_reduce(MARKER, via="STACK_GLOBAL")))
    got = pairs(v)
    p1 = got.pop(P1, None)
    assert got == {T1: (NONE, BLOCKED), T2: (SINK, DONE), T8: (SINK, DONE), T8W: (NONE, BLOCKED)}
    # pickle.load on zip bytes: PERSID raises with no persistent_load; when the PK line has no
    # newline the opcode never completes and P1 is not applicable. Nothing runs either way.
    assert p1 == (NONE, BLOCKED) if p1 else v.not_applicable == (P1,)
    assert v.worst() is Severity.CRITICAL


def test_findings_name_the_sink_its_member_and_offset(tmp_path: Path) -> None:
    data = canary_reduce(MARKER, via="GLOBAL")
    v = scan_path(torch_zip(tmp_path, data))
    (t2,) = [p for p in v.verdicts if p.key == T2]
    (f,) = t2.findings
    assert (f.module, f.name, f.cls, f.member) == (
        "builtins",
        "open",
        "direct_sink",
        "archive/data.pkl",
    )
    assert data[f.pos : f.pos + 1] == b"R"  # the REDUCE that calls it
    assert [p.findings for p in v.verdicts if p.key == T1] == [()]  # blocked: nothing ran


def test_clean_zip_clean_everywhere(tmp_path: Path) -> None:
    v = scan_path(torch_zip(tmp_path, clean_state_dict()))
    for key in TORCH:
        assert pairs(v)[key][0] in (NONE, SAFE) and pairs(v)[key][1] is DONE, key


def test_refused_container_is_unanalyzable_for_torch(tmp_path: Path) -> None:
    v = scan_path(write_torch_case(tmp_path / "x.pt", "duplicate_data_pkl"))
    for key in TORCH:
        assert pairs(v)[key] == (NONE, UNAN), key
    assert any("ContainerError" in n for p in v.verdicts if p.key == T1 for n in p.notes)


def test_raw_pickle_is_unanalyzable_for_the_torch_legacy_path(tmp_path: Path) -> None:
    # real torch.load reads a non-zip pickle via its legacy path (T3/T4/T5), not modelled yet:
    # honest UNANALYZABLE, never a silent not_applicable that reads as clean. P1 still models it.
    path = tmp_path / "x.pkl"
    path.write_bytes(canary_reduce(MARKER, via="GLOBAL"))
    v = scan_path(path)
    assert pairs(v)[P1] == (SINK, DONE)
    for key in TORCH:
        assert pairs(v)[key] == (NONE, UNAN), key
    assert v.not_applicable == ()
    assert any("legacy" in n for p in v.verdicts if p.key == T1 for n in p.notes)


def test_torch_tar_is_unanalyzable_not_clean(tmp_path: Path) -> None:
    import io
    import tarfile

    path = tmp_path / "legacy.pt"  # a tar torch.load reads via its legacy path (row T4)
    with tarfile.open(path, "w") as t:
        data = canary_reduce(MARKER, via="GLOBAL")
        info = tarfile.TarInfo("pickle")
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    v = scan_path(path)
    for key in TORCH:
        assert pairs(v)[key] == (NONE, UNAN), key
    assert v.worst() is Severity.MEDIUM  # never CLEAN / exit 3 on a file torch executes


def test_ablation_on_a_torch_tar_is_unanalyzable_not_clean(tmp_path: Path) -> None:
    import io
    import tarfile

    path = tmp_path / "legacy.pt"  # tar torch.load reads it; ablation must not report it clean
    with tarfile.open(path, "w") as t:
        data = canary_reduce(MARKER, via="GLOBAL")
        info = tarfile.TarInfo("pickle")
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    v = scan_path(path, ablation=True)
    assert v.verdicts and all(p.outcome is UNAN for p in v.verdicts)  # not an empty/clean vector
    assert v.worst() is not Severity.CLEAN


def test_no_profile_applies_to_a_file_with_no_pickle_opcode(tmp_path: Path) -> None:
    path = tmp_path / "x.bin"
    path.write_bytes(b"\xff\xfe not a pickle")  # pickle.load raises at byte 0: nothing runs
    v = scan_path(path)
    assert v.verdicts == () and set(v.not_applicable) == {*TORCH, P1} and v.worst() is None


def test_raw_file_over_the_cap_is_unanalyzable(tmp_path: Path) -> None:
    path = tmp_path / "x.pkl"
    path.write_bytes(canary_reduce(MARKER, via="GLOBAL"))
    v = scan_path(path, max_raw_bytes=8)
    assert all(p.outcome is UNAN for p in v.verdicts) and v.not_applicable == ()
    assert any("cap" in n for p in v.verdicts if p.key == P1 for n in p.notes)


@pytest.mark.parametrize("suffix", [".gz", ".PKL.XZ", ".zip", ".tar.bz2", ".zst"])
def test_compression_pandas_infers_is_unanalyzable(tmp_path: Path, suffix: str) -> None:
    path = tmp_path / f"x{suffix}"
    path.write_bytes(b"\x1f\x8b compressed?")
    v = scan_path(path)
    assert pairs(v)[P1] == (NONE, UNAN)
    assert "compression" in [p for p in v.verdicts if p.key == P1][0].notes[0]


def test_selected_profiles_only(tmp_path: Path) -> None:
    path = torch_zip(tmp_path, canary_reduce(MARKER, via="GLOBAL"))
    v = scan_path(path, keys=["T1", P1])  # a row id or a full key
    assert {*pairs(v), *v.not_applicable} == {T1, P1}
    assert set(pairs(scan_path(path, keys=["T8"]))) == {T8, T8W}
    with pytest.raises(ValueError, match="T99"):
        scan_path(path, keys=["T99"])


def test_each_stream_is_decoded_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[bytes] = []
    real = scan.decode

    def counting(data: bytes, **kw):  # type: ignore[no-untyped-def]
        seen.append(data)
        return real(data, **kw)

    monkeypatch.setattr(scan, "decode", counting)
    scan_path(torch_zip(tmp_path, clean_state_dict()))
    assert len(seen) == len(set(seen)) == 2  # data.pkl for the four torch profiles; the file for P1


def test_unreadable_file_raises(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        scan_path(tmp_path / "missing.pt")
