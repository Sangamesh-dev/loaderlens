import os
import zipfile
from pathlib import Path
from typing import Any

import pytest
from canaries import (
    TORCH_ZIP_CASES,
    _records,
    case_members,
    clean_state_dict,
    literal_zip,
    torch_zip,
    write_torch_case,
)

from loaderlens.containers import ContainerError, NotTorchZip, is_torch_zip, open_torch_zip


def test_is_torch_zip_uses_first_four_bytes() -> None:  # matrix: T1 _is_zipfile
    assert is_torch_zip(b"PK\x03\x04rest")
    assert not is_torch_zip(b"xxPK\x03\x04")
    assert not is_torch_zip(b"PK\x05\x06")  # empty zip: numpy accepts it, torch does not


def test_open_torch_zip_finds_data_pkl(tmp_path: Path) -> None:
    tz = open_torch_zip(torch_zip(tmp_path, clean_state_dict()))
    assert tz.stream.member == "archive/data.pkl"
    assert tz.stream.data == clean_state_dict()
    assert not tz.is_torchscript


def test_open_torch_zip_any_single_prefix(tmp_path: Path) -> None:
    tz = open_torch_zip(torch_zip(tmp_path, clean_state_dict(), prefix="model"))
    assert tz.stream.member == "model/data.pkl"


def test_constants_pkl_marks_torchscript(tmp_path: Path) -> None:  # matrix: T2/T8
    p = torch_zip(tmp_path, clean_state_dict(), extra={"archive/constants.pkl": b""})
    assert open_torch_zip(p).is_torchscript


def test_record_outside_prefix_is_refused(tmp_path: Path) -> None:  # matrix: T1 observed
    p = torch_zip(tmp_path, clean_state_dict(), extra={"other/data.pkl": b"."})
    with pytest.raises(ContainerError, match="outside"):
        open_torch_zip(p)


def test_not_a_torch_zip_is_not_applicable(tmp_path: Path) -> None:
    p = tmp_path / "x.pt"
    p.write_bytes(clean_state_dict())
    with pytest.raises(NotTorchZip):
        open_torch_zip(p)


def test_not_applicable_is_not_a_container_error() -> None:
    # Separate outcomes: NotTorchZip -> profile not applicable; ContainerError -> UNANALYZABLE.
    assert not issubclass(NotTorchZip, ContainerError)
    assert not issubclass(ContainerError, NotTorchZip)


def test_zip_without_data_pkl_raises(tmp_path: Path) -> None:
    p = tmp_path / "x.pt"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("archive/version", "3\n")
    with pytest.raises(ContainerError, match="data.pkl"):
        open_torch_zip(p)


def _corrupt(p: Path, how: str) -> None:
    """Patch a stored/deflated archive/data.pkl in place (hostile-file shapes)."""
    raw = bytearray(p.read_bytes())
    with zipfile.ZipFile(p) as z:
        info = z.getinfo("archive/data.pkl")
    if how == "encrypted":  # set flag bit 0 in the central directory entry
        cd = raw.index(b"PK\x01\x02")  # data.pkl is the first entry
        raw[cd + 8] |= 0x01
    else:  # overwrite the deflate stream
        start = info.header_offset + 30 + len(info.filename)
        raw[start : start + 4] = b"\xff\xff\xff\xff"
    p.write_bytes(bytes(raw))


@pytest.mark.parametrize("how", ["encrypted", "bad_deflate"])
def test_corrupt_member_raises_container_error(tmp_path: Path, how: str) -> None:
    p = tmp_path / "x.pt"
    with zipfile.ZipFile(p, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("archive/data.pkl", clean_state_dict() * 50)
        z.writestr("archive/version", "3\n")
    _corrupt(p, how)
    with pytest.raises(ContainerError, match="unreadable"):
        open_torch_zip(p)


def test_oversized_data_pkl_is_refused(tmp_path: Path) -> None:
    p = torch_zip(tmp_path, clean_state_dict())
    with pytest.raises(ContainerError, match="too large"):
        open_torch_zip(p, max_member_bytes=10)


def test_case_variant_data_pkl_is_ambiguous(tmp_path: Path) -> None:
    p = torch_zip(tmp_path, clean_state_dict(), extra={"archive/Data.pkl": b"."})
    with pytest.raises(ContainerError, match="ambiguous"):
        open_torch_zip(p)


@pytest.mark.oracle
def test_real_torch_save_layout_is_found(tmp_path: Path) -> None:
    # Oracle: real torch writes the file; LoaderLens only reads it.
    torch = pytest.importorskip("torch")
    p = tmp_path / "real.pt"
    torch.save({"w": torch.zeros(2)}, p)
    tz = open_torch_zip(p)
    assert tz.stream.member is not None and tz.stream.member.endswith("/data.pkl")
    assert not tz.is_torchscript


def test_a_central_directory_not_where_the_end_record_says_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = torch_zip(tmp_path, clean_state_dict())
    real, calls = zipfile._EndRecData, []  # type: ignore[attr-defined]

    def shifted_for_us(f: object) -> list[object]:
        calls.append(f)
        end = real(f)
        if len(calls) > 1:  # the first call is zipfile's own
            end[zipfile._ECD_OFFSET] += 4  # type: ignore[attr-defined]
        return end

    monkeypatch.setattr(zipfile, "_EndRecData", shifted_for_us)
    with pytest.raises(ContainerError, match="end record"):
        open_torch_zip(p)


# --- match real torch.load (observations: tests/test_containers_oracle.py) ---

# Cases where torch unpickles one of several <prefix>/data.pkl records chosen by the zip's
# layout (miniz case-insensitive binary search): not reproducible, so we refuse to guess.
AMBIGUOUS = frozenset(
    {
        "case_variant_after",
        "case_variant_before",
        "case_variant_midpoint_high",
        "duplicate_data_pkl",
        "duplicate_midpoint_low",
        "duplicate_midpoint_high",
    }
)

EXPECTED_OURS: dict[str, str] = {
    "baseline": "loads #0 archive/data.pkl",
    "two_prefixes": "ContainerError",
    **{case: "ContainerError" for case in AMBIGUOUS},
    "only_upper_data_pkl": "loads #0 archive/DATA.PKL",
    "extra_data_pkl_after": "ContainerError",
    "extra_data_pkl_before": "ContainerError",
    "backslash_names": "ContainerError",
    "backslash_and_slash": "ContainerError",
    "nul_in_name": "ContainerError",
    "constants_in_prefix": "torchscript",
    "constants_case_variant": "loads #0 archive/data.pkl",
    "constants_nul_suffix": "torchscript",  # torch's record list cuts names at NUL
    "constants_outside_prefix": "ContainerError",
    "dot_data_version_only": "loads #0 archive/data.pkl",
    "upper_version_only": "loads #0 archive/data.pkl",
    "dot_upper_data_version_only": "loads #0 archive/data.pkl",
    "root_data_pkl": "ContainerError",
    "root_data_pkl_then_archive": "ContainerError",
    "root_header_name_differs": "ContainerError",
    "pk_magic_garbage": "ContainerError",
    "pk_junk_then_zip": "ContainerError",
    "legacy_pickle_then_zip": "NotTorchZip",
}


def ours(path: Path, case: str) -> str:
    """open_torch_zip's answer in the oracle's vocabulary (the record is identified by bytes)."""
    try:
        tz = open_torch_zip(path)
    except NotTorchZip:
        return "NotTorchZip"
    except ContainerError:
        return "ContainerError"
    if tz.is_torchscript:
        return "torchscript"
    hits = [(i, n) for i, (n, d) in enumerate(case_members(case)) if d == tz.stream.data]
    assert len(hits) == 1, hits  # labels make every record's bytes unique
    i, name = hits[0]
    assert name == tz.stream.member  # the member name is the stored name, not a rewritten one
    return f"loads #{i} {name}"


@pytest.mark.parametrize("case", sorted(TORCH_ZIP_CASES))
def test_open_torch_zip_matches_observed_torch(tmp_path: Path, case: str) -> None:
    assert ours(write_torch_case(tmp_path / "model.pt", case), case) == EXPECTED_OURS[case]


class _OS:
    """os stand-in for zipfile: only the path separators differ (simulates the other OS)."""

    def __init__(self, sep: str, altsep: str | None) -> None:
        self.sep, self.altsep = sep, altsep

    def __getattr__(self, name: str) -> Any:
        return getattr(os, name)


@pytest.mark.parametrize(("sep", "altsep"), [("\\", "/"), ("/", None)], ids=["windows", "linux"])
def test_backslash_names_same_on_windows_and_linux(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sep: str, altsep: str | None
) -> None:
    # zipfile rewrites "\\" to "/" in ZipInfo.filename only where os.sep is "\\"; torch's reader
    # sees the stored name, so a record stored as archive\\data.pkl must be refused everywhere.
    monkeypatch.setattr(zipfile, "os", _OS(sep, altsep))
    p = literal_zip(tmp_path / "m.pt", [("archive\\data.pkl", b"N."), ("archive\\version", b"3\n")])
    with zipfile.ZipFile(p) as z:
        rewritten = z.infolist()[0].filename
    assert rewritten == ("archive/data.pkl" if sep == "\\" else "archive\\data.pkl")
    with pytest.raises(ContainerError, match="subdirectory"):
        open_torch_zip(p)


def test_non_utf8_name_with_utf8_flag_is_a_container_error(tmp_path: Path) -> None:
    # zipfile decodes flagged names as UTF-8 and raises UnicodeDecodeError; torch never decodes them
    p = literal_zip(
        tmp_path / "m.pt",
        [*_records("archive/data.pkl", "archive/version"), ("archive/\u00e9xtra", b"")],
    )
    p.write_bytes(p.read_bytes().replace("\u00e9".encode(), b"\xff\xfe"))
    with pytest.raises(ContainerError, match="unreadable"):
        open_torch_zip(p)
