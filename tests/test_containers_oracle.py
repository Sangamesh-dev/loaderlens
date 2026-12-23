"""Oracle: which record real torch.load unpickles from crafted torch-style zips (LOADER_MATRIX
T1/T2/T8). Every file is built by tests/canaries.py in tmp_path; each data.pkl-like record is a
benign {"rec": label} dict, so the loaded value names the record. Nothing external is loaded.
Run inside .venv-oracle-215 (torch 2.15.0) and .venv-oracle-251 (torch 2.5.1).
"""

import warnings
from pathlib import Path

import pytest
from canaries import TORCH_ZIP_CASES, write_torch_case
from test_containers import AMBIGUOUS, EXPECTED_OURS, ours

pytestmark = pytest.mark.oracle

MODES = (True, False, None)  # weights_only=...; None = the version's default

# torch error message fragment -> short reason; an unknown message is kept raw so drift shows.
_REASONS = (
    ("file in archive is not in a subdirectory", "record outside the first record's prefix"),
    ("with TorchScript archives", "weights_only refuses TorchScript"),
    ("Unexpected end of pickler archive", "torch.jit.load path (TorchScript)"),
    ("failed locating file constants.pkl", "TorchScript path, constants.pkl not found"),
    ('hasRecord("version")', "no version record"),
    ("failed finding central directory", "no zip central directory"),
    ("invalid header or archive is corrupted", "zip header rejected"),
    ("Invalid magic number", "legacy (non-zip) path: invalid magic number"),
    ("failed locating file data.pkl", "data.pkl not found"),
)

# Observed 2026-12-21. A plain str holds for torch 2.15.0 and 2.5.1 and every weights_only mode.
NOT_IN_PREFIX = "raises: record outside the first record's prefix"
OBSERVED: dict[str, str | dict[str, str]] = {
    "baseline": "loads #0 archive/data.pkl",
    "two_prefixes": NOT_IN_PREFIX,
    "case_variant_after": "loads #0 archive/data.pkl",
    "case_variant_before": "loads #0 archive/Data.pkl",
    "case_variant_midpoint_high": "loads #2 archive/data.pkl",
    "only_upper_data_pkl": "loads #0 archive/DATA.PKL",
    "extra_data_pkl_after": NOT_IN_PREFIX,
    "extra_data_pkl_before": "raises: no version record",
    "duplicate_data_pkl": "loads #0 archive/data.pkl",
    "duplicate_midpoint_low": "loads #1 archive/data.pkl",  # the SECOND duplicate
    "duplicate_midpoint_high": "loads #2 archive/data.pkl",
    "backslash_names": NOT_IN_PREFIX,
    "backslash_and_slash": NOT_IN_PREFIX,
    "nul_in_name": "raises: data.pkl not found",
    "constants_in_prefix": {
        "2.15/True": "raises: weights_only refuses TorchScript",
        "2.15/None": "raises: weights_only refuses TorchScript",
        "2.15/False": "raises: torch.jit.load path (TorchScript)",
        "2.5.1/True": "raises: torch.jit.load path (TorchScript)",  # 2.5.1 does not refuse
        "2.5.1/None": "raises: torch.jit.load path (TorchScript)",
        "2.5.1/False": "raises: torch.jit.load path (TorchScript)",
    },
    "constants_case_variant": "loads #0 archive/data.pkl",  # TorchScript check is case-sensitive
    "constants_nul_suffix": {  # the record list cuts at NUL; the jit lookup uses the full name
        "2.15/True": "raises: weights_only refuses TorchScript",
        "2.15/None": "raises: weights_only refuses TorchScript",
        "2.15/False": "raises: TorchScript path, constants.pkl not found",
        "2.5.1/True": "raises: TorchScript path, constants.pkl not found",
        "2.5.1/None": "raises: TorchScript path, constants.pkl not found",
        "2.5.1/False": "raises: TorchScript path, constants.pkl not found",
    },
    "constants_outside_prefix": NOT_IN_PREFIX,
    "dot_data_version_only": "loads #0 archive/data.pkl",
    "upper_version_only": "loads #0 archive/data.pkl",
    "dot_upper_data_version_only": "loads #0 archive/data.pkl",
    "root_data_pkl": NOT_IN_PREFIX,
    "root_data_pkl_then_archive": NOT_IN_PREFIX,
    "root_header_name_differs": NOT_IN_PREFIX,
    "pk_magic_garbage": "raises: no zip central directory",
    "pk_junk_then_zip": "raises: zip header rejected",
    "legacy_pickle_then_zip": "raises: legacy (non-zip) path: invalid magic number",
}


def _observe(path: Path, mode: bool | None) -> str:
    torch = pytest.importorskip("torch")
    kwargs = {} if mode is None else {"weights_only": mode}
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            obj = torch.load(path, **kwargs)
    except Exception as e:  # recorded and asserted on, not swallowed
        msg = str(e)
        reason = next((r for frag, r in _REASONS if frag in msg), None)
        return f"raises: {reason}" if reason else f"raises {type(e).__name__}: {msg[:90]}"
    return f"loads {obj['rec']}" if isinstance(obj, dict) else f"loads {type(obj).__name__}"


def _column(mode: bool | None) -> str:
    torch = pytest.importorskip("torch")
    version = "2.15" if torch.__version__.startswith("2.15.") else torch.__version__.split("+")[0]
    return f"{version}/{mode}"


def test_observed_table_covers_every_case() -> None:
    assert set(OBSERVED) == set(TORCH_ZIP_CASES) == set(EXPECTED_OURS)


@pytest.mark.parametrize("mode", MODES, ids=lambda m: f"weights_only={m}")
@pytest.mark.parametrize("case", sorted(TORCH_ZIP_CASES))
def test_real_torch_load_behaviour(tmp_path: Path, case: str, mode: bool | None) -> None:
    expected = OBSERVED[case]
    if isinstance(expected, dict):
        expected = expected[_column(mode)]
    assert _observe(write_torch_case(tmp_path / "model.pt", case), mode) == expected


@pytest.mark.parametrize("case", sorted(TORCH_ZIP_CASES))
def test_open_torch_zip_agrees_with_real_torch(tmp_path: Path, case: str) -> None:
    path = write_torch_case(tmp_path / "model.pt", case)
    mine = ours(path, case)
    seen = {_observe(path, mode) for mode in MODES}
    loads = {s for s in seen if s.startswith("loads ")}
    if mine.startswith("loads "):
        assert seen == {mine}  # torch unpickles exactly the record we would analyse
    elif mine == "ContainerError":
        # torch raises, or picks among several data.pkl records by layout (we refuse to guess)
        assert not loads or case in AMBIGUOUS, seen
    else:  # NotTorchZip (legacy profile) or TorchScript: torch never unpickles data.pkl here
        assert mine in ("NotTorchZip", "torchscript") and not loads, seen
