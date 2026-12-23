"""Benign canary builders for tests (see corpus/README.md).

Canary pickles are assembled opcode by opcode. Their only effect when (and only if) an
oracle-marked test loads them is `builtins.open(<marker in tmp_path>, "a")`, which creates
an empty marker file. Nothing here loads anything.
"""

import io
import pickle
import struct
import warnings
import zipfile
from pathlib import Path
from typing import Literal

PROTO2 = pickle.PROTO + b"\x02"
PROTO4 = pickle.PROTO + b"\x04"


def _binunicode(s: str) -> bytes:
    b = s.encode("utf-8")
    return pickle.BINUNICODE + struct.pack("<I", len(b)) + b


def _short_binunicode(s: str) -> bytes:
    b = s.encode("utf-8")
    assert len(b) < 256
    return pickle.SHORT_BINUNICODE + bytes([len(b)]) + b


def canary_reduce(marker: Path, *, via: Literal["GLOBAL", "STACK_GLOBAL", "MEMO"]) -> bytes:
    args = _binunicode(str(marker)) + _binunicode("a") + pickle.TUPLE2 + pickle.REDUCE + pickle.STOP
    if via == "GLOBAL":
        return PROTO2 + pickle.GLOBAL + b"builtins\nopen\n" + args
    stack_global = _short_binunicode("builtins") + _short_binunicode("open") + pickle.STACK_GLOBAL
    if via == "STACK_GLOBAL":
        return PROTO4 + stack_global + args
    # MEMO: memoize the callable, drop it from the stack, fetch it back before REDUCE.
    return PROTO4 + stack_global + pickle.MEMOIZE + pickle.POP + pickle.BINGET + b"\x00" + args


def call_pickle(module: str, name: str, arg: str) -> bytes:
    """GLOBAL + REDUCE with one str arg. Benign targets only, e.g. ("decimal", "Decimal", "1")."""
    head = PROTO2 + pickle.GLOBAL + f"{module}\n{name}\n".encode()
    return head + _binunicode(arg) + pickle.TUPLE1 + pickle.REDUCE + pickle.STOP


def clean_state_dict() -> bytes:
    return pickle.dumps({"weight": [0.0, 1.0], "bias": [0.5]}, protocol=2)


def torch_zip(
    tmp: Path,
    data_pkl: bytes,
    *,
    prefix: str = "archive",
    extra: dict[str, bytes] | None = None,
    name: str = "model.pt",
) -> Path:
    """Write a zip laid out like a torch.save checkpoint, using stdlib zipfile only."""
    path = tmp / name
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as z:
        # ZipInfo has a fixed date. The current time can put a newline byte in the header, and then
        # the raw file starts with a complete PERSID opcode, so P1 applies too.
        members = {f"{prefix}/data.pkl": data_pkl, f"{prefix}/version": b"3\n", **(extra or {})}
        for member, data in members.items():
            z.writestr(zipfile.ZipInfo(member), data)
    return path


def record_label(data: bytes) -> bytes:
    """A benign data.pkl whose loaded value names the record it came from: {"rec": label}."""
    return pickle.dumps({"rec": data.decode()}, protocol=2)


def literal_zip(path: Path, members: list[tuple[str, bytes]], *, head: bytes = b"") -> Path:
    """Write members with their names byte for byte (no os.sep rewriting; duplicates allowed)."""
    path.write_bytes(head + _zip_bytes(members))
    return path


def _zip_bytes(members: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)  # duplicate names are intended
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as z:
            for name, data in members:
                info = zipfile.ZipInfo("placeholder")
                info.filename = info.orig_filename = name  # bypass ZipInfo's separator rewrite
                z.writestr(info, data)
    return buf.getvalue()


def _records(*names: str) -> list[tuple[str, bytes]]:
    """data.pkl-like records carry their own label; version records hold b"3\\n"."""
    out: list[tuple[str, bytes]] = []
    for i, name in enumerate(names):
        low = name.lower()
        if low.endswith("version"):
            out.append((name, b"3\n"))
        elif "constants" in low:
            out.append((name, b""))
        else:
            out.append((name, record_label(f"#{i} {name}".encode())))
    return out


# Crafted torch-style zips for the container oracle (tests/test_containers_oracle.py) and the
# matching policy test (tests/test_containers.py). A bytes value is the whole file.
TORCH_ZIP_CASES: dict[str, list[tuple[str, bytes]] | bytes] = {
    "baseline": _records("archive/data.pkl", "archive/version"),
    "two_prefixes": _records("a/data.pkl", "a/version", "b/data.pkl", "b/version"),
    "case_variant_after": _records("archive/data.pkl", "archive/Data.pkl", "archive/version"),
    "case_variant_before": _records("archive/Data.pkl", "archive/data.pkl", "archive/version"),
    "only_upper_data_pkl": _records("archive/DATA.PKL", "archive/version"),
    "extra_data_pkl_after": _records("archive/data.pkl", "archive/version", "other/data.pkl"),
    "extra_data_pkl_before": _records("other/data.pkl", "archive/data.pkl", "archive/version"),
    "duplicate_data_pkl": _records("archive/data.pkl", "archive/data.pkl", "archive/version"),
    # sorted (case-insensitive) layouts that move miniz's binary-search midpoint onto a duplicate
    "duplicate_midpoint_low": _records(
        "archive/data.pkl", "archive/data.pkl", "archive/version", "archive/w1", "archive/w2"
    ),
    "duplicate_midpoint_high": _records(
        "archive/a1", "archive/a2", "archive/data.pkl", "archive/data.pkl", "archive/version"
    ),
    "case_variant_midpoint_high": _records(
        "archive/a1", "archive/a2", "archive/data.pkl", "archive/DATA.pkl", "archive/version"
    ),
    "dot_data_version_only": _records("archive/data.pkl", "archive/.data/version"),
    "upper_version_only": _records("archive/data.pkl", "archive/VERSION"),
    "dot_upper_data_version_only": _records("archive/data.pkl", "archive/.DATA/VERSION"),
    "backslash_names": _records("archive\\data.pkl", "archive\\version"),
    "backslash_and_slash": _records("archive/data.pkl", "archive\\data.pkl", "archive/version"),
    "nul_in_name": _records("archive/data.pkl\x00x", "archive/version"),
    "constants_in_prefix": _records("archive/data.pkl", "archive/constants.pkl", "archive/version"),
    "constants_case_variant": _records(
        "archive/data.pkl", "archive/Constants.pkl", "archive/version"
    ),
    "constants_nul_suffix": _records(
        "archive/data.pkl", "archive/constants.pkl\x00x", "archive/version"
    ),
    "constants_outside_prefix": _records(
        "archive/data.pkl", "archive/version", "other/constants.pkl"
    ),
    "root_data_pkl": _records("data.pkl", "version"),
    "root_data_pkl_then_archive": _records("data.pkl", "archive/data.pkl", "archive/version"),
    # one record, and its local header has another name (picklescan's malicious1_central_directory
    # test file, with a benign payload)
    "root_header_name_differs": _zip_bytes(_records("data.pkl")).replace(
        b"data.pkl", b"datap.kl", 1
    ),
    "pk_magic_garbage": b"PK\x03\x04" + b"\x00" * 60,  # torch 4-byte check: zip; is_zipfile: no
    "legacy_pickle_then_zip": b"",  # head + baseline zip: see _HEADS
    "pk_junk_then_zip": b"",  # head + baseline zip: see _HEADS
}


_HEADS = {
    "legacy_pickle_then_zip": record_label(b"legacy head pickle"),  # torch 4-byte check: no
    "pk_junk_then_zip": b"PK\x03\x04" + b"\x00" * 26,  # 4-byte check: yes; zipfile skips junk
}


def case_members(case: str) -> list[tuple[str, bytes]]:
    """The zip records of a case (cases with a head reuse the baseline records)."""
    spec = TORCH_ZIP_CASES["baseline" if case in _HEADS else case]
    return spec if isinstance(spec, list) else []


def write_torch_case(path: Path, case: str) -> Path:
    spec = TORCH_ZIP_CASES[case]
    if isinstance(spec, bytes) and case not in _HEADS:
        path.write_bytes(spec)
        return path
    return literal_zip(path, case_members(case), head=_HEADS.get(case, b""))
