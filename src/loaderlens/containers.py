"""Container detection and unpacking (zip, tar, compressed streams) per loader path."""

import re
import zipfile
from dataclasses import dataclass
from pathlib import Path

TORCH_ZIP_MAGIC = b"PK\x03\x04"
_DATA_PKL = re.compile(r"^[^/]+/data\.pkl$")
_CONSTANTS_PKL = re.compile(r"^[^/]+/constants\.pkl$")


class ContainerError(Exception):
    """The file is not the container this loader path expects, or is ambiguous."""


@dataclass(frozen=True)
class PickleStream:
    source: str
    member: str | None
    data: bytes


@dataclass(frozen=True)
class TorchZip:
    stream: PickleStream
    is_torchscript: bool
    records: tuple[str, ...]


def is_torch_zip(head: bytes) -> bool:
    # matrix: T1/T8 _is_zipfile -- only the first 4 bytes, stricter than zipfile.is_zipfile
    return head[:4] == TORCH_ZIP_MAGIC


def open_torch_zip(path: Path) -> TorchZip:
    with path.open("rb") as f:
        if not is_torch_zip(f.read(4)):
            raise ContainerError(f"{path}: not a torch zip (first 4 bytes != PK\\x03\\x04)")
    try:
        with zipfile.ZipFile(path) as z:
            records = tuple(z.namelist())
            data_pkl = [r for r in records if _DATA_PKL.match(r)]
            # shortcut: torch's C++ record lookup is UNVERIFIED (matrix T1), so refuse to guess
            # when the layout is not exactly one <prefix>/data.pkl; revisit with the torch oracle.
            if not data_pkl:
                raise ContainerError(f"{path}: no <prefix>/data.pkl record")
            if len(data_pkl) > 1:
                raise ContainerError(f"{path}: ambiguous, several data.pkl records: {data_pkl}")
            member = data_pkl[0]
            data = z.read(member)
    except zipfile.BadZipFile as e:
        raise ContainerError(f"{path}: unreadable zip: {e}") from e
    return TorchZip(
        stream=PickleStream(source=str(path), member=member, data=data),
        # matrix: T2 _is_torchscript_zip ("constants.pkl" record) -> torch.jit.load / T1 RuntimeError
        is_torchscript=any(_CONSTANTS_PKL.match(r) for r in records),
        records=records,
    )
