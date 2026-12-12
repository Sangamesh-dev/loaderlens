"""Container detection and unpacking (zip, tar, compressed streams) per loader path."""

import re
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path

TORCH_ZIP_MAGIC = b"PK\x03\x04"
# IGNORECASE: case-colliding records count as ambiguous rather than letting us pick one.
_DATA_PKL = re.compile(r"^[^/]+/data\.pkl$", re.IGNORECASE)
_CONSTANTS_PKL = re.compile(r"^[^/]+/constants\.pkl$")
MAX_MEMBER_BYTES = 512 * 2**20
# Everything zipfile raises on hostile member data (encrypted, bad codec, corrupt stream).
_ZIP_ERRORS = (zipfile.BadZipFile, zlib.error, RuntimeError, NotImplementedError, EOFError, OSError)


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


def open_torch_zip(path: Path, *, max_member_bytes: int = MAX_MEMBER_BYTES) -> TorchZip:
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
            size = z.getinfo(member).file_size  # zipfile stops at this size and CRC-checks it
            if size > max_member_bytes:
                raise ContainerError(f"{path}: {member} too large ({size} > {max_member_bytes})")
            data = z.read(member)
    except _ZIP_ERRORS as e:
        raise ContainerError(f"{path}: unreadable zip: {e}") from e
    return TorchZip(
        stream=PickleStream(source=str(path), member=member, data=data),
        # matrix: T2 _is_torchscript_zip ("constants.pkl") -> torch.jit.load; T1 RuntimeError
        is_torchscript=any(_CONSTANTS_PKL.match(r) for r in records),
        records=records,
    )
