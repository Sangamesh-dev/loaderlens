"""Container detection and unpacking (zip, tar, compressed streams) per loader path."""

import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path

TORCH_ZIP_MAGIC = b"PK\x03\x04"
MAX_MEMBER_BYTES = 512 * 2**20
# Everything zipfile raises on hostile data (encrypted, bad codec, corrupt stream, a name flagged
# UTF-8 that is not).
_ZIP_ERRORS = (
    zipfile.BadZipFile,
    zlib.error,
    RuntimeError,
    NotImplementedError,
    EOFError,
    OSError,
    UnicodeDecodeError,
)


class NotTorchZip(Exception):
    """The first 4 bytes are not PK\\x03\\x04: torch.load takes its legacy path, so the torch-zip
    profile does not apply (verdict: not_applicable)."""


class ContainerError(Exception):
    """A torch zip that cannot be opened the way torch opens it: corrupt, a layout torch rejects,
    or one where torch's choice of record is not reproducible (verdict: UNANALYZABLE)."""


@dataclass(frozen=True)
class PickleStream:
    source: str
    member: str | None
    data: bytes


@dataclass(frozen=True)
class TorchZip:
    stream: PickleStream
    is_torchscript: bool
    records: tuple[str, ...]  # stored names (ZipInfo.orig_filename), central-directory order


def is_torch_zip(head: bytes) -> bool:
    # matrix: T1/T8 _is_zipfile -- only the first 4 bytes, stricter than zipfile.is_zipfile
    return head[:4] == TORCH_ZIP_MAGIC


def _torch_layout(infos: list[zipfile.ZipInfo]) -> tuple[zipfile.ZipInfo, bool]:
    """Pick data.pkl as torch's reader does, or raise ContainerError where torch raises or where
    its pick depends on the zip's layout. Every rule is observed in tests/test_containers_oracle.py
    (LOADER_MATRIX T1/T2/T8 "observed"). Names are compared as stored: ZipInfo.filename rewrites
    "\\" to "/" (on Windows) and drops everything from a NUL byte; torch sees neither rewrite.
    """
    if not infos:
        raise ContainerError("zip has no records")
    if min(i.header_offset for i in infos) != 0:
        # zipfile tolerates data before the first record; torch's reader rejects it
        raise ContainerError("zip has data before its first record")
    names = [i.orig_filename for i in infos]
    prefix, slash, _ = names[0].partition("/")
    if not slash:
        raise ContainerError(f"first record {names[0]!r} is not in a subdirectory")
    outside = [n for n in names if not n.startswith(prefix + "/")]  # case-sensitive, as torch
    if outside:
        raise ContainerError(f"records outside {prefix}/: {outside[:3]}")
    rest = [n[len(prefix) + 1 :] for n in names]
    # torch looks records up case-insensitively (DATA.PKL, VERSION observed to load)
    if not any(r.lower() in ("version", ".data/version") for r in rest):
        raise ContainerError(f"no {prefix}/version record")
    data_pkl = [i for i, r in zip(infos, rest, strict=True) if r.lower() == "data.pkl"]
    if not data_pkl:
        raise ContainerError(f"no {prefix}/data.pkl record")
    if len(data_pkl) > 1:
        # torch picks one by miniz's binary search: the first or the second duplicate, by layout
        names_found = [i.orig_filename for i in data_pkl]
        raise ContainerError(f"ambiguous, several data.pkl records: {names_found}")
    # matrix: T2 _is_torchscript_zip -- exact, case-sensitive "constants.pkl" under the prefix.
    # torch's record list ends a name at its first NUL (observed: constants_nul_suffix), while
    # the data.pkl lookup above uses the whole name (observed: nul_in_name)
    return data_pkl[0], "constants.pkl" in (r.partition("\x00")[0] for r in rest)


def open_torch_zip(path: Path, *, max_member_bytes: int = MAX_MEMBER_BYTES) -> TorchZip:
    with path.open("rb") as f:
        if not is_torch_zip(f.read(4)):
            raise NotTorchZip(f"{path}: not a torch zip (first 4 bytes != PK\\x03\\x04)")
    try:
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
            info, is_torchscript = _torch_layout(infos)
            # a central directory that is not where the end record says: refuse
            # (ADR 0006)
            stated = zipfile._EndRecData(z.fp)[zipfile._ECD_OFFSET]  # type: ignore[attr-defined]
            if z.start_dir != stated:
                raise ContainerError(f"central directory at {z.start_dir}, end record: {stated}")
            if info.file_size > max_member_bytes:  # zipfile stops at this size and CRC-checks it
                raise ContainerError(f"{info.orig_filename} too large ({info.file_size} bytes)")
            data = z.read(info)  # by ZipInfo, not name: stored names may collide once rewritten
    except _ZIP_ERRORS as e:
        raise ContainerError(f"{path}: unreadable zip: {e}") from e
    return TorchZip(
        stream=PickleStream(source=str(path), member=info.orig_filename, data=data),
        is_torchscript=is_torchscript,
        records=tuple(i.orig_filename for i in infos),
    )
