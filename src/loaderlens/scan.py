"""Scan one file: container inventory -> each profile's own container test -> decode and VM (cached
per stream bytes) -> resolver -> evaluate() -> VerdictVector. Nothing in the file is executed."""

import hashlib
import io
import tarfile
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from loaderlens.budget import DEFAULT_BUDGET, Budget
from loaderlens.containers import (
    MAX_MEMBER_BYTES,
    ContainerError,
    NotTorchZip,
    PickleStream,
    TorchZip,
    open_torch_zip,
)
from loaderlens.decoder import DecodeResult, StopReason, decode
from loaderlens.profiles import LoaderProfile, evaluate, load_profiles
from loaderlens.verdict import (
    Effect,
    FileInfo,
    Outcome,
    ProfileVerdict,
    StreamInfo,
    VerdictVector,
)

MAX_RAW_BYTES = MAX_MEMBER_BYTES  # ARCHITECTURE threat table: the raw-file input-size cap


def select(keys: Sequence[str] | None) -> list[LoaderProfile]:
    """Profiles by full key or by matrix row id (T8 is both modes), in profiles.toml order."""
    profiles = list(load_profiles().values())
    if keys is None:
        return profiles
    unknown = [k for k in keys if not any(k in (p.key, p.row) for p in profiles)]
    if unknown:
        raise ValueError(f"unknown profile: {', '.join(unknown)}")
    return [p for p in profiles if p.key in keys or p.row in keys]


_LOOKUPS = {"GLOBAL", "STACK_GLOBAL", "INST", "EXT1", "EXT2", "EXT4"}
_UNSUPPORTED = (
    StopReason.INVALID_OPCODE,
    StopReason.BUFFER_OPCODE,
    StopReason.UNSUPPORTED_PROTOCOL,
)


def _file_info(
    path: Path,
    zip_: TorchZip | ContainerError | NotTorchZip,
    decoded: dict[bytes, DecodeResult],
    verdicts: Sequence[ProfileVerdict],
) -> FileInfo:
    """Read from the finished scan, except the hash: that streams the whole file again, so the
    raw-read cap does not limit it."""
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
        size = f.tell()
    streams = []
    unsupported = []
    lookups = 0
    for data, r in decoded.items():
        member = (
            zip_.stream.member if isinstance(zip_, TorchZip) and data is zip_.stream.data else None
        )
        if not r.ops and member is None:
            continue  # tried as a raw pickle, and it is not one
        protocol = max((op.arg for op in r.ops if op.name == "PROTO"), default=None)  # type: ignore[type-var]
        streams.append(StreamInfo(member, protocol, len(r.ops), r.stop_reason.value, r.error))  # type: ignore[arg-type]
        lookups += sum(op.name in _LOOKUPS for op in r.ops)
        if r.stop_reason in _UNSUPPORTED:
            unsupported.append(str(r.error))
    prefix = f"{StopReason.UNMODELLED_OPCODE.name}: "
    notes = [n.removeprefix(prefix) for v in verdicts for n in v.notes if n.startswith(prefix)]
    if isinstance(zip_, TorchZip):
        container = "torch zip"
    elif isinstance(zip_, ContainerError):
        container = "zip (refused)"
    else:
        container = "raw pickle" if streams else "not recognised"
    return FileInfo(
        path.name,
        size,
        digest,
        container,
        tuple(streams),
        sum(s.opcodes for s in streams),
        lookups,
        tuple(dict.fromkeys(unsupported + notes)),
    )


_TAR_HEAD = 256 * 1024


class _FirstHeader(tarfile.TarInfo):
    """Only the 512-byte block: tarfile reads a PAX header whole, and a small compressed file can
    claim gigabytes for it."""

    @classmethod
    def fromtarfile(cls, tar: tarfile.TarFile) -> "_FirstHeader":
        assert tar.fileobj is not None
        block = tar.fileobj.read(tarfile.BLOCKSIZE)
        return cls.frombuf(block, tar.encoding or "utf-8", tar.errors or "strict")


def _is_tar(path: Path) -> bool:
    """tarfile.is_tarfile on the first _TAR_HEAD bytes, reading one header: a compressed file can
    make tarfile decompress without end. torch itself opens only an uncompressed tar (matrix T4),
    whose header is in the first 512 bytes, so nothing torch would load is missed."""
    with path.open("rb") as f:
        head = io.BytesIO(f.read(_TAR_HEAD))
    try:
        with tarfile.open(fileobj=head, tarinfo=_FirstHeader):
            return True
    except (tarfile.TarError, EOFError):
        return False


def _is_pickle(r: DecodeResult) -> bool:
    """Has a complete opcode, or the budget ran out before that was known."""
    return bool(r.ops) or r.stop_reason is StopReason.BUDGET


def _verdict(p: LoaderProfile, effect: Effect, outcome: Outcome, note: str) -> ProfileVerdict:
    return ProfileVerdict(p.key, p.row, p.version, p.mode, effect, outcome, (note,))


def _ablation_base() -> LoaderProfile:
    """The ablation baseline (PLAN Task 9): one generic unrestricted c_pickle profile, no fallback
    passes, no per-loader raise points. It reuses T2's resolver/storage classification (relabelled
    ABLATION) but is applied as the sole profile to every file, raw or zip."""
    t2 = next(
        p
        for p in load_profiles().values()
        if p.machine == "pickle" and p.storage_reader and "c_pickle" in p.passes
    )
    return replace(t2, key="ABLATION", row="ABLATION", mode="c_pickle", retry_on=(), remap=None)


def scan_path(
    path: Path,
    *,
    keys: Sequence[str] | None = None,
    max_raw_bytes: int = MAX_RAW_BYTES,
    ablation: bool = False,
    budget: int = DEFAULT_BUDGET,
) -> VerdictVector:
    """Raises OSError when the file cannot be read. `budget` bounds the work of the whole scan
    (budget.py); each profile has an equal share, so one cannot starve the next. With ablation,
    the single generic baseline profile is used instead of the per-loader matrix (PLAN Task 9)."""
    profiles = [_ablation_base()] if ablation else select(keys)
    zip_: TorchZip | ContainerError | NotTorchZip
    try:
        zip_ = open_torch_zip(path)
    except (ContainerError, NotTorchZip) as e:
        zip_ = e
    decoded: dict[bytes, DecodeResult] = {}
    v = _scan(path, profiles, zip_, decoded, max_raw_bytes, ablation, Budget(budget))
    return replace(v, file_info=_file_info(path, zip_, decoded, v.verdicts))


def _scan(
    path: Path,
    profiles: list[LoaderProfile],
    zip_: TorchZip | ContainerError | NotTorchZip,
    decoded: dict[bytes, DecodeResult],
    max_raw_bytes: int,
    ablation: bool,
    budget: Budget,
) -> VerdictVector:
    size = path.stat().st_size
    with path.open("rb") as f:
        # at most the cap into memory; read(n) reserves n bytes, so ask for no more than the size
        raw = f.read(min(size, max_raw_bytes) + 1)
    over_cap = size > max_raw_bytes

    def results(data: bytes) -> list[DecodeResult]:
        if data not in decoded:
            with budget.part(1, 2) as b:
                decoded[data] = decode(data, budget=b)
        return [decoded[data]]

    if ablation:  # one generic profile, read raw or zip, no legacy/not-applicable bookkeeping
        base = profiles[0]
        if isinstance(zip_, TorchZip):
            p = replace(base, container="torch_zip")
            rs = results(zip_.stream.data)
            return VerdictVector(str(path), (evaluate(p, zip_, rs, budget),), ())
        if isinstance(zip_, ContainerError):
            p = replace(base, container="torch_zip")
            bad = _verdict(p, Effect.NONE, Outcome.UNANALYZABLE, f"ContainerError: {zip_}")
            return VerdictVector(str(path), (bad,), ())
        p = replace(base, container="raw")
        if over_cap:
            note = f"file is {size} bytes, over the {max_raw_bytes}-byte raw-file cap"
            v = _verdict(p, Effect.NONE, Outcome.UNANALYZABLE, note)
            return VerdictVector(str(path), (v,), ())
        if _is_pickle(results(raw)[0]):
            stream = PickleStream(str(path), None, raw)
            return VerdictVector(str(path), (evaluate(p, stream, results(raw), budget),), ())
        if _is_tar(path):  # a tar torch.load reads via its legacy path: not clean
            note = "legacy tar path (T4) not modelled; torch.load still reads this file"
            v = _verdict(p, Effect.NONE, Outcome.UNANALYZABLE, note)
            return VerdictVector(str(path), (v,), ())
        return VerdictVector(str(path), (), ())  # torch.load would reject this file: nothing runs

    # A non-zip file torch.load still reads via its legacy path (T3/T4/T5), which these torch-zip
    # profiles don't model yet: a pickle (any complete op) or a tar is UNANALYZABLE, not a silent
    # not_applicable that reads as clean. A file torch.load would just reject stays not_applicable.
    legacy_loadable = isinstance(zip_, NotTorchZip) and (
        _is_pickle(results(raw)[0]) or _is_tar(path)
    )
    legacy_note = "legacy torch path (T3/T4/T5) not modelled; torch.load still reads this file"

    verdicts: list[ProfileVerdict] = []
    not_applicable: list[str] = []

    def run(p: LoaderProfile, container: TorchZip | PickleStream, data: bytes) -> ProfileVerdict:
        rs = results(data)
        with budget.part(1, len(profiles) - profiles.index(p)) as b:
            return evaluate(p, container, rs, b)

    for p in profiles:
        if p.container == "torch_zip":
            if isinstance(zip_, NotTorchZip):
                if legacy_loadable:
                    verdicts.append(_verdict(p, Effect.NONE, Outcome.UNANALYZABLE, legacy_note))
                else:
                    not_applicable.append(p.key)
            elif isinstance(zip_, ContainerError):
                note = f"ContainerError: {zip_}"
                verdicts.append(_verdict(p, Effect.NONE, Outcome.UNANALYZABLE, note))
            else:
                verdicts.append(run(p, zip_, zip_.stream.data))
        elif p.container == "raw":
            name = path.name.lower()
            ext = next((e for e in p.compressed_extensions if name.endswith(e)), None)
            if ext:
                note = f"{p.row} decompresses {ext} first (compression inferred): not modelled"
                verdicts.append(_verdict(p, Effect.NONE, Outcome.UNANALYZABLE, note))
            elif over_cap:
                note = f"file is {size} bytes, over the {max_raw_bytes}-byte raw-file cap"
                verdicts.append(_verdict(p, Effect.NONE, Outcome.UNANALYZABLE, note))
            elif not _is_pickle(results(raw)[0]):
                # no complete opcode: pickle.load raises before anything runs (_pickle.c load():
                # "invalid load key", or EOF), so no claim is made for this loader
                not_applicable.append(p.key)
            else:
                verdicts.append(run(p, PickleStream(str(path), None, raw), raw))
        else:
            raise ValueError(f"{p.key}: unknown container {p.container!r}")
    return VerdictVector(str(path), tuple(verdicts), tuple(not_applicable))
