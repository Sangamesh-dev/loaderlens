"""Scan one file: container inventory -> each profile's own container test -> decode and VM (cached
per stream bytes) -> resolver -> evaluate() -> VerdictVector. Nothing in the file is executed."""

import hashlib
import tarfile
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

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
) -> VerdictVector:
    """Raises OSError when the file cannot be read. With ablation, the single generic baseline
    profile is used instead of the per-loader matrix (PLAN Task 9)."""
    profiles = [_ablation_base()] if ablation else select(keys)
    zip_: TorchZip | ContainerError | NotTorchZip
    try:
        zip_ = open_torch_zip(path)
    except (ContainerError, NotTorchZip) as e:
        zip_ = e
    decoded: dict[bytes, DecodeResult] = {}
    v = _scan(path, profiles, zip_, decoded, max_raw_bytes, ablation)
    return replace(v, file_info=_file_info(path, zip_, decoded, v.verdicts))


def _scan(
    path: Path,
    profiles: list[LoaderProfile],
    zip_: TorchZip | ContainerError | NotTorchZip,
    decoded: dict[bytes, DecodeResult],
    max_raw_bytes: int,
    ablation: bool,
) -> VerdictVector:
    size = path.stat().st_size
    with path.open("rb") as f:
        raw = f.read(max_raw_bytes + 1)  # never more than the cap into memory
    over_cap = size > max_raw_bytes

    def results(data: bytes) -> list[DecodeResult]:
        if data not in decoded:
            decoded[data] = decode(data)
        return [decoded[data]]

    if ablation:  # one generic profile, read raw or zip, no legacy/not-applicable bookkeeping
        base = profiles[0]
        if isinstance(zip_, TorchZip):
            p = replace(base, container="torch_zip")
            return VerdictVector(str(path), (evaluate(p, zip_, results(zip_.stream.data)),), ())
        if isinstance(zip_, ContainerError):
            p = replace(base, container="torch_zip")
            bad = _verdict(p, Effect.NONE, Outcome.UNANALYZABLE, f"ContainerError: {zip_}")
            return VerdictVector(str(path), (bad,), ())
        p = replace(base, container="raw")
        if over_cap:
            note = f"file is {size} bytes, over the {max_raw_bytes}-byte raw-file cap"
            v = _verdict(p, Effect.NONE, Outcome.UNANALYZABLE, note)
            return VerdictVector(str(path), (v,), ())
        if results(raw)[0].ops:
            stream = PickleStream(str(path), None, raw)
            return VerdictVector(str(path), (evaluate(p, stream, results(raw)),), ())
        if tarfile.is_tarfile(path):  # a tar torch.load reads via its legacy path: not clean
            note = "legacy tar path (T4) not modelled; torch.load still reads this file"
            v = _verdict(p, Effect.NONE, Outcome.UNANALYZABLE, note)
            return VerdictVector(str(path), (v,), ())
        return VerdictVector(str(path), (), ())  # torch.load would reject this file: nothing runs

    # A non-zip file torch.load still reads via its legacy path (T3/T4/T5), which these torch-zip
    # profiles don't model yet: a pickle (any complete op) or a tar is UNANALYZABLE, not a silent
    # not_applicable that reads as clean. A file torch.load would just reject stays not_applicable.
    legacy_loadable = isinstance(zip_, NotTorchZip) and (
        bool(results(raw)[0].ops) or tarfile.is_tarfile(path)
    )
    legacy_note = "legacy torch path (T3/T4/T5) not modelled; torch.load still reads this file"

    verdicts: list[ProfileVerdict] = []
    not_applicable: list[str] = []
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
                verdicts.append(evaluate(p, zip_, results(zip_.stream.data)))
        elif p.container == "raw":
            name = path.name.lower()
            ext = next((e for e in p.compressed_extensions if name.endswith(e)), None)
            if ext:
                note = f"{p.row} decompresses {ext} first (compression inferred): not modelled"
                verdicts.append(_verdict(p, Effect.NONE, Outcome.UNANALYZABLE, note))
            elif over_cap:
                note = f"file is {size} bytes, over the {max_raw_bytes}-byte raw-file cap"
                verdicts.append(_verdict(p, Effect.NONE, Outcome.UNANALYZABLE, note))
            elif not results(raw)[0].ops:
                # no complete opcode: pickle.load raises before anything runs (_pickle.c load():
                # "invalid load key", or EOF), so no claim is made for this loader
                not_applicable.append(p.key)
            else:
                verdicts.append(evaluate(p, PickleStream(str(path), None, raw), results(raw)))
        else:
            raise ValueError(f"{p.key}: unknown container {p.container!r}")
    return VerdictVector(str(path), tuple(verdicts), tuple(not_applicable))
