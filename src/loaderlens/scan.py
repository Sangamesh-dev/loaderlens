"""Scan one file: container inventory -> each profile's own container test -> decode and VM (cached
per stream bytes) -> resolver -> evaluate() -> VerdictVector. Nothing in the file is executed."""

import tarfile
from collections.abc import Sequence
from pathlib import Path

from loaderlens.containers import (
    MAX_MEMBER_BYTES,
    ContainerError,
    NotTorchZip,
    PickleStream,
    TorchZip,
    open_torch_zip,
)
from loaderlens.decoder import DecodeResult, decode
from loaderlens.profiles import LoaderProfile, evaluate, load_profiles
from loaderlens.verdict import Effect, Outcome, ProfileVerdict, VerdictVector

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


def _verdict(p: LoaderProfile, effect: Effect, outcome: Outcome, note: str) -> ProfileVerdict:
    return ProfileVerdict(p.key, p.row, p.version, p.mode, effect, outcome, (note,))


def scan_path(
    path: Path, *, keys: Sequence[str] | None = None, max_raw_bytes: int = MAX_RAW_BYTES
) -> VerdictVector:
    """Raises OSError when the file cannot be read."""
    profiles = select(keys)
    size = path.stat().st_size
    with path.open("rb") as f:
        raw = f.read(max_raw_bytes + 1)  # never more than the cap into memory
    over_cap = size > max_raw_bytes
    zip_: TorchZip | ContainerError | NotTorchZip
    try:
        zip_ = open_torch_zip(path)
    except (ContainerError, NotTorchZip) as e:
        zip_ = e
    decoded: dict[bytes, DecodeResult] = {}

    def results(data: bytes) -> list[DecodeResult]:
        if data not in decoded:
            decoded[data] = decode(data)
        return [decoded[data]]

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
