"""Two-axis verdicts per loader profile, and the per-loader verdict vector (ADR 0001, amended)."""

from dataclasses import dataclass
from enum import IntEnum, StrEnum


class Effect(StrEnum):
    """The most severe class of callable that actually runs before the outcome."""

    SINK = "SINK"
    UNKNOWN_CALLABLE = "UNKNOWN_CALLABLE"
    SAFE_ONLY = "SAFE_ONLY"
    NONE = "NONE"


class Outcome(StrEnum):
    """How the modelled load ends."""

    COMPLETES = "COMPLETES"
    RAISES_AFTER_EFFECTS = "RAISES_AFTER_EFFECTS"
    BLOCKED_BY_LOADER = "BLOCKED_BY_LOADER"
    UNANALYZABLE = "UNANALYZABLE"


class Severity(IntEnum):
    CLEAN = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


def severity(effect: Effect, outcome: Outcome) -> Severity:
    """Derived from the pair. Every pair is defined, contradictory ones included (fail-closed)."""
    if effect is Effect.SINK:
        return Severity.CRITICAL  # a sink that runs and then raises is still a sink
    if effect is Effect.UNKNOWN_CALLABLE:
        return Severity.HIGH
    if outcome is Outcome.UNANALYZABLE:
        return Severity.MEDIUM  # never summarised as clean
    if outcome is Outcome.COMPLETES:
        return Severity.CLEAN
    return Severity.LOW  # loader raised or blocked with only safe effects (or none)


@dataclass(frozen=True)
class Finding:
    """A callable outside the loader's allowlist that this profile's loader reaches."""

    module: str
    name: str
    cls: str  # resolver.CallableClass value: direct_sink | known_gadget | unknown
    via: str  # the opcode that calls it (REDUCE, BUILD, ...) or GLOBAL for a lookup alone
    pos: int  # byte offset in the stream
    member: str | None  # the zip record the stream is; None for the raw file
    pass_no: int  # 2 for P1's retry
    source: str | None  # the seed table's citation; None for unknown


@dataclass(frozen=True)
class ProfileVerdict:
    key: str  # e.g. "T1@2.15.0[weights_only=True]"
    row: str  # LOADER_MATRIX row id
    version: str
    mode: str
    effect: Effect
    outcome: Outcome
    notes: tuple[str, ...] = ()
    findings: tuple[Finding, ...] = ()  # in the order the loader reaches them

    @property
    def severity(self) -> Severity:
        return severity(self.effect, self.outcome)


@dataclass(frozen=True)
class VerdictVector:
    path: str
    verdicts: tuple[ProfileVerdict, ...]
    not_applicable: tuple[str, ...]  # profile keys whose container test did not match

    def worst(self) -> Severity | None:
        """Secondary summary. None when no profile applied: nothing analysed is not clean."""
        return max((v.severity for v in self.verdicts), default=None)
