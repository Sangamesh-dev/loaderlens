"""Advice and "why this verdict" for the report. Advice is looked up in the cited
data/recommendations.toml; the why sentences are the templates below, filled from the verdict's own
fields. Nothing is generated, and nothing here changes a verdict."""

import functools
import tomllib
from pathlib import Path
from typing import Any

from loaderlens.evidence import cut, dotted
from loaderlens.verdict import Effect, Finding, Outcome, ProfileVerdict, VerdictVector

DATA = Path(__file__).with_name("data") / "recommendations.toml"
_HARMFUL = ("direct_sink", "known_gadget")
_KIND = {"direct_sink": "a direct sink", "known_gadget": "a known gadget"}
_UNVERIFIED = "a callable LoaderLens cannot verify"
_MEANS = {
    "direct_sink": "a direct sink: it executes code or touches the OS or files directly",
    "known_gadget": "a known gadget: a library function documented to reach a sink",
}
_UNKNOWN = (
    "unknown: it is on neither the loader's allowlist nor LoaderLens' seed table, so it is not "
    "assumed harmless"
)


@functools.cache
def _entries() -> tuple[dict[str, Any], ...]:
    return tuple(tomllib.loads(DATA.read_text(encoding="utf-8"))["recommendation"])


def _matches(pattern: dict[str, list[str]], p: ProfileVerdict) -> bool:
    has = {
        "effect": {p.effect.value},
        "outcome": {p.outcome.value},
        "mode": {p.mode},
        "cls": {f.cls for f in p.findings},
    }
    return all(has[key] & set(values) for key, values in pattern.items())


def recommendations(v: VerdictVector) -> list[dict[str, Any]]:
    return [
        {"id": e["id"], "advice": e["advice"], "sources": e["sources"]}
        for e in _entries()
        if all(any(_matches(w, p) for p in v.verdicts) for w in e["when"])
        and not any(_matches(u, p) for u in e.get("unless", ()) for p in v.verdicts)
    ]


def why(p: ProfileVerdict, path: str = "") -> str:
    """One sentence for a (profile, verdict), from its fields. `path` is left out of the reason: it
    would push the reason itself past the cut, and copy a local path into the sentence."""
    who = f"{p.row} ({p.version}, {p.mode})"
    reasons = (n for n in p.notes if not n.startswith(("retry (", "other branch: ")))
    reason = next(reasons, "")
    if path:
        reason = reason.replace(f"{path}: ", "")
    note = f": {cut(reason)}" if reason else "."
    at = f" at byte {p.end_pos}" if p.end_pos is not None else ""
    if p.effect in (Effect.SINK, Effect.UNKNOWN_CALLABLE):
        f = next(
            (f for f in p.findings if f.cls in _HARMFUL), p.findings[0] if p.findings else None
        )
        if f is None:
            did = f"{who} calls a callable outside its allowlist"
        else:
            verb = "imports" if f.via == "GLOBAL" else "calls"
            did = f"{who} {verb} {_name(f)}, {_KIND.get(f.cls, _UNVERIFIED)}"
        if p.outcome is Outcome.COMPLETES:
            return f"{did}, and the load completes."
        if p.outcome is Outcome.UNANALYZABLE:
            return f"{did}. LoaderLens could not model the rest of the load{note}"
        return f"{did}, before the load fails{at}{note}"
    if p.outcome is Outcome.UNANALYZABLE:
        return (
            f"LoaderLens could not model what {who} does with this file, so it is not reported "
            f"as clean{note}"
        )
    safe = p.effect is Effect.SAFE_ONLY
    if p.outcome is Outcome.COMPLETES:
        did = "runs only allowlisted callables" if safe else "calls nothing"
        return f"{who} {did} and the load completes."
    when = "after running only allowlisted callables" if safe else "before any callable runs"
    return f"{who} stops{at} {when}{note}"


def why_finding(f: Finding) -> str:
    """What the callable is and how the stream reaches it, from the finding's fields."""
    text = f"{_name(f)} is {_MEANS.get(f.cls, _UNKNOWN)}. "
    if f.via == "GLOBAL":
        text += f"The loader imports it at byte {f.pos}; nothing in the stream calls it."
    else:
        text += f"{f.via} invokes it at byte {f.pos}."
    return f"{text} Source: {f.source}" if f.source else text


def _name(f: Finding) -> str:
    return dotted(f.module, f.name)
