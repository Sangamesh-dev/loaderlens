"""Loader profiles (PLAN Task 5): one LoaderProfile per docs/LOADER_MATRIX.md row x version x
mode, read from the cited data/profiles.toml, and evaluate(), which turns a container's decoded
streams into the (effect, outcome) that profile's loader reaches (ADR 0001, amended).

Only effects before the loader's raise count. A pickle-machine profile runs the VM in its
flavour; a weights-only profile runs the model of torch's weights-only VM. P1 (pandas) adds a
second, pure-Python pass when pass 1 may raise one of its retry types; when that cannot be
decided statically, both branches are returned and evaluate() reports the worse.
"""

import _compat_pickle
import functools
import tomllib
from bisect import bisect_left
from dataclasses import dataclass, replace
from pathlib import Path

from loaderlens.budget import MAX_NAME, Budget, BudgetExceeded, elide
from loaderlens.containers import PickleStream, TorchZip
from loaderlens.decoder import DecodeResult, StopReason
from loaderlens.evidence import MAX_DETAILED, ops_window, resolution_chain
from loaderlens.resolver import (
    CallableClass,
    ResolvedCallable,
    classify_name,
    normalize,
    resolve,
)
from loaderlens.verdict import Effect, Finding, Outcome, ProfileVerdict, severity
from loaderlens.vm import CallEffect, CallResult, GlobalRef, Limits, VMResult, run_streams
from loaderlens.weights_only import Item, StorageReader, WeightsOnly, id_cost, storage_id
from loaderlens.weights_only import run as run_weights_only

DATA = Path(__file__).with_name("data") / "profiles.toml"
_IDENTITY = {"key", "row", "version", "mode", "sources"}
_HARMFUL = (CallableClass.DIRECT_SINK, CallableClass.KNOWN_GADGET)
# the opcodes that call persistent_load; a GLOBAL may name a module that too
_PERSID = ("PERSID", "BINPERSID")
# budget steps per callable: roughly what each costs next to one VM step
_RESOLVE, _LOOKUP, _FINDING = 4, 2, 10
_MAX_NAMED = 20  # names listed in one note
_NO_PERSISTENT_LOAD = (
    "UnpicklingError: A load persistent id instruction was encountered, "
    "but no persistent_load function was specified."
)


@dataclass(frozen=True)
class LoaderProfile:
    key: str
    row: str
    version: str
    mode: str
    container: str  # "torch_zip" | "raw"
    machine: str  # "weights_only" | "pickle"
    persistent_load: str  # "torch_storage": torch's own storage reader | "none": none is set
    sources: dict[str, str]
    toml_fields: frozenset[str]
    torchscript: str | None = None  # "raise" | "jit_load"
    passes: tuple[str, ...] = ()  # VM flavours, in order
    retry_on: tuple[str, ...] = ()  # exception types that start the next pass
    remap: dict[tuple[str, str], tuple[str, str]] | None = None  # pass 2 find_class rewrite
    weights_only: WeightsOnly | None = None
    storage_reader: StorageReader | None = None  # torch's persistent_load (T1, T2, T8)
    compressed_extensions: tuple[str, ...] = ()  # P1: names pandas decompresses first

    def fields(self) -> set[str]:
        return set(self.toml_fields)


@dataclass(frozen=True)
class Branch:
    effect: Effect
    outcome: Outcome
    notes: tuple[str, ...]
    callables: tuple[ResolvedCallable, ...]  # the effects that run before the outcome
    end_pos: int | None = None  # the op it raises or stops at, for the report


def _pairs(rows: list[list[str]]) -> dict[tuple[str, str], tuple[str, str]]:
    return {(a, b): (c, d) for a, b, c, d in rows}


@functools.cache
def load_profiles() -> dict[str, LoaderProfile]:
    doc = tomllib.loads(DATA.read_text(encoding="utf-8"))
    mapping = doc["torch_name_mapping"]
    specs = {
        name: WeightsOnly(
            name=name,
            opcodes=frozenset(t["opcodes"]),
            blocked_modules=frozenset(t["blocked_modules"]),
            allowed=frozenset(t["allowed_globals"]),
            user_allowed=frozenset(t["user_allowed"]),
            dtensor_globals=frozenset(t["dtensor_globals"]),
            name_mapping=t["name_mapping"],
            builtins_shown=t["builtins_shown"],
            newobj_allowlist=t["newobj_allowlist"],
            build_allowlist=t["build_allowlist"],
            setitem_check=t["setitem_check"],
            persid_rejects=t["persid_rejects"],
            persid_not_tuple=t["persid_not_tuple"],
            persid_typename_shown=t["persid_typename_shown"],
            encoding=t["encoding"],
            import_mapping=mapping["import_mapping"],
            name_map=_pairs(mapping["name_mapping"]),
            sources=t["sources"],
            toml_fields=frozenset(t) - {"sources"},
        )
        for name, t in doc["weights_only"].items()
    }
    readers = {
        name: StorageReader(frozenset(t["legacy_names"]), frozenset(t["untyped"]), t["sources"])
        for name, t in doc["storage_reader"].items()
    }
    out = {}
    for p in doc["profile"]:
        remap = doc["remap"][p["remap"]]["map"] if "remap" in p else None
        out[p["key"]] = LoaderProfile(
            key=p["key"],
            row=p["row"],
            version=p["version"],
            mode=p["mode"],
            container=p["container"],
            machine=p["machine"],
            persistent_load=p["persistent_load"],
            sources=p["sources"],
            toml_fields=frozenset(p) - _IDENTITY,
            torchscript=p.get("torchscript"),
            passes=tuple(p.get("passes", ())),
            retry_on=tuple(p.get("retry_on", ())),
            remap=_pairs(remap) if remap else None,
            weights_only=specs[p["weights_only"]] if "weights_only" in p else None,
            storage_reader=readers[p["storage_reader"]] if "storage_reader" in p else None,
            compressed_extensions=tuple(p.get("compressed_extensions", ())),
        )
    return out


def _effect(callables: tuple[ResolvedCallable, ...]) -> Effect:
    classes = {c.cls for c in callables}
    if classes & set(_HARMFUL):
        return Effect.SINK
    if CallableClass.UNKNOWN in classes:
        return Effect.UNKNOWN_CALLABLE
    return Effect.SAFE_ONLY if classes else Effect.NONE


def _branch(
    callables: tuple[ResolvedCallable, ...],
    end: str,
    notes: tuple[str, ...],
    end_pos: int | None = None,
) -> Branch:
    effect = _effect(callables)
    if end == "unanalyzable":
        outcome = Outcome.UNANALYZABLE
    elif end == "raise":  # blocked: nothing outside the allowlist ran before the raise
        safe = effect in (Effect.NONE, Effect.SAFE_ONLY)
        outcome = Outcome.BLOCKED_BY_LOADER if safe else Outcome.RAISES_AFTER_EFFECTS
    else:
        outcome = Outcome.COMPLETES
    return Branch(effect, outcome, notes, callables, end_pos)


def _records(container: TorchZip | PickleStream) -> frozenset[str]:
    """The zip's record names, lowercased and relative to data.pkl's prefix (torch's reader
    finds records case-insensitively: LOADER_MATRIX "Observed")."""
    if not isinstance(container, TorchZip):
        return frozenset()
    prefix = (container.stream.member or "").rpartition("/")[0] + "/"
    return frozenset(r[len(prefix) :].lower() for r in container.records if r.startswith(prefix))


def _items(const_args: tuple[object, ...] | None) -> tuple[Item, ...] | None:
    if const_args is None:
        return None
    return tuple(
        ("global", a.module, a.name)
        if isinstance(a, GlobalRef)
        else ("other",)
        if isinstance(a, CallResult)
        else ("const", a)
        for a in const_args
    )


def _reader(profile: LoaderProfile, accepted: bool) -> tuple[CallableClass, str]:
    """A persistent_load effect: torch's own reader when the id is one it accepts."""
    source = profile.sources["storage_reader"]
    return (CallableClass.ALLOWLISTED if accepted else CallableClass.UNKNOWN), source


def _weights_only(
    profile: LoaderProfile,
    results: list[DecodeResult],
    records: frozenset[str],
    budget: Budget,
) -> Branch:
    spec = profile.weights_only
    assert spec is not None and len(results) == 1  # torch reads one data.pkl
    with budget.part(3, 4) as b:  # the rest is for reporting what the run found
        run = run_weights_only(spec, results[0], profile.storage_reader, records, b)
    callables = []
    for module, name, via, pos in budget.take(run.calls, _RESOLVE):
        effect = CallEffect(module, name, via, pos, None, 0, 1)  # type: ignore[arg-type]
        cls, source = classify_name(module, name)
        if via in _PERSID:
            cls, source = _reader(profile, pos in run.trusted)
        elif cls not in _HARMFUL:  # it passed the loader's own allowlist
            cls, source = CallableClass.ALLOWLISTED, spec.sources["allowed_globals"]
        callables.append(ResolvedCallable(effect, module, name, cls, source))
    if run.unanalyzable:
        return _branch(tuple(callables), "unanalyzable", (run.unanalyzable,))
    if run.raised:
        exc, message, pos = run.raised
        return _branch(tuple(callables), "raise", (f"{exc}: {message}",), pos)
    return _branch(tuple(callables), "complete", ())


def _classified(
    profile: LoaderProfile,
    effects: tuple[CallEffect, ...],
    records: frozenset[str],
    lookups: tuple[CallEffect, ...],
    budget: Budget,
) -> tuple[list[ResolvedCallable], tuple[int, str] | None]:
    """The resolved effects with the uncalled lookups (UNKNOWN: an import) in stream order, and
    (index, note) of the first certain raise in torch's reader."""
    out: list[ResolvedCallable] = []
    raised: tuple[int, str] | None = None
    reader = profile.storage_reader
    imports = [ResolvedCallable(e, e.module, e.name, CallableClass.UNKNOWN, None) for e in lookups]
    merged = sorted([*resolve(effects), *imports], key=lambda r: (r.effect.stream, r.effect.pos))
    ids: dict[int, tuple[bool, tuple[str, str] | None]] = {}  # one id can serve many loads
    with budget.part(1, 2) as b:  # the rest is for reporting the findings
        for r in merged:
            if r.effect.via in _PERSID and reader:
                args = r.effect.const_args
                if id(args) not in ids:
                    items = _items(args)
                    try:
                        b.spend(id_cost(items))
                        ids[id(args)] = storage_id(items, reader, True, records)
                    except BudgetExceeded:  # unread, so not accepted; later calls are still listed
                        ids[id(args)] = (False, None)
                accepted, certain = ids[id(args)]
                cls, source = _reader(profile, accepted)
                r = replace(r, cls=cls, source=source)
                if certain:
                    raised = (len(out), f"{certain[0]}: {certain[1]}")
                    out.append(r)
                    break  # nothing after it runs
            out.append(r)
    return out, raised


def _end(
    profile: LoaderProfile,
    flavour: str,
    res: VMResult,
    callables: list[ResolvedCallable],
    raised: tuple[int, str] | None = None,
) -> tuple[tuple[ResolvedCallable, ...], str, tuple[str, ...], bool, int | None]:
    """(callables before the end, "complete"|"raise"|"unanalyzable", notes, may be a retry type,
    offset of the op it ends at when it does not complete)"""
    if raised:  # torch's reader raised: the effect at that index ran, nothing after it
        i, note = raised
        return tuple(callables[: i + 1]), "raise", (note,), False, callables[i].effect.pos
    if profile.persistent_load == "none":
        for i, c in enumerate(callables):
            if c.effect.via in _PERSID:  # C _pickle: no persistent_load set
                return tuple(callables[:i]), "raise", (_NO_PERSISTENT_LOAD,), False, c.effect.pos
    if res.stop is None:
        return tuple(callables), "complete", (), False, None
    if res.stop is StopReason.MALFORMED:  # the real unpickler raises; its type is not modelled
        return tuple(callables), "raise", (f"{flavour} raises: {res.error}",), True, res.stop_pos
    note = f"{res.stop.name}: {res.error}"
    return tuple(callables), "unanalyzable", (note,), False, res.stop_pos


def _fix_imports(module: str, name: str) -> tuple[str, str]:
    """The base find_class below protocol 3 (fix_imports=True: _pickle.c, Lib/pickle.py)."""
    if (module, name) in _compat_pickle.NAME_MAPPING:
        return _compat_pickle.NAME_MAPPING[(module, name)]
    return _compat_pickle.IMPORT_MAPPING.get(module, module), name


def _protocols(result: DecodeResult) -> list[tuple[int, int]]:
    return [(op.pos, op.arg) for op in result.ops if op.name == "PROTO"]  # type: ignore[misc]


def _proto_at(protos: list[tuple[int, int]], pos: int) -> int:
    """The unpickler's protocol when it reaches pos: 0 until a PROTO sets it."""
    i = bisect_left(protos, (pos,))
    return protos[i - 1][1] if i else 0


def _lookup_is_safe(profile: LoaderProfile, module: str, name: str) -> bool:
    """A find_class whose import and getattr run nothing unknown: a name the seed table knows
    (a lookup alone calls nothing), or a storage name torch's find_class answers itself."""
    reader = profile.storage_reader
    if reader and (
        name in reader.legacy_names or f"{elide(module)}.{elide(name)}" in reader.untyped
    ):
        return True  # StorageType(name), or torch.storage, which torch has imported
    return classify_name(*normalize(module, name))[0] is not CallableClass.UNKNOWN


def _pass(
    profile: LoaderProfile,
    results: list[DecodeResult],
    n: int,
    records: frozenset[str],
    budget: Budget,
) -> tuple[VMResult, list[ResolvedCallable], tuple[int, str] | None]:
    with budget.part(3, 4) as b:  # the rest is for resolving and reporting what the run found
        res = run_streams(results, profile.passes[n], Limits(), budget=b)  # type: ignore[arg-type]
    called = {e.global_pos for e in res.effects if e.global_pos is not None}
    # find_class imports the module even when nothing calls what it returns.
    # shortcut: positions are per stream, so this assumes one stream (true of T1-T8 and P1)
    looked_up = tuple(
        CallEffect(ref.module, ref.name, "GLOBAL", ref.pos, ref.pos, 0, n + 1)
        for ref in res.globals
        if ref.pos not in called
    )
    remap = (profile.remap or {}) if n else {}
    protos = [_protocols(r) for r in results]

    def found(e: CallEffect) -> CallEffect:
        """The callee the loader's find_class reaches: profile remap, then fix_imports."""
        m, nm = remap.get((e.module, e.name), (e.module, e.name))
        if e.global_pos is not None and _proto_at(protos[e.stream], e.global_pos) < 3:
            m, nm = _fix_imports(m, nm)
        return replace(e, module=m, name=nm, pass_no=n + 1)

    effects = tuple(found(e) for e in budget.take(res.effects, _RESOLVE))
    lookups = tuple(
        e
        for e in map(found, budget.take(looked_up, _RESOLVE))
        if not _lookup_is_safe(profile, e.module, e.name)
    )
    return res, *_classified(profile, effects, records, lookups, budget)


def _pickle(
    profile: LoaderProfile,
    results: list[DecodeResult],
    records: frozenset[str],
    budget: Budget,
) -> list[Branch]:
    with budget.part(1, len(profile.passes)) as b:
        res1, c1, raised1 = _pass(profile, results, 0, records, b)
    before1, end1, notes1, retryable, at1 = _end(profile, profile.passes[0], res1, c1, raised1)
    out = [_branch(before1, end1, notes1, at1)]
    if len(profile.passes) < 2 or end1 == "unanalyzable":
        return out
    remap = profile.remap or {}
    undecidable = [
        elide(f"{elide(g.module)}.{elide(g.name)}")
        for g in budget.take(res1.globals, _LOOKUP)
        if classify_name(g.module, g.name)[0] is CallableClass.UNKNOWN
        or (g.module, g.name) in remap
    ]
    if not (end1 == "raise" and retryable) and not undecidable:
        return out
    why = (
        f"pass 1 may raise one of {', '.join(profile.retry_on)}"
        if end1 == "raise"
        else f"stage-1 resolution undecidable: {', '.join(undecidable[:_MAX_NAMED])}"
    )
    if end1 != "raise" and len(undecidable) > _MAX_NAMED:
        why += f", ... ({len(undecidable)} names)"
    res2, c2, raised2 = _pass(profile, results, 1, records, budget)
    before2, end2, notes2, _, at2 = _end(profile, profile.passes[1], res2, c2, raised2)
    retried = before1 if end1 == "raise" else tuple(c1)  # an import may fail at any lookup
    out.append(_branch(retried + before2, end2, (f"retry ({why})", *notes2), at2))
    return out


def branches(
    profile: LoaderProfile,
    container: TorchZip | PickleStream,
    decode_results: list[DecodeResult],
    budget: Budget | None = None,
) -> list[Branch]:
    """Every way this profile's loader can go on these streams (one, or two for P1)."""
    budget = budget or Budget()
    if profile.container == "torch_zip":
        if not isinstance(container, TorchZip):
            raise ValueError(f"{profile.key} reads a torch zip")
        if container.is_torchscript:
            if profile.torchscript == "raise":
                note = "RuntimeError: Cannot use ``weights_only=True`` with TorchScript archives"
                return [_branch((), "raise", (note,))]
            return [_branch((), "unanalyzable", ("dispatched to torch.jit.load: not modelled",))]
    records = _records(container)
    if profile.machine == "weights_only":
        return [_weights_only(profile, decode_results, records, budget)]
    return _pickle(profile, decode_results, records, budget)


def evaluate(
    profile: LoaderProfile,
    container: TorchZip | PickleStream,
    decode_results: list[DecodeResult],
    budget: Budget | None = None,
) -> ProfileVerdict:
    budget = budget or Budget()
    bs = branches(profile, container, decode_results, budget)
    # worst severity, then the branch that reached more callables: when two branches tie (e.g. P1's
    # C pass raises after a sink while the Python retry runs more and completes), the fuller branch
    # is what really ran, so its outcome and its findings are the ones to report.
    worst = max(bs, key=lambda b: (severity(b.effect, b.outcome), len(b.callables)))
    notes = worst.notes
    if len(bs) > 1:
        others = [f"other branch: {b.effect.value}/{b.outcome.value}" for b in bs if b is not worst]
        notes = (*notes, *others)
    member = container.stream.member if isinstance(container, TorchZip) else container.member
    outside = [c for c in worst.callables if c.cls is not CallableClass.ALLOWLISTED]
    # sinks first, so padding calls cannot push a sink's evidence past the cap
    by_class = sorted(range(len(outside)), key=lambda i: outside[i].cls not in _HARMFUL)
    detailed = set(by_class[:MAX_DETAILED])
    kept = set(detailed)
    try:
        for i in by_class:  # long names cost more: one name in the file can fill every finding
            c = outside[i]
            budget.spend(_FINDING + (min(len(c.module) + len(c.name), 2 * MAX_NAME) >> 4))
            kept.add(i)
    except BudgetExceeded:
        pass  # budget.exceeded says so below
    findings = tuple(
        Finding(
            elide(c.module),
            elide(c.name),
            c.cls.value,
            c.effect.via,
            c.effect.pos,
            member,
            c.effect.pass_no,
            c.source,
            ops_window(decode_results[c.effect.stream], c) if i in detailed else (),
            resolution_chain(decode_results[c.effect.stream], c) if i in detailed else (),
        )
        for i, c in enumerate(outside)
        if i in kept
    )
    outcome = worst.outcome
    if budget.exceeded:  # wherever it ran out, something was not analysed
        outcome = Outcome.UNANALYZABLE
        note = f"{StopReason.BUDGET.name}: {budget.message}"
        notes = (note, *(n for n in notes if n != note))
    return ProfileVerdict(
        profile.key,
        profile.row,
        profile.version,
        profile.mode,
        worst.effect,
        outcome,
        tuple(map(elide, notes)),
        findings,
        worst.end_pos,
    )
