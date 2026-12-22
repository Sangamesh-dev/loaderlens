"""Callable resolver and classifier: direct sink, known gadget, allowlisted, or unknown.

ADR 0004: classify the resolved callable first, from strings only. Nothing named in a pickle
is imported, looked up or called here; module and name stay strings (tests/test_never_imports.py).
The seed table is data/sinks.toml, every entry cited.
"""

import functools
import re
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from loaderlens.vm import CallEffect, CallResult, GlobalRef

SEEDS = Path(__file__).with_name("data") / "sinks.toml"

# names the loaders map to another module: Python 2 names (pickle.py _compat_pickle with
# fix_imports) and the C modules behind os and pickle
_ALIASES = {
    "posix": "os",
    "nt": "os",
    "__builtin__": "builtins",
    "cPickle": "pickle",
    "copy_reg": "copyreg",
    "_pickle": "pickle",
}
MAX_NAME = 1000  # characters kept of a folded or reported name; longer than any seed
_RESULT = re.compile(r"<result of #(\d+)>")
# the container methods pickle runs on an object it built (load_setitem(s), load_append(s),
# load_additems, load_build): on an instance of a class, they are that class's own methods
_METHODS = {"SETITEM", "SETITEMS", "APPEND", "APPENDS", "ADDITEMS", "BUILD"}


class CallableClass(StrEnum):
    DIRECT_SINK = "direct_sink"
    KNOWN_GADGET = "known_gadget"
    ALLOWLISTED = "allowlisted"
    UNKNOWN = "unknown"


_RANK = {c: i for i, c in enumerate(CallableClass)}  # the order above: most severe first


@dataclass(frozen=True)
class ResolvedCallable:
    effect: CallEffect
    module: str  # normalized; for a folded call, the callee the chain reaches
    name: str
    cls: CallableClass
    source: str | None  # the seed entry's citation; None for UNKNOWN
    # how it was resolved, for the report only (evidence.py): the calls whose results this one
    # uses, what this call folds to, and its index in the run's effects
    parents: tuple["ResolvedCallable", ...] = field(default=(), compare=False, repr=False)
    result: tuple[str, str] | None = field(default=None, compare=False)
    index: int = field(default=-1, compare=False)


def normalize(module: str, name: str) -> tuple[str, str]:
    return _ALIASES.get(module, module), name


def load_seed_entries() -> list[dict[str, str | bool]]:
    entries: list[dict[str, str | bool]] = tomllib.loads(SEEDS.read_text(encoding="utf-8"))["entry"]
    return entries


@functools.cache
def _seeds() -> tuple[dict[str, str | bool], ...]:
    return tuple(load_seed_entries())  # the file is read once per process


@functools.cache
def _index() -> dict[str, tuple[CallableClass, str]]:
    return {
        f"{e['module']}.{e['name']}": (CallableClass(str(e["class"])), str(e["source"]))
        for e in _seeds()
    }


@functools.cache
def _classes() -> frozenset[str]:
    """Allowlisted entries marked `instance = true`: classes, so calling one returns an
    instance whose container methods are the class's own."""
    return frozenset(
        f"{e['module']}.{e['name']}"
        for e in _seeds()
        if e.get("instance") is True and e["class"] == CallableClass.ALLOWLISTED
    )


@functools.cache
def _longest() -> int:
    return max(map(len, _index()))


def elide(name: str) -> str:
    """A name of at most MAX_NAME characters: both ends of a longer one. classify_name reads only
    the ends, so the class is the same, and a chain of n folds stays n small strings."""
    if len(name) <= MAX_NAME:
        return name
    return f"{name[: MAX_NAME // 2 - 1]}\u2026{name[-MAX_NAME // 2 :]}"


def _key(module: str, name: str) -> str:
    """The dotted path to look up in the seed table, or "" for one longer than any seed."""
    return f"{module}.{name}" if len(module) + len(name) < _longest() else ""


def classify_name(module: str, name: str) -> tuple[CallableClass, str | None]:
    """The full dotted path, and for a dotted qualname also its final attribute on the part
    before it ("x", "os.system" -> os.system) and each prefix that is a sink or gadget
    ("builtins", "eval.__call__" -> builtins.eval): the more severe class wins."""
    module, name = normalize(module, name)
    # no seed is longer than cap - 1, so only the two ends of a longer path can match one: a file
    # can build a name of any length, and rebuilding each of its prefixes was cubic work per file
    cap = _longest() + 1
    head = f"{module[:cap]}.{name[:cap]}"[:cap]  # the first cap characters of the full path
    keys = [head]  # a longer path's head is longer than any seed, so it matches none
    parts = name[-2 * cap :].split(".")  # a first part cut short here is too long to match
    if len(parts) > 1:
        keys.append(".".join(normalize(parts[-2], parts[-1])))
    hits = [_index()[k] for k in keys if k in _index()]
    for i, ch in enumerate(head):  # an attribute of a sink or gadget reaches it (not of a safe one)
        hit = _index().get(head[:i]) if ch == "." else None
        if hit and hit[0] in (CallableClass.DIRECT_SINK, CallableClass.KNOWN_GADGET):
            hits.append(hit)
    if not hits:
        return CallableClass.UNKNOWN, None
    return min(hits, key=lambda h: _RANK[h[0]])


# what a call returns, where its constant args tell: a module ("os", "") or an attribute
_Folded = tuple[str, str]


def _returns(
    module: str, name: str, args: tuple[object, ...] | None, done: list[_Folded | None]
) -> _Folded | None:
    if not args:
        return None
    key = _key(module, name)
    if key in ("builtins.__import__", "importlib.import_module") and len(args) == 1:
        target = args[0]
        if not isinstance(target, str) or not target or target.startswith("."):
            return None
        # __import__("a.b") returns the top package a; import_module("a.b") returns a.b
        return (target.partition(".")[0] if key == "builtins.__import__" else target), ""
    if key == "builtins.getattr" and len(args) == 2:
        obj, attr = args
        if not isinstance(attr, str):
            return None
        attr = elide(attr)
        if isinstance(obj, GlobalRef):
            return normalize(obj.module, elide(f"{elide(obj.name)}.{attr}"))
        if isinstance(obj, CallResult):
            if obj.instance_of:  # an instance: the attribute is its class's
                return obj.instance_of[0], elide(f"{elide(obj.instance_of[1])}.{attr}")
            owner = done[obj.effect_id] if obj.effect_id < len(done) else None
            if owner:
                return owner[0], elide(f"{owner[1]}.{attr}") if owner[1] else attr
    return None


def resolve(effects: Sequence[CallEffect]) -> tuple[ResolvedCallable, ...]:
    """Classify each effect of one VM run (effects as VMResult.effects gives them, so
    `<result of #k>` names effects[k]). A call on a folded getattr/__import__ result is
    classified as the callee the chain reaches; anything unfoldable stays UNKNOWN."""
    done: list[_Folded | None] = []
    made: list[tuple[str, str] | None] = []  # the allowlisted class an effect instantiated
    out: list[ResolvedCallable] = []
    for e in effects:
        module, name = e.module, e.name
        parents = []
        # a callee named by the stream has a global_pos, however much its name looks like a result
        m = _RESULT.fullmatch(module) if e.global_pos is None else None
        if m and int(m[1]) < len(done):
            k = int(m[1])
            parents.append(out[k])
            target = done[k]
            if target and target[1]:  # calling a module is no call; it stays unknown
                module, name = target
            elif e.via in _METHODS and (made_k := made[k]):
                module, name = made_k
        module, name = normalize(module, name)
        cls, source = classify_name(module, name)
        result = _returns(module, name, e.const_args, done)
        obj = e.const_args[0] if result and e.const_args else None
        if isinstance(obj, CallResult) and obj.effect_id < len(out):
            parents.append(out[obj.effect_id])
        out.append(ResolvedCallable(e, module, name, cls, source, tuple(parents), result, len(out)))
        done.append(result)
        calls = e.via in ("REDUCE", "INST", "OBJ") and _key(module, name) in _classes()
        made.append((module, name) if calls else None)
    return tuple(out)


def classify(effect: CallEffect) -> ResolvedCallable:
    return resolve([effect])[0]
