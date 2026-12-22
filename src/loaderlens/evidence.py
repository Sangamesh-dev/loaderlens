"""How a finding came about, for the report: the opcodes from the global that produced the callable
to the opcode that invoked it, and the resolver's folding steps. Descriptive only: everything here
is read from a finished run, and nothing here feeds a verdict (tests/test_golden.py)."""

from bisect import bisect_left
from collections.abc import Sequence

from loaderlens.decoder import DecodeResult, Op
from loaderlens.resolver import ResolvedCallable
from loaderlens.vm import CallResult, GlobalRef

WINDOW_END = 20  # ops kept at each end of a window longer than both
MAX_STEPS = 20
# shortcut: later findings of one loader carry no window or chain, or a small file with 10,000
# calls would give a report of hundreds of MB; raise it if a real model ever needs more
MAX_DETAILED = 200
_TEXT = 120  # characters of one operand

Row = dict[str, object]


def _short(value: object) -> str:
    """An operand as short printable text. Sliced before repr: an operand can be megabytes."""
    if value is None:
        return ""
    if isinstance(value, tuple):  # GLOBAL, INST: (module, name)
        return " ".join(v if v.isprintable() else repr(v) for v in map(_cut, map(str, value)))
    if isinstance(value, str | bytes):
        head = repr(value[:_TEXT])
        return head if len(value) <= _TEXT else f"{head}... ({len(value)} chars)"
    if isinstance(value, int) and value.bit_length() > 256:  # str() refuses very long ints
        return f"int of {value.bit_length()} bits"
    return _cut(repr(value))


def _cut(text: str) -> str:
    return text if len(text) <= _TEXT else f"{text[:_TEXT]}... ({len(text)} chars)"


def _producer(c: ResolvedCallable) -> ResolvedCallable:
    """The call whose global gave the callee: c itself, or for a call on another call's result,
    the first call back along the chain that names a global."""
    while c.effect.global_pos is None and c.parents:
        c = c.parents[0]
    return c


def ops_window(result: DecodeResult, c: ResolvedCallable) -> tuple[Row, ...]:
    """The decoded ops from the producing global through the invoking op, both flagged in `role`.
    Over 2 * WINDOW_END ops: both ends and one {"skipped": n} row between them. With no global in
    the stream (a persistent id), the window is the last ops up to the invoking one."""

    def index(pos: int) -> int | None:
        i = bisect_left(result.ops, pos, key=lambda op: op.pos)
        return i if i < len(result.ops) and result.ops[i].pos == pos else None

    end = index(c.effect.pos)
    if end is None:
        return ()
    producer = _producer(c)
    at = producer.effect.global_pos
    first = index(at) if at is not None else None
    if first is not None and first > end:
        first = None
    start = first if first is not None else max(0, end - WINDOW_END + 1)

    def row(i: int) -> Row:
        op: Op = result.ops[i]
        role = "+".join(r for r, hit in (("global", i == first), ("invoke", i == end)) if hit)
        arg = _short(op.arg)
        if i == first and op.arg is None:  # STACK_GLOBAL takes its names from the stack
            arg = _short((producer.effect.module, producer.effect.name))
        return {"pos": op.pos, "name": op.name, "arg": arg, "role": role}

    n = end - start + 1
    if n <= 2 * WINDOW_END:
        return tuple(row(i) for i in range(start, end + 1))
    head = [row(i) for i in range(start, start + WINDOW_END)]
    tail = [row(i) for i in range(end - WINDOW_END + 1, end + 1)]
    return (*head, {"skipped": n - 2 * WINDOW_END}, *tail)


def _args(c: ResolvedCallable, number: dict[int, int]) -> str:
    if c.effect.const_args is None:
        return "..."
    out = []
    for a in c.effect.const_args:
        if isinstance(a, GlobalRef):
            out.append(_cut(f"{a.module}.{a.name}"))
        elif isinstance(a, CallResult):
            parent = next((p for p in c.parents if p.index == a.effect_id), None)
            step = number.get(id(parent))
            out.append(f"<step {step}>" if step else "<earlier call>")
        else:
            out.append(_short(a) or "None")
    return ", ".join(out)


def resolution_chain(result: DecodeResult, c: ResolvedCallable) -> tuple[Row, ...]:
    """The resolver's folds that led to c, oldest first, ending with c. Each step has the class and
    the seed citation the resolver gave it. The nearest MAX_STEPS are kept."""
    seen = {id(c)}
    walk = [c]
    for r in walk:  # grows while it is read: every parent, nearest first
        for p in r.parents:
            if id(p) not in seen:
                seen.add(id(p))
                walk.append(p)
    kept = sorted(walk[:MAX_STEPS], key=lambda r: (r.effect.pass_no, r.effect.stream, r.index))
    number = {id(r): i for i, r in enumerate(kept, 1)}
    rows: list[Row] = []
    if len(walk) > MAX_STEPS:
        rows.append({"skipped": len(walk) - MAX_STEPS})
    for r in kept:
        name = f"{r.module}.{r.name}" if r.name else r.module
        row: Row = {"cls": r.cls.value, "source": r.source, "pos": r.effect.pos, "result": None}
        if r is c:
            named = _named(result, c)
            if named != (r.module, r.name) and not named[0].startswith("<"):
                rows.append({"expr": _cut(".".join(named)), **row, "result": _cut(name)})
            rows.append({"expr": _cut(name), **row})
        else:
            folded = _cut(".".join(filter(None, r.result))) if r.result else None
            rows.append({"expr": f"{_cut(name)}({_args(r, number)})", **row, "result": folded})
    return tuple(rows)


def _named(result: DecodeResult, c: ResolvedCallable) -> tuple[str, str]:
    """The callee as the stream spells it, before any Python 2 or alias mapping."""
    ops: Sequence[Op] = result.ops
    at = c.effect.global_pos
    if at is not None:
        i = bisect_left(ops, at, key=lambda op: op.pos)
        if i < len(ops) and ops[i].pos == at and isinstance(ops[i].arg, tuple):
            pair: tuple[str, str] = ops[i].arg  # type: ignore[assignment]
            return pair
    return c.effect.module, c.effect.name
