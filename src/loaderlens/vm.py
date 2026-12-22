"""Non-executing symbolic pickle VM: runs decoder output the way pickle._Unpickler (py_unpickler) or
C _pickle (c_pickle) would, without importing, resolving or calling anything. Module and name
stay strings. Every invocation the real unpickler would make becomes a CallEffect; every raise it
would make stops the run (MALFORMED) at that op; anything not modelled stops UNMODELLED_OPCODE.
Semantics follow Lib/pickle.py and Modules/_pickle.c at CPython v3.12.10 and are checked by the
recorder oracle in tests/test_vm_oracle.py.
"""

import pickletools
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Literal

from loaderlens import literals
from loaderlens.budget import Budget, BudgetExceeded
from loaderlens.decoder import DecodeResult, Op, StopReason, number_cost

Flavour = Literal["c_pickle", "py_unpickler"]
Via = Literal[
    "REDUCE",
    "NEWOBJ",
    "NEWOBJ_EX",
    "BUILD",
    "INST",
    "OBJ",
    "EXT",
    "PERSID",
    "BINPERSID",
    "APPEND",
    "APPENDS",
    "SETITEM",
    "SETITEMS",
    "ADDITEMS",
    "HASH",  # __hash__ of a dict key or set item
    "EQ",  # __eq__ when such a key collides with an earlier one
    "PROTOCOL",  # __iter__/__len__/keys/__bool__/items: py unpacking *args/**kwargs, BUILD state
    "GLOBAL",  # find_class alone: an import and a getattr, nothing called (profiles, not the VM)
]
DYNAMIC = "<dynamic>"


@dataclass(frozen=True)
class Limits:
    max_stack: int = 100_000  # items on the stack, all mark frames together
    max_memo: int = 100_000  # memo indices 0..max_memo-1 (so also the entry count)
    max_marks: int = 10_000  # open MARKs
    max_nesting: int = 1_000  # container depth, measured when a container is built or extended
    max_effects: int = 10_000
    max_compares: int = 1_000_000  # dict/set key comparisons: they grow quadratically


@dataclass(frozen=True)
class Const:
    value: object


@dataclass(frozen=True)
class GlobalRef:
    module: str  # as named in the stream, or "<dynamic>", or "ext:<code>"
    name: str
    pos: int


@dataclass(frozen=True)
class CallResult:
    effect_id: int
    # set when the result is an instance made through cls.__new__ (NEWOBJ, NEWOBJ_EX, OBJ/INST
    # without args): its methods (__setstate__, append, ...) are its class's
    instance_of: tuple[str, str, int | None] | None = None


@dataclass(eq=False)
class Container:  # mutable and shared by identity, like the real list/dict the memo points at
    kind: Literal["list", "dict", "tuple", "set", "frozenset"]
    size: int
    depth: int
    items: list["Value"] = field(default_factory=list)  # tuple items; dict/set/frozenset keys
    hot: list["Value"] = field(default_factory=list)  # the keys that can run code in a compare
    has_obj: bool = False  # a tuple/frozenset holding an object: hashing or comparing runs code
    # _const_args of a tuple, kept: one wide tuple can be the arguments of thousands of calls
    const_args: "tuple[object, ...] | None | Literal[False]" = False


Value = Const | GlobalRef | CallResult | Container


@dataclass(frozen=True)
class CallEffect:
    module: str
    name: str
    via: Via
    pos: int  # offset of the invoking opcode
    global_pos: int | None  # offset of the GLOBAL/STACK_GLOBAL/EXT that produced the callee
    # HASH/EQ name the key object itself: the method that runs is its type's
    stream: int
    pass_no: int
    # the positional args when each is a str/int/bytes constant or an object reference
    # (GlobalRef, CallResult), for the resolver to fold constant getattr chains; else None
    const_args: tuple[object, ...] | None = None


@dataclass(frozen=True)
class VMResult:
    effects: tuple[CallEffect, ...]
    stop: StopReason | None  # None: every stream reached STOP and was fully modelled
    stop_pos: int | None
    globals: tuple[GlobalRef, ...] = ()  # every find_class the loader would make, in order
    error: str | None = None


class _Halt(Exception):
    def __init__(self, reason: StopReason, pos: int, message: str) -> None:
        super().__init__(message)
        self.reason, self.pos = reason, pos


_CONSTS = {
    "INT",
    "BININT",
    "BININT1",
    "BININT2",
    "LONG",
    "LONG1",
    "LONG4",
    "BINBYTES",
    "SHORT_BINBYTES",
    "BINBYTES8",
    "BYTEARRAY8",
    "UNICODE",
    "SHORT_BINUNICODE",
    "BINUNICODE",
    "BINUNICODE8",
    "FLOAT",
    "BINFLOAT",
}
_STRINGS = {"STRING", "BINSTRING", "SHORT_BINSTRING"}  # decoded by the loader's `encoding`
_FIXED = {"NONE": None, "NEWTRUE": True, "NEWFALSE": False}
_EMPTY = {"EMPTY_LIST": "list", "EMPTY_TUPLE": "tuple", "EMPTY_DICT": "dict", "EMPTY_SET": "set"}
_MEMO_PUT = {"PUT", "BINPUT", "LONG_BINPUT"}
_MEMO_GET = {"GET", "BINGET", "LONG_BINGET"}
NOT_MODELLED = frozenset({"NEXT_BUFFER", "READONLY_BUFFER"})  # decode() stops before them
MODELLED = frozenset(op.name for op in pickletools.opcodes) - NOT_MODELLED


def _label(v: Value) -> tuple[str, str, int | None]:
    """The callee an invocation on v reaches: v itself, or for an instance, its class."""
    if isinstance(v, GlobalRef):
        return v.module, v.name, v.pos
    assert isinstance(v, CallResult)
    return v.instance_of or (f"<result of #{v.effect_id}>", "", None)


def _const_args(args: "Value | list[Value]") -> tuple[object, ...] | None:
    if isinstance(args, Container):
        if args.kind != "tuple" or len(args.items) != args.size:
            return None
        if args.const_args is False:
            args.const_args = _const_args(args.items)
        return args.const_args
    if not isinstance(args, list):
        return None
    out: list[object] = []
    for v in args:
        if isinstance(v, GlobalRef | CallResult):
            out.append(v)
        elif isinstance(v, Const) and type(v.value) in (str, int, bytes):
            out.append(v.value)
        else:
            return None
    return tuple(out)


def _is_object(v: Value) -> bool:  # anything the stream can't tell the type of
    return isinstance(v, GlobalRef | CallResult)


def _bulk(value: object) -> int:
    """Extra budget steps for comparing a constant: an operand can be megabytes."""
    if isinstance(value, str | bytes | bytearray):
        return len(value) >> 12
    return value.bit_length() >> 15 if isinstance(value, int) else 0


def _code(v: Value) -> bool:
    """Whether hashing or comparing v can run code the stream chose."""
    return _is_object(v) or (isinstance(v, Container) and v.has_obj)


def _empty(v: Value) -> bool | None:
    """True/False if v's truthiness is known, None if it is not."""
    if isinstance(v, Const):
        return not v.value
    if isinstance(v, Container):
        return v.size == 0
    return None


class _Machine:
    def __init__(self, flavour: Flavour, limits: Limits, pass_no: int, budget: Budget) -> None:
        self.flavour, self.limits, self.pass_no = flavour, limits, pass_no
        self.budget = budget
        self.effects: list[CallEffect] = []
        self.compares = 0
        self.globals: list[GlobalRef] = []

    # -- stack ----------------------------------------------------------------------------
    def _floor(self) -> int:
        return self.marks[-1] if self.marks else 0

    def pop(self) -> Value:
        if len(self.stack) <= self._floor():
            raise self._malformed("stack underflow")
        return self.stack.pop()

    def top(self) -> Value:
        if len(self.stack) <= self._floor():
            raise self._malformed("stack underflow")
        return self.stack[-1]

    def pop_mark(self) -> list[Value]:
        if not self.marks:
            raise self._malformed("no MARK")
        floor = self.marks.pop()
        items = self.stack[floor:]
        del self.stack[floor:]
        return items

    def push(self, v: Value) -> None:
        self.stack.append(v)
        if len(self.stack) > self.limits.max_stack:
            raise _Halt(StopReason.LIMIT_EXCEEDED, self.op.pos, "max_stack")

    def _malformed(self, message: str) -> _Halt:
        return _Halt(StopReason.MALFORMED, self.op.pos, f"{self.op.name}: {message}")

    def _unmodelled(self, message: str) -> _Halt:
        return _Halt(StopReason.UNMODELLED_OPCODE, self.op.pos, f"{self.op.name}: {message}")

    def _container(self, kind: str, items: Sequence[Value]) -> Container:
        depth = 1 + max((i.depth for i in items if isinstance(i, Container)), default=0)
        if depth > self.limits.max_nesting:
            raise _Halt(StopReason.LIMIT_EXCEEDED, self.op.pos, "max_nesting")
        return Container(kind, len(items), depth)  # type: ignore[arg-type]

    def _work(self) -> None:
        self.budget.spend()
        self.compares += 1
        if self.compares > self.limits.max_compares:
            raise _Halt(StopReason.LIMIT_EXCEEDED, self.op.pos, "max_compares")

    def _objects(self, v: Value) -> list[Value]:
        """The objects inside v that hashing or comparing it can reach (tuple and frozenset
        items), in order. The same tuple is visited each time it occurs, as CPython does."""
        out, todo = [], [v]
        while todo:
            x = todo.pop()
            if _is_object(x):
                out.append(x)
            elif isinstance(x, Container) and x.kind in ("tuple", "frozenset"):
                self.budget.spend(1 + len(x.items))
                todo.extend(reversed(x.items))
        return out

    def _hash(self, v: Value) -> None:
        """hash(v) as CPython computes it: objects run __hash__, unhashable values raise."""
        todo = [v]
        while todo:
            x = todo.pop()
            if _is_object(x):
                self.effect(_label(x), "HASH")
            elif isinstance(x, Container):
                if x.kind == "tuple":
                    self.budget.spend(1 + len(x.items))
                    todo.extend(reversed(x.items))  # a tuple hashes its items in order
                elif x.kind != "frozenset":  # a frozenset reuses its items' stored hashes
                    raise self._malformed(f"unhashable type: {x.kind}")
            elif isinstance(x, Const) and isinstance(x.value, bytearray):
                raise self._malformed("unhashable type: bytearray")

    def _eq(self, a: Value, b: Value) -> bool | None:
        """a == b for colliding keys: True/False when known, None when an object decides.
        An object's __eq__ runs (a's first, then b's after NotImplemented); tuples compare item
        by item and stop at the first item known to differ."""
        pairs, decided_by_object, lengths_differ = [(a, b)], False, False
        while pairs:
            x, y = pairs.pop()
            self._work()
            if x is y:
                continue  # PyObject_RichCompareBool: identity first
            if _is_object(x) or _is_object(y):
                for o in (x, y):
                    if _is_object(o):
                        self.effect(_label(o), "EQ")
                decided_by_object = True
            elif isinstance(x, Const) and isinstance(y, Const):
                self.budget.spend(_bulk(x.value))
                if x.value != y.value:
                    return False
            elif isinstance(x, Container) and isinstance(y, Container) and x.kind == y.kind:
                if x.kind == "tuple":
                    self.budget.spend(len(x.items))
                    pairs.extend(reversed(list(zip(x.items, y.items, strict=False))))
                    lengths_differ |= len(x.items) != len(y.items)
                elif x.has_obj or y.has_obj:  # frozenset == frozenset: a subset check
                    raise self._unmodelled("comparing frozensets that hold objects")
                else:
                    decided_by_object = True  # constants only: no code, equality not tracked
            else:
                return False  # different types and no object: never equal, no code
        return None if decided_by_object else not lengths_differ

    def _insert(self, c: Container, key: Value) -> None:
        """Add key to dict/set/frozenset c as CPython does: hash it, then compare it with every
        earlier key it may collide with (the stream's objects choose their own hashes)."""
        self._hash(key)
        hot = _code(key)
        for e in c.items if hot else c.hot:
            self._work()
            if e is key or self._eq(e, key):
                return  # found: probing stops
        c.items.append(key)
        if hot:
            c.hot.append(key)

    def _grow(self, c: Container, items: Sequence[Value]) -> None:
        grown = self._container(c.kind, items)
        c.size += len(items)
        c.depth = max(c.depth, grown.depth)

    # -- effects --------------------------------------------------------------------------
    def effect(
        self,
        callee: tuple[str, str, int | None],
        via: Via,
        *,
        instance: bool = False,
        const_args: tuple[object, ...] | None = None,
    ) -> CallResult:
        if len(self.effects) >= self.limits.max_effects:
            raise _Halt(StopReason.LIMIT_EXCEEDED, self.op.pos, "max_effects")
        module, name, global_pos = callee
        self.effects.append(
            CallEffect(
                module, name, via, self.op.pos, global_pos, self.stream, self.pass_no, const_args
            )
        )
        return CallResult(len(self.effects) - 1, callee if instance else None)

    def find_class(self, module: str, name: str) -> GlobalRef:
        ref = GlobalRef(module, name, self.op.pos)
        self.globals.append(ref)
        return ref

    def _iterable(self, args: Value, *, c_needs: str) -> None:
        """Python unpacks any iterable (*args / **kwargs); C _pickle insists on the exact type."""
        if _is_object(args):
            if self.flavour == "py_unpickler":  # f(*args) / f(**kwargs) iterates it first
                self.effect(_label(args), "PROTOCOL")
            return  # could be a tuple
        if self.flavour == "c_pickle":
            if not (isinstance(args, Container) and args.kind == c_needs):
                raise self._malformed(f"C _pickle needs a {c_needs}")
        elif c_needs == "dict":
            if not (isinstance(args, Container) and args.kind == "dict"):
                raise self._malformed("** needs a mapping")
        elif isinstance(args, Const) and not isinstance(args.value, str | bytes | bytearray):
            raise self._malformed("* needs an iterable")

    def _callable(self, v: Value) -> None:
        if not _is_object(v):
            raise self._malformed("not callable / not a class")

    def instantiate(self, cls: Value, args: list[Value], via: Via) -> None:
        # pickle.py _instantiate / _pickle.c instantiate: cls.__new__(cls) when there are no
        # args and cls is a type, otherwise cls(*args)
        self._callable(cls)
        self.push(
            self.effect(
                _label(cls), via, instance=not args, const_args=_const_args(args) if args else None
            )
        )

    def method(self, via: Via, items: list[Value]) -> None:
        """APPEND(S)/SETITEM(S)/ADDITEMS: a method call on the target below the items."""
        target = self.top()
        pairs = via in ("SETITEM", "SETITEMS")
        is_dict = isinstance(target, Container) and target.kind == "dict"
        if pairs and len(items) % 2:
            if self.flavour == "c_pickle" or not (_is_object(target) or is_dict):
                raise self._malformed("odd number of items")
        if not items and self.flavour == "c_pickle" and via in ("APPENDS", "SETITEMS", "ADDITEMS"):
            return  # _pickle.c do_append/do_setitems/load_additems return before the target
        if _is_object(target):
            if via in ("APPEND", "APPENDS", "SETITEM"):
                count = 1  # append(x) / extend(items) / obj[k] = v
            elif via == "SETITEMS":
                count = len(items) // 2
            else:
                count = len(items)  # ADDITEMS: add(x) per item
            for _ in range(count):
                self.effect(_label(target), via)
            if via != "APPEND" and via != "APPENDS":  # a real set or dict hashes its keys
                for key in items[0 : len(items) - 1 : 2] if pairs else items:
                    objs = self._objects(key)
                    for o in objs:
                        self.effect(_label(o), "HASH")
                    for o in objs:  # the target's unknown keys may collide with it
                        self.effect(_label(o), "EQ")
            if pairs and len(items) % 2:
                raise self._malformed("odd number of items")
            return
        wanted = {
            "APPEND": "list",
            "APPENDS": "list",
            "SETITEM": "dict",
            "SETITEMS": "dict",
            "ADDITEMS": "set",
        }
        if isinstance(target, Container) and target.kind == wanted[via]:
            self._grow(target, items)
            if target.kind != "list":
                for key in items[0 : len(items) - 1 : 2] if pairs else items:
                    self._insert(target, key)
            if len(items) % 2 and pairs:  # pickle.py: IndexError after the whole pairs
                raise self._malformed("odd number of items")
            return
        if not items and via == "SETITEMS":
            return  # pickle.py load_setitems: an empty loop touches nothing
        if isinstance(target, Container) and target.kind == "list" and pairs:
            raise self._unmodelled("list item assignment")
        if isinstance(target, Const) and isinstance(target.value, bytearray):
            raise self._unmodelled("bytearray method")
        raise self._malformed(f"{type(target).__name__} has no such method")

    # -- run ------------------------------------------------------------------------------
    def run_stream(self, result: DecodeResult, stream: int) -> tuple[StopReason, int, str] | None:
        self.stream = stream
        self.stack: list[Value] = []
        self.marks: list[int] = []
        self.memo: dict[int, Value] = {}
        self.frame_end: int | None = None  # end offset of the current frame
        ops = list(result.ops)
        stop = None
        if result.stop_reason is not StopReason.STOP:
            stop = self._decoder_stop(result, ops)
        for op in ops:
            self.op = op
            try:
                self.budget.spend()
                self.step(op, result.size)
            except _Halt as h:
                return h.reason, h.pos, str(h)
            except BudgetExceeded as e:
                return StopReason.BUDGET, op.pos, str(e)
        return stop

    def _decoder_stop(self, result: DecodeResult, ops: list[Op]) -> tuple[StopReason, int, str]:
        """Where the real unpickler raises on a stream decode() could not finish. Trims ops
        the real unpickler would not execute."""
        reason, error = result.stop_reason, result.error or ""
        if not ops:
            return reason, 0, error
        last = ops[-1]
        end = last.pos + 1 + len(last.raw)
        if reason in (StopReason.UNSUPPORTED_PROTOCOL, StopReason.BUFFER_OPCODE):
            ops.pop()  # load_proto / the buffer ops raise themselves
            return reason, last.pos, error
        if last.name in ("GLOBAL", "INST") and not last.raw.endswith(b"\n"):
            if self.flavour == "c_pickle":  # C rejects the short line before find_class
                ops.pop()
                return reason, last.pos, error
            return reason, end, error  # _Unpickler resolves it, then hits EOF
        return reason, end, error

    def step(self, op: Op, size: int) -> None:
        name = op.name
        end = op.pos + 1 + len(op.raw)
        if self.frame_end is not None:
            if op.pos >= self.frame_end:
                self.frame_end = None
            elif end > self.frame_end:
                raise self._unmodelled(
                    "op crosses a frame end: py raises, C over a file loses bytes"
                )
        if name in ("INT", "LONG", "FLOAT"):
            self.budget.spend(number_cost(len(op.raw)))
            try:
                self.push(Const(literals.parse(name, op.raw, self.flavour)))
            except literals.PlatformDependent as e:
                raise self._unmodelled(str(e)) from None
            except (ValueError, OverflowError) as e:
                raise self._malformed(
                    f"{name} {op.raw[:100]!r}: {self.flavour} raises {e}"
                ) from None
        elif name in _CONSTS:
            self.push(Const(op.arg))
        elif name in _STRINGS:
            if not str(op.arg).isascii():
                raise self._unmodelled("non-ASCII STRING operand: depends on the loader's encoding")
            self.push(Const(op.arg))
        elif name in _FIXED:
            self.push(Const(_FIXED[name]))
        elif name in _EMPTY:
            self.push(self._container(_EMPTY[name], []))
        elif name == "PROTO":
            pass
        elif name == "FRAME":
            self.frame(op, end, size)
        elif name == "STOP":
            self.pop()
        elif name == "MARK":
            if len(self.marks) >= self.limits.max_marks:
                raise _Halt(StopReason.LIMIT_EXCEEDED, op.pos, "max_marks")
            self.marks.append(len(self.stack))
        elif name == "POP":
            if len(self.stack) > self._floor():
                self.stack.pop()
            else:
                self.pop_mark()
        elif name == "POP_MARK":
            self.pop_mark()
        elif name == "DUP":
            self.push(self.top())
        elif name in ("LIST", "TUPLE", "FROZENSET"):
            items = self.pop_mark()
            c = self._container(name.lower(), items)
            if name == "TUPLE":
                c.items, c.has_obj = items, any(map(_code, items))
            elif name == "FROZENSET":
                c.has_obj = any(map(_code, items))
                for key in items:
                    self._insert(c, key)
            self.push(c)
        elif name in ("TUPLE1", "TUPLE2", "TUPLE3"):
            items = [self.pop() for _ in range(int(name[-1]))][::-1]
            c = self._container("tuple", items)
            c.items, c.has_obj = items, any(map(_code, items))
            self.push(c)
        elif name == "DICT":
            items = self.pop_mark()
            if len(items) % 2 and self.flavour == "c_pickle":  # _pickle.c checks first
                raise self._malformed("odd number of items")
            d = self._container("dict", items)
            for key in items[0 : len(items) - 1 : 2]:
                self._insert(d, key)
            if len(items) % 2:  # pickle.py: IndexError after the whole pairs
                raise self._malformed("odd number of items")
            self.push(d)
        elif name == "APPEND":
            value = self.pop()
            self.method("APPEND", [value])
        elif name == "SETITEM":
            value, key = self.pop(), self.pop()
            self.method("SETITEM", [key, value])
        elif name in ("APPENDS", "SETITEMS", "ADDITEMS"):
            items = self.pop_mark()
            self.method(name, items)  # type: ignore[arg-type]
        elif name in _MEMO_GET:
            assert isinstance(op.arg, int)
            if op.arg not in self.memo:
                raise self._malformed(f"memo value not found at index {op.arg}")
            self.push(self.memo[op.arg])
        elif name in _MEMO_PUT or name == "MEMOIZE":
            index = len(self.memo) if name == "MEMOIZE" else op.arg
            assert isinstance(index, int)
            if index < 0:
                raise self._malformed("negative PUT argument")
            value = self.top()
            if index >= self.limits.max_memo:  # _pickle.c sizes its memo array by the index
                raise _Halt(StopReason.LIMIT_EXCEEDED, op.pos, "max_memo")
            self.memo[index] = value
        elif name in ("GLOBAL", "INST"):
            assert isinstance(op.arg, tuple)
            module, qualname = (str(x) for x in op.arg)
            if self.flavour == "c_pickle" and not (module and qualname):
                raise self._malformed("C _pickle rejects an empty line (bad_readline)")
            if name == "INST" and self.flavour == "c_pickle" and not self.marks:
                raise self._malformed("no MARK (_pickle.c load_inst checks before find_class)")
            ref = self.find_class(module, qualname)
            if name == "GLOBAL":
                self.push(ref)
            else:
                self.instantiate(ref, self.pop_mark(), "INST")
        elif name == "STACK_GLOBAL":
            self.stack_global()
        elif name in ("EXT1", "EXT2", "EXT4"):
            code = op.arg
            assert isinstance(code, int)
            if code <= 0:
                raise self._malformed("EXT specifies code <= 0")
            ref = GlobalRef(f"ext:{code}", "", op.pos)
            self.effect(_label(ref), "EXT")  # copyreg registry lookup, then find_class
            self.globals.append(ref)
            self.push(ref)
        elif name == "REDUCE":
            args, func = self.pop(), self.pop()
            self._callable(func)
            self._iterable(args, c_needs="tuple")
            self.push(self.effect(_label(func), "REDUCE", const_args=_const_args(args)))
        elif name == "NEWOBJ":
            args, cls = self.pop(), self.pop()
            self._callable(cls)
            self._iterable(args, c_needs="tuple")
            self.push(self.effect(_label(cls), "NEWOBJ", instance=True))
        elif name == "NEWOBJ_EX":
            kwargs, args, cls = self.pop(), self.pop(), self.pop()
            self._callable(cls)
            self._iterable(args, c_needs="tuple")
            self._iterable(kwargs, c_needs="dict")
            self.push(self.effect(_label(cls), "NEWOBJ_EX", instance=True))
        elif name == "OBJ":
            items = self.pop_mark()
            if not items:
                raise self._malformed("OBJ without a class")
            self.instantiate(items[0], items[1:], "OBJ")
        elif name == "BUILD":
            self.build()
        elif name == "PERSID":
            self.push(self.effect(("persistent_load", "", None), "PERSID"))
        elif (
            name == "BINPERSID"
        ):  # the id's shape goes in const_args: the loader's reader checks it
            pid = self.pop()
            self.push(
                self.effect(("persistent_load", "", None), "BINPERSID", const_args=_const_args(pid))
            )
        else:
            raise self._unmodelled("not modelled")

    def stack_global(self) -> None:
        qualname, module = self.pop(), self.pop()
        operands = (module, qualname)
        if any(
            isinstance(v, Container) or (isinstance(v, Const) and not isinstance(v.value, str))
            for v in operands
        ):
            raise self._malformed("STACK_GLOBAL requires str")
        if isinstance(module, Const) and isinstance(qualname, Const):
            self.push(self.find_class(str(module.value), str(qualname.value)))
        else:  # a computed name: could be any str at load time
            self.push(self.find_class(DYNAMIC, DYNAMIC))

    def build(self) -> None:
        state = self.pop()
        target = self.top()
        if _is_object(target):
            self.effect(_label(target), "BUILD")  # __setstate__, or setattr on the object
            parts = state.items if isinstance(state, Container) and state.kind == "tuple" else []
            self.budget.spend(len(parts))
            if self.flavour == "py_unpickler":  # no __setstate__: `if state:`, state.items()
                for x in parts if len(parts) == 2 else [state]:
                    if _is_object(x):
                        self.effect(_label(x), "PROTOCOL")
            if any(isinstance(x, Container) and x.hot for x in [state, *parts]):
                # without __setstate__ each state key is hashed and compared again in __dict__
                raise self._unmodelled("BUILD state with object keys")
        elif _empty(state) is None:
            raise self._unmodelled("BUILD on a builtin with a state of unknown size")
        elif isinstance(state, Container) and state.kind == "tuple" and state.size == 2:
            raise self._unmodelled("BUILD (state, slotstate) pair on a builtin")
        elif self.flavour == "c_pickle" and not (isinstance(state, Const) and state.value is None):
            raise self._malformed("_pickle.c load_build: a builtin has no __dict__ for any state")
        elif not _empty(state):
            raise self._malformed("builtin object has no __dict__ for a non-empty state")

    def frame(self, op: Op, end: int, size: int) -> None:
        length = op.arg
        assert isinstance(length, int)
        if length > sys.maxsize:
            raise self._malformed("frame size > sys.maxsize")
        if self.flavour == "c_pickle":
            if end + length > size:  # _pickle.c load_frame reads the whole frame up front
                raise self._malformed("pickle data was truncated")
        elif self.frame_end is not None and self.frame_end > end:
            raise self._malformed("beginning of a new frame before end of current frame")
        self.frame_end = end + length


def run_streams(
    results: Sequence[DecodeResult],
    flavour: Flavour,
    limits: Limits,
    *,
    pass_no: int = 1,
    budget: Budget | None = None,
) -> VMResult:
    """Run each stream with a fresh stack and memo, in order. The first stop ends the run:
    later ops and streams never execute. Effects and globals before it are kept."""
    m = _Machine(flavour, limits, pass_no, budget or Budget())
    for index, result in enumerate(results):
        stopped = m.run_stream(result, index)
        if stopped:
            reason, pos, error = stopped
            return VMResult(tuple(m.effects), reason, pos, tuple(m.globals), error)
    return VMResult(tuple(m.effects), None, None, tuple(m.globals))
