"""A non-executing model of torch's weights-only Unpickler.load (torch/_weights_only_unpickler.py),
driven by one [weights_only.*] table of data/profiles.toml (matrix rows T1, T8 weights_only=True).

Values are tags, never objects: nothing named in the stream is imported or resolved. The walk
stops at the first raise the real loader makes, so only the calls before it are reported. Line
references are to v2.15.0; the 2.5.1 differences are the table's knobs.
"""

import pickletools
from dataclasses import dataclass

from loaderlens.budget import Budget, BudgetExceeded
from loaderlens.decoder import DecodeResult, Op, StopReason

CODES = {o.name: o.code.encode("latin-1")[0] for o in pickletools.opcodes}
# BUILD takes these three types first, by exact type (#L431-L436)
BUILT_IN_BRANCHES = {"torch.Tensor", "torch.nn.parameter.Parameter", "collections.OrderedDict"}
NO_DICT = {"builtins.set", "builtins.bytearray", "builtins.complex"}  # BUILD: __dict__.update fails
SETITEM_TYPES = {"builtins.dict", "collections.OrderedDict", "collections.Counter"}  # #L591-L596

Value = tuple[object, ...]  # ("global", module, name) | ("obj", type) | ("tuple", items) | ...


@dataclass(frozen=True)
class WeightsOnly:
    name: str
    opcodes: frozenset[str]
    blocked_modules: frozenset[str]
    allowed: frozenset[str]
    user_allowed: frozenset[str]  # add_safe_globals entries a fresh `import torch` has made
    dtensor_globals: frozenset[str]
    name_mapping: str  # "always" | "proto2"
    builtins_shown: str  # "stripped" | "full": how the unsupported-global message names builtins
    newobj_allowlist: bool  # NEWOBJ accepts the default allowlist, not only Parameter
    build_allowlist: bool  # BUILD accepts the default allowlist's types
    setitem_check: bool  # SETITEM(S) only on dict, OrderedDict, Counter
    persid_rejects: str  # "not_tuple_or_int" | "int" (2.5.1's inverted check)
    persid_not_tuple: str  # torch persistent_load's AssertionError message for a non-tuple id
    persid_typename_shown: str  # "type" | "value": how the non-storage typename message shows it
    encoding: str  # SHORT_BINSTRING decoding: torch.load passes encoding="utf-8"
    import_mapping: dict[str, str]
    name_map: dict[tuple[str, str], tuple[str, str]]
    sources: dict[str, str]
    toml_fields: frozenset[str]

    def fields(self) -> set[str]:
        return set(self.toml_fields)


@dataclass(frozen=True)
class WoRun:
    calls: tuple[tuple[str, str, str, int], ...]  # (module, name, via, pos), in order
    raised: tuple[str, str, int] | None  # (exception type, message, pos) of the loader's raise
    unanalyzable: str | None
    trusted: frozenset[int] = frozenset()  # positions of persistent ids torch's reader accepts


@dataclass(frozen=True)
class StorageReader:
    """torch's persistent_load in _load (data/profiles.toml [storage_reader.*])."""

    legacy_names: frozenset[str]  # "<dtype>Storage": torch's find_class makes a StorageType
    untyped: frozenset[str]  # the UntypedStorage paths
    sources: dict[str, str]


Item = tuple[object, ...]  # ("const", value) | ("global", module, name) | ("other",)


def id_cost(items: tuple[Item, ...] | None) -> int:
    """Budget steps for storage_id: it reads the whole key, and one key can serve every id."""
    return sum(len(i[1]) >> 10 for i in (items or ())[:5] if len(i) > 1 and isinstance(i[1], str))


def _text(value: object) -> str:
    try:
        return str(value)
    except ValueError:  # Python refuses to print an int of over 4300 digits, in the loader too
        return "an int too long to print"


def storage_id(
    items: tuple[Item, ...] | None,
    reader: StorageReader,
    any_module: bool,
    records: frozenset[str],
) -> tuple[bool, tuple[str, str] | None]:
    """(accepted, the raise torch's reader certainly makes) for a persistent id's tuple items.

    accepted: (typename "storage", a storage type, key: str, location: str, numel: int >= 0) and
    data/<key> is a record (records: lowercased, relative to the archive prefix). A raise is
    claimed only where the source makes it certain without touching an object the stream chose.
    any_module: the pickle machine's find_class maps a legacy name in any module.
    """
    if items is None:
        return False, None
    if not items:
        return False, ("IndexError", "tuple index out of range")
    if items[0][0] != "const":
        return False, None  # comparing an object to "storage" may run its __ne__
    typename = items[0][1]
    if isinstance(typename, bytes):  # _maybe_decode_ascii
        try:
            typename = typename.decode("ascii")
        except UnicodeDecodeError as e:
            return False, ("UnicodeDecodeError", str(e))
    if typename != "storage":
        message = (
            f"Unknown typename for persistent_load, expected 'storage' but got '{_text(typename)}'"
        )
        return False, ("AssertionError", message)
    if len(items) != 5:
        n = len(items) - 1
        if n < 4:
            return False, ("ValueError", f"not enough values to unpack (expected 4, got {n})")
        return False, ("ValueError", "too many values to unpack (expected 4)")
    stype, key, location, numel = items[1:]
    full = f"{stype[1]}.{stype[2]}" if stype[0] == "global" else ""
    legacy = stype[0] == "global" and stype[2] in reader.legacy_names
    if not (full in reader.untyped or (legacy and (any_module or stype[1] == "torch"))):
        return False, None  # .dtype on another object: anything may happen
    if not (
        key[0] == "const"
        and type(key[1]) is str
        and key[1].isascii()  # torch's record lookup cuts at NUL and is not a Python lower()
        and "\x00" not in key[1]
        and location[0] == "const"
        and type(location[1]) in (str, bytes)
        and numel[0] == "const"
        and type(numel[1]) is int
        and numel[1] >= 0
    ):
        return False, None
    if f"data/{key[1]}".lower() not in records:
        return False, ("RuntimeError", f"failed locating file data/{key[1]}")
    return True, None


class _Raise(Exception):
    def __init__(self, exc: str, message: str) -> None:
        self.exc, self.message = exc, message


class _Unanalyzable(Exception):
    pass


def _returns(module: str, name: str) -> str:
    """The type of what calling an allowlisted global returns.

    shortcut: read off the _get_allowed_globals entries (torch/_utils.py rebuild functions return
    tensors); a dtype or storage-type entry is not callable and really raises TypeError, which
    this reports as a completed call. Upgrade if an oracle case shows such a REDUCE.
    """
    full = f"{module}.{name}"
    if full in ("torch._utils._rebuild_parameter", "torch._utils._rebuild_parameter_with_state"):
        return "torch.nn.parameter.Parameter"
    if full.startswith("torch._utils._rebuild_") or full == "torch._tensor._rebuild_from_type_v2":
        return "torch.Tensor"
    other = {"_codecs.encode": "builtins.bytes", "torch.serialization._get_layout": "torch.layout"}
    return other.get(full, full)


def _cls(t: str) -> str:
    """str() of the class at dotted path t, as the loader's f-string messages show it."""
    return f"<class '{t.removeprefix('builtins.')}'>"


def _show(v: Value) -> str:
    """str() of a value in a loader message.

    shortcut: exact for constants and classes; containers and call results are shown by type
    only. Upgrade if a message needs their contents.
    """
    if v[0] == "const":
        return _text(v[1])
    if v[0] == "global":
        return _cls(f"{v[1]}.{v[2]}")
    return f"<{_type(v)} object>"


def _type(v: Value) -> str:
    kind = v[0]
    if kind == "obj":
        return str(v[1])
    if kind == "const":
        return f"builtins.{type(v[1]).__name__}"
    if kind == "global":
        return "builtins.type"  # a class or a function object: never an allowlisted type
    return f"builtins.{kind}"  # list, dict, set, tuple


class _Walk:
    def __init__(
        self,
        spec: WeightsOnly,
        reader: StorageReader | None,
        records: frozenset[str],
        budget: Budget,
    ) -> None:
        self.spec, self.budget = spec, budget
        self.reader, self.records = reader, records
        self.trusted: set[int] = set()
        self.stack: list[Value] = []
        self.metastack: list[list[Value]] = []
        self.memo: dict[int, Value] = {}
        self.proto = -1
        self.calls: list[tuple[str, str, str, int]] = []
        self.pos = 0

    def pop(self) -> Value:
        if not self.stack:
            raise _Raise("IndexError", "pop from empty list")
        return self.stack.pop()

    def top(self) -> Value:
        if not self.stack:
            raise _Raise("IndexError", "list index out of range")
        return self.stack[-1]

    def pop_mark(self) -> list[Value]:
        if not self.metastack:
            raise _Raise("IndexError", "pop from empty list")
        items, self.stack = self.stack, self.metastack.pop()
        return items

    def call(self, module: str, name: str, via: str) -> None:
        self.calls.append((module, name, via, self.pos))

    def step(self, op: Op) -> bool:
        """One opcode; True at STOP."""
        spec, name = self.spec, op.name
        if name not in spec.opcodes:  # #L583
            raise _Raise("UnpicklingError", f"Unsupported operand {CODES[name]}")
        if name == "GLOBAL":
            self.load_global(op)
        elif name == "NEWOBJ":  # #L380-L402
            self.pop()  # args
            cls = self.pop()
            if cls == ("global", "torch.nn.parameter", "Parameter"):
                self.call("torch.nn.parameter", "Parameter", "NEWOBJ")
                self.stack.append(("obj", "torch.nn.parameter.Parameter"))
            elif cls[0] == "global" and (
                spec.newobj_allowlist or f"{cls[1]}.{cls[2]}" in spec.user_allowed
            ):
                self.call(str(cls[1]), str(cls[2]), "NEWOBJ")
                self.stack.append(("obj", f"{cls[1]}.{cls[2]}"))
            else:
                raise _Raise(
                    "UnpicklingError",
                    "Can only create new object for nn.Parameter or classes allowlisted via "
                    f"`add_safe_globals` but got {_show(cls)}",
                )
        elif name == "REDUCE":  # #L403-L419
            self.pop()  # args
            func = self.top()
            if func[0] != "global":
                raise _Raise(
                    "UnpicklingError",
                    f"Trying to call reduce for unrecognized function {_show(func)}",
                )
            self.call(str(func[1]), str(func[2]), "REDUCE")
            self.stack[-1] = ("obj", _returns(str(func[1]), str(func[2])))
        elif name == "BUILD":  # #L420-L460
            self.pop()  # state
            t = _type(self.top())
            ok = (spec.build_allowlist and t in spec.allowed) or t in spec.user_allowed
            if t not in BUILT_IN_BRANCHES and not ok:
                raise _Raise(
                    "UnpicklingError",
                    "Can only build Tensor, Parameter, OrderedDict or types allowlisted via "
                    f"`add_safe_globals`, but got {_cls(t)}",
                )
            if t in NO_DICT:
                raise _Unanalyzable(f"BUILD on {t}: raises unless the state is empty")
            module, _, type_name = t.rpartition(".")
            self.call(module, type_name, "BUILD")
        elif name in ("APPEND", "APPENDS"):  # #L462-L477
            self.pop() if name == "APPEND" else self.pop_mark()
            t = _type(self.top())
            if t != "builtins.list":
                verb = "append to" if name == "APPEND" else "extend"
                raise _Raise("UnpicklingError", f"Can only {verb} lists, but got {_cls(t)}")
        elif name in ("SETITEM", "SETITEMS"):  # #L478-L486
            if name == "SETITEM":
                self.pop(), self.pop()
            else:
                self.pop_mark()
            t = _type(self.top())
            if t not in SETITEM_TYPES:
                if spec.setitem_check:
                    raise _Raise(
                        "UnpicklingError",
                        f"Can only {name} for dict, collections.OrderedDict, "
                        f"collections.Counter, but got {_cls(t)}",
                    )
                raise _Unanalyzable(f"{name} on a {t.rpartition('.')[2]}: no target check")
        elif name == "MARK":
            self.metastack.append(self.stack)
            self.stack = []
        elif name == "TUPLE":
            items = tuple(self.pop_mark())  # first: pop_mark rebinds self.stack
            self.stack.append(("tuple", items))
        elif name in ("TUPLE1", "TUPLE2", "TUPLE3"):
            n = int(name[-1])
            if len(self.stack) < n:
                raise _Raise("IndexError", "list index out of range")
            items = tuple(self.stack[-n:])
            del self.stack[-n:]
            self.stack.append(("tuple", items))
        elif name in ("NONE", "NEWFALSE", "NEWTRUE"):
            self.stack.append(("const", {"NONE": None, "NEWFALSE": False, "NEWTRUE": True}[name]))
        elif name == "EMPTY_TUPLE":
            self.stack.append(("tuple", ()))
        elif name in ("EMPTY_LIST", "EMPTY_DICT", "EMPTY_SET"):
            self.stack.append((name[6:].lower(),))
        elif name in ("BININT", "BININT1", "BININT2", "BINFLOAT", "LONG1", "BINUNICODE"):
            self.stack.append(("const", op.arg))
        elif name == "SHORT_BINSTRING":  # #L529-L534: decoded with torch.load's encoding
            data: object = op.raw[1:]
            if spec.encoding != "bytes":
                try:
                    data = op.raw[1:].decode(spec.encoding, "strict")
                except UnicodeDecodeError as e:
                    raise _Raise("UnicodeDecodeError", str(e)) from None
            self.stack.append(("const", data))
        elif name == "BINPERSID":
            self.persistent_id(self.pop())
        elif name in ("BINGET", "LONG_BINGET"):
            assert isinstance(op.arg, int)
            if op.arg not in self.memo:
                raise _Raise("KeyError", str(op.arg))
            self.stack.append(self.memo[op.arg])
        elif name in ("BINPUT", "LONG_BINPUT"):
            assert isinstance(op.arg, int)
            self.memo[op.arg] = self.top()
        elif name == "PROTO":
            assert isinstance(op.arg, int)
            self.proto = op.arg  # any protocol only warns (#L564-L573)
        elif name == "STOP":  # #L574-L581 (its pending-NEWOBJ check is for pybind11 types only)
            self.pop()
            return True
        return False

    def load_global(self, op: Op) -> None:  # #L337-L379
        spec = self.spec
        if not isinstance(op.arg, tuple):
            raise _Unanalyzable("GLOBAL operand not decoded")
        module, name = op.arg
        if spec.name_mapping == "always" or self.proto == 2:
            if (module, name) in spec.name_map:
                module, name = spec.name_map[(module, name)]
            elif module in spec.import_mapping:
                module = spec.import_mapping[module]
        full = f"{module}.{name}"
        if module in spec.blocked_modules:
            raise _Raise(
                "UnpicklingError",
                f"Trying to load unsupported GLOBAL {full} whose module {module} is blocked.",
            )
        if full in spec.allowed or full in spec.user_allowed:
            self.stack.append(("global", module, name))
            return
        if full in spec.dtensor_globals:
            raise _Raise(
                "UnpicklingError", "``torch.distributed.tensor`` must be imported to load DTensors"
            )
        shown = full
        if spec.builtins_shown == "stripped" and full.startswith("builtins"):
            rest = full[len("builtins") :]
            shown = rest[1:] if rest[:1] == "." else "builtins" + rest
        raise _Raise(
            "UnpicklingError",
            f"Unsupported global: GLOBAL {shown} was not an allowed global by default.",
        )

    def persistent_id(self, pid: Value) -> None:  # #L535-L550, then torch's persistent_load
        spec = self.spec
        is_tuple = pid[0] == "tuple"
        is_int = pid[0] == "const" and type(pid[1]) is int
        if (spec.persid_rejects == "not_tuple_or_int" and not (is_tuple or is_int)) or (
            spec.persid_rejects == "int" and is_int
        ):
            raise _Raise(
                "UnpicklingError",
                f"persistent_load id must be tuple or int, but got {_cls(_type(pid))}",
            )
        items = pid[1] if is_tuple else ()
        assert isinstance(items, tuple)
        if items:
            first = items[0]
            if first[0] != "const" and _type(first) in (
                "builtins.bytes",
                "builtins.str",
                "<unknown>",
            ):
                raise _Unanalyzable("persistent id typename computed in the stream: not modelled")
            typename = first[1] if first[0] == "const" else None
            if isinstance(typename, bytes):
                typename = typename.decode("ascii", "replace")  # _maybe_decode_ascii
            if typename != "storage":
                raise _Raise(
                    "UnpicklingError",
                    "Only persistent_load of storage is allowed, but got "
                    + (
                        _cls(_type(first)) if spec.persid_typename_shown == "type" else _show(first)
                    ),
                )
        self.call("persistent_load", "", "BINPERSID")
        if not is_tuple:  # serialization.py persistent_load: a tuple id only
            short = _type(pid).rpartition(".")[2]
            raise _Raise("AssertionError", spec.persid_not_tuple.format(type=short))
        self.budget.spend(id_cost(items))
        accepted, certain = (
            storage_id(items, self.reader, False, self.records) if self.reader else (False, None)
        )
        if certain:
            raise _Raise(*certain)
        if accepted:
            self.trusted.add(self.pos)
        self.stack.append(("obj", "torch.storage.TypedStorage" if accepted else "<unknown>"))


def run(
    spec: WeightsOnly,
    result: DecodeResult,
    reader: StorageReader | None = None,
    records: frozenset[str] = frozenset(),
    budget: Budget | None = None,
) -> WoRun:
    walk = _Walk(spec, reader, records, budget or Budget())

    def done(raised: tuple[str, str, int] | None, unanalyzable: str | None) -> WoRun:
        return WoRun(tuple(walk.calls), raised, unanalyzable, frozenset(walk.trusted))

    try:
        for op in result.ops:
            walk.pos = op.pos
            walk.budget.spend()
            if walk.step(op):
                return done(None, None)
    except _Raise as r:
        return done((r.exc, r.message, walk.pos), None)
    except _Unanalyzable as u:
        return done(None, str(u))
    except BudgetExceeded as e:
        return done(None, f"{StopReason.BUDGET.name}: {e}")
    if result.stop_reason is StopReason.INVALID_OPCODE:  # any byte outside the handled set
        return done(("UnpicklingError", "Unsupported operand", walk.pos), None)
    if result.stop_reason is StopReason.BUDGET:
        return done(None, f"{StopReason.BUDGET.name}: {result.error}")
    return done(None, f"decoder stopped: {result.stop_reason.name}")
