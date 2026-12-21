"""Differential oracle for the VM (PLAN Task 3): the VM's effects, find_class lookups and stop
against what pickle._Unpickler and C _pickle.Unpickler really do, per flavour.

Safety: find_class NEVER returns a real object. It returns a Recorder stub: a fresh class that
records every invocation the unpickler makes on it (call, __new__, __setstate__, append, extend,
add, __setitem__) and returns another stub. persistent_load records and returns a stub. Nothing
real is imported, resolved or called; every input is built in this file.
"""

import _pickle
import contextlib
import copyreg
import io
import pickle
import struct
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from canaries import call_pickle, canary_reduce
from test_literals import OBSERVED as LITERALS
from test_resolver import FOLD_CASES
from test_vm import P2, P4, bu, g, su

from loaderlens.decoder import StopReason, decode
from loaderlens.resolver import resolve
from loaderlens.vm import DYNAMIC, CallEffect, Limits, VMResult, run_streams

pytestmark = pytest.mark.oracle

EXT_KEYS = {5: ("loaderlens_test", "ext_target"), 261: ("loaderlens_test", "ext_target2")}
NAME_SOURCE = "loaderlens_test.name_source"  # a stub that returns a real str (dynamic STACK_GLOBAL)
NO_SETSTATE = "mod.NoSetstate"  # a stub class without __setstate__ (the BUILD __dict__ path)
# Stubs that act out these calls on labels alone (the real functions are never reached): the
# result of __import__("os") is a stub labelled "os", of getattr(stub, "x") one labelled "<label>.x"
FOLDS: dict[str, Any] = {
    "builtins.__import__": lambda name: name.partition(".")[0],
    "importlib.import_module": lambda name: name,
    "builtins.getattr": lambda obj, attr: f"{obj.label}.{attr}",
}
MAKERS: dict[str, Any] = {"mod.SetMaker": set, "mod.DictMaker": dict}  # calls return real ones


class _Recorder:
    def __init__(self) -> None:
        self.events: list[tuple[str, str]] = []
        self.lookups: list[tuple[str, str]] = []
        self.fold = False  # act out FOLDS: what a constant getattr / __import__ chain reaches

    def record(self, kind: str, label: str) -> int:
        # one PROTOCOL effect covers a run of __iter__/__len__/keys/__bool__/items on one object
        if not (kind == "protocol" and self.events[-1:] == [(kind, label)]):
            self.events.append((kind, label))
        return len(self.events) - 1


class _Method:
    """A method that records on class access (the class is the target) and on instance access
    (the instance's class is the target), like VM labels."""

    def __init__(self, kind: str) -> None:
        self.kind = kind

    def __get__(self, obj: object, owner: Any) -> Any:
        def call(*args: object, **kwargs: object) -> Any:
            owner._rec.record(self.kind, owner.label)
            return [] if self.kind == "protocol" else None  # keys() / items(): empty

        return call


class _Meta(type):
    label: str
    _rec: _Recorder

    def __call__(cls, *args: object, **kwargs: object) -> Any:
        n = cls._rec.record("call", cls.label)
        if cls._rec.fold and cls.label in FOLDS:
            return _stub(cls._rec, FOLDS[cls.label](*args))
        if cls.label in MAKERS:  # a real empty set or dict: builtins only, nothing resolved
            return MAKERS[cls.label]()
        return "dyn_name" if cls.label == NAME_SOURCE else _stub(cls._rec, f"<result of #{n}>")

    def __setitem__(cls, key: object, value: object) -> None:
        cls._rec.record("setitem", cls.label)

    def __iter__(cls) -> Iterator[object]:
        cls._rec.record("protocol", cls.label)
        return iter(())

    def __len__(cls) -> int:
        cls._rec.record("protocol", cls.label)
        return 0

    def __bool__(cls) -> bool:
        cls._rec.record("protocol", cls.label)
        return True

    # every stub hashes to 0, so stubs (and the key 0) always collide: the worst case the VM models
    def __hash__(cls) -> int:
        cls._rec.record("hash", cls.label)
        return 0

    def __eq__(cls, other: object) -> bool:
        cls._rec.record("eq", cls.label)
        return NotImplemented


def _stub(rec: _Recorder, label: str) -> Any:
    def new(cls: Any, *args: object, **kwargs: object) -> object:
        rec.record("new", cls.label)
        return object.__new__(cls)

    def call(self: object, *args: object, **kwargs: object) -> Any:
        n = rec.record("call", type(self).label)  # type: ignore[attr-defined]
        return _stub(rec, f"<result of #{n}>")

    def setitem(self: object, key: object, value: object) -> None:
        rec.record("setitem", type(self).label)  # type: ignore[attr-defined]

    ns: dict[str, Any] = {"label": label, "_rec": rec, "__new__": new, "__call__": call}
    ns["__setitem__"] = setitem

    def hash_(self: object) -> int:
        rec.record("hash", type(self).label)  # type: ignore[attr-defined]
        return 0

    def eq(self: object, other: object) -> bool:
        rec.record("eq", type(self).label)  # type: ignore[attr-defined]
        return NotImplemented

    ns["__hash__"], ns["__eq__"] = hash_, eq

    def protocol(result: object) -> Any:
        def method(self: object) -> object:
            rec.record("protocol", type(self).label)  # type: ignore[attr-defined]
            return result

        return method

    ns["__iter__"] = protocol(iter(()))
    ns["__len__"], ns["__bool__"] = protocol(0), protocol(True)
    ns["keys"] = ns["items"] = _Method("protocol")
    for kind in ("append", "extend", "add"):
        ns[kind] = _Method(kind)
    if label != NO_SETSTATE:
        ns["__setstate__"] = _Method("setstate")
    return _Meta("Stub", (), ns)


def _recording(base: Any) -> Any:
    class Recording(base):  # type: ignore[misc, valid-type]
        def __init__(self, file: io.BytesIO) -> None:
            super().__init__(file)
            self.rec = _Recorder()

        def find_class(self, module: str, name: str) -> Any:
            self.rec.lookups.append((module, name))
            label = f"{module}.{name}"
            if (module, name) in EXT_KEYS.values():
                self.rec.record("ext", label)  # reached only through EXT1/2/4
            return _stub(self.rec, label)

        def persistent_load(self, pid: object) -> Any:
            n = self.rec.record("persistent_load", "")
            return _stub(self.rec, f"<result of #{n}>")

    return Recording


REAL = {
    "py_unpickler": _recording(pickle._Unpickler),  # type: ignore[attr-defined]
    "c_pickle": _recording(_pickle.Unpickler),
}

KINDS = {
    "REDUCE": {"call"},
    "NEWOBJ": {"new"},
    "NEWOBJ_EX": {"new"},
    "OBJ": {"call", "new"},
    "INST": {"call", "new"},
    "BUILD": {"setstate"},
    "APPEND": {"append", "extend"},  # C APPEND on a non-list calls extend([x])
    "APPENDS": {"append", "extend"},
    "SETITEM": {"setitem"},
    "SETITEMS": {"setitem"},
    "ADDITEMS": {"add"},
    "EXT": {"ext"},
    "PERSID": {"persistent_load"},
    "BINPERSID": {"persistent_load"},
    "HASH": {"hash"},
    "EQ": {"eq"},
    "PROTOCOL": {"protocol"},
}


def _label(e: CallEffect) -> str | None:  # None: any label matches
    if e.module == DYNAMIC or e.module.startswith("ext:") or e.module == "persistent_load":
        return None
    return e.module if e.module.startswith("<result of #") else f"{e.module}.{e.name}"


def _lookup_ok(module: str, name: str, real: tuple[str, str]) -> bool:
    if module == DYNAMIC:
        return True
    if module.startswith("ext:"):
        return real in EXT_KEYS.values()
    return (module, name) == real


def covers(vm: VMResult, events: list[tuple[str, str]]) -> bool:
    """Whether every real event has its own VM effect of a matching kind and label."""
    free = list(vm.effects)
    for kind, label in events:
        hit = next((e for e in free if kind in KINDS[e.via] and _label(e) in (None, label)), None)
        if hit is None:
            return False
        free.remove(hit)
    return True


def compare(data: bytes, flavour: str) -> tuple[list[str], VMResult, str | None]:
    """Every difference between the VM and the real unpickler on data, as text."""
    vm = run_streams([decode(data)], flavour, Limits())  # type: ignore[arg-type]
    u = REAL[flavour](io.BytesIO(data))
    raised = None
    try:
        u.load()
    except Exception as exc:  # the outcome is compared, not swallowed
        raised = type(exc).__name__
    events, lookups = u.rec.events, u.rec.lookups
    out: list[str] = []
    if vm.stop is StopReason.UNMODELLED_OPCODE:  # the VM stopped early: compare up to there
        events, lookups = events[: len(vm.effects)], lookups[: len(vm.globals)]
    elif (vm.stop is None) != (raised is None):
        out.append(f"stop: vm {vm.stop}, real raised {raised}")
    if len(events) != len(vm.effects):
        out.append(f"effects: vm {len(vm.effects)}, real {len(events)} {events}")
    for i, (e, (kind, label)) in enumerate(zip(vm.effects, events, strict=False)):
        want = _label(e)
        if kind not in KINDS[e.via] or (want is not None and want != label):
            out.append(f"effect {i}: vm {e.via} {want}, real {kind} {label}")
    pairs = zip(vm.globals, lookups, strict=False)
    if len(lookups) != len(vm.globals) or not all(
        _lookup_ok(x.module, x.name, r) for x, r in pairs
    ):
        out.append(f"globals: vm {[(x.module, x.name) for x in vm.globals]}, real {lookups}")
    return out, vm, raised


def frame(n: int) -> bytes:
    return b"\x95" + struct.pack("<Q", n)


MARKER = Path("never-opened")  # data only: find_class hands out stubs, so open() never runs
OBJ = P2 + g("mod", "fn") + b")R"  # a call result: an object of unknown type
K, L = g("mod", "K"), g("mod", "L")
NS = g(*NO_SETSTATE.split("."))
CASES: dict[str, bytes] = {
    "canary_global": canary_reduce(MARKER, via="GLOBAL"),
    "canary_stack_global": canary_reduce(MARKER, via="STACK_GLOBAL"),
    "canary_memo": canary_reduce(MARKER, via="MEMO"),
    "call_pickle": call_pickle("decimal", "Decimal", "1"),
    "getattr_chain": P2 + g("builtins", "getattr") + g("mod", "obj") + bu("attr") + b"\x86R)R.",
    "stack_global_memo": P4 + su("builtins") + b"\x94" + su("open") + b"\x9400h\x00h\x01\x93)R.",
    "stack_global_dynamic_str": P4 + su("mod") + g(*NAME_SOURCE.split(".")) + b")R\x93)R.",
    "stack_global_object_operands": P4 + g("mod", "fn") + b")R" + su("name") + b"\x93)R.",
    "stack_global_int_operands": P4 + b"K\x01K\x02\x93.",
    "newobj": P2 + g("mod", "Cls") + b")\x81.",
    "newobj_ex": P4 + g("mod", "Cls") + b")}\x92.",
    "obj_args": b"(cmod\nCls\nI1\no.",
    "obj_no_args": b"(cmod\nCls\no.",
    "obj_empty_mark": b"(o.",
    "inst_args": b"(I1\nimod\nCls\n.",
    "inst_no_args": b"(imod\nCls\n.",
    "inst_without_mark": b"imod\nCls\n.",
    "build_newobj": P2 + g("mod", "Cls") + b")\x81}b.",
    "build_obj_no_args": b"(cmod\nCls\no}b.",
    "build_inst_no_args": b"(imod\nCls\n}b.",
    "build_call_result": OBJ + b"}b.",
    "build_global": P2 + g("mod", "Cls") + b"}b.",
    "build_dict_empty_state": b"}Nb.",
    "build_dict_nonempty_state": b"}(I1\nI2\ndb.",
    "build_dict_unknown_state": b"}cmod\nfn\n)Rb.",
    "ext1": P2 + b"\x82\x05)R.",
    "ext2": P2 + b"\x83\x05\x01N.",
    "ext_zero": P2 + b"\x82\x00.",
    "ext_unregistered": P2 + b"\x82\x07.",
    "persid": b"Pabc\n.",
    "persid_called": b"Pabc\n)R.",
    "binpersid": P2 + bu("abc") + b"Q.",
    "append_object": OBJ + b"Na.",
    "appends_object": OBJ + b"(NNe.",
    "appends_object_empty": OBJ + b"(e.",
    "appends_tuple_empty": b")(e.",
    "setitem_object": OBJ + b"NNs.",
    "setitems_object": OBJ + b"(NNNNu.",
    "setitems_object_odd": OBJ + b"(NNNu.",
    "additems_object": P4 + g("mod", "fn") + b")R(NN\x90.",
    "additems_object_empty": P4 + g("mod", "fn") + b")R(\x90.",
    "builtin_container_methods": b"](NNe0}NNs0N.",
    "nested_containers": pickle.dumps({"a": [1, (2, {3}), frozenset({4})], "b": {"c": [[]]}}, 4),
    "nested_marks": b"((I1\nI2\nl(I3\ntl.",
    "dict_list_key": P4 + b"](]]d.",
    "dict_odd": b"(I1\nd.",
    "negative_put_after_effect": OBJ + b"p-1\n.",
    "memo_missing": P2 + b"h\x03.",
    "frame_overflow": P4 + frame(100) + b"N.",
    "frame_inside_frame": P4 + frame(10) + frame(1) + b"N.",
    "frame_straddle": P4 + frame(3) + bu("a") + b".",
    "frame_straddle_at_operand_start": P4 + frame(1) + bu("a") + b".",
    "frame_inside_frame_straddle": P4 + frame(9) + frame(3) + bu("a") + b".",
    "truncated_after_effect": OBJ,
    "reduce_list_args": P2 + g("mod", "fn") + b"]R.",
    "reduce_object_args": P2 + g("mod", "gn") + g("mod", "fn") + b")RR.",
    "reduce_on_none": b"NN)R.",
    "empty_module_line": b"c\nopen\nN.",
    "global_no_final_newline": b"cbuiltins\nopen",
    "unsupported_protocol": b"\x80\x06N.",
    "non_ascii_string": b"S'\\xe9'\n.",
    # hashing: object keys of a dict, items of a set or frozenset (keys 0 collide with stubs)
    "hash_dict_key": P2 + b"(" + K + b"I1\nd.",
    "hash_setitem_key": P2 + b"}" + K + b"I1\ns.",
    "hash_setitems_keys": P2 + b"}(" + K + b"I1\n" + L + b"I2\nu.",
    "hash_additems": P4 + b"\x8f(" + K + L + b"\x90.",
    "hash_frozenset": P4 + b"(" + K + L + b"\x91.",
    "hash_tuple_key": P2 + b"(" + K + b"\x85I1\nd.",
    "hash_result_key": P2 + b"}" + g("mod", "fn") + b")RI1\ns.",
    "hash_instance_key": P2 + b"}" + g("mod", "Cls") + b")\x81I1\ns.",
    "eq_two_object_keys": P2 + b"(" + K + b"I1\n" + L + b"I2\nd.",
    "eq_const_then_object": P2 + b"(I0\nI1\n" + K + b"I2\nd.",
    "eq_object_then_const": P2 + b"(" + K + b"I1\nI0\nI2\nd.",
    "eq_same_object_twice": P2 + b"(" + K + b"q\x00I1\nh\x00I2\nd.",
    "eq_tuple_keys": P2 + b"(" + K + b"\x85I1\n" + L + b"\x85I2\nd.",
    "eq_three_keys": P2 + b"(" + K + b"I1\n" + L + b"I2\n" + g("mod", "M") + b"I3\nd.",
    "unhashable_in_tuple_key": P2 + b"(" + K + b"]\x86I1\nd.",
    "odd_dict_object_key": P2 + b"(" + K + b"I1\n" + L + b"d.",
    "odd_setitems_object_key": P2 + b"}(" + K + b"I1\n" + L + b"u.",
    "frozenset_keys_with_objects": P4 + b"((" + K + b"\x91I1\n(" + L + b"\x91I2\nd.",
    # protocol calls: py unpacks *args/**kwargs and reads BUILD state through the object's methods
    "protocol_star_args": P2 + g("mod", "fn") + K + b"R.",
    "protocol_star_args_result": P2 + g("mod", "fn") + g("mod", "A") + b")RR.",
    "protocol_newobj_args": P2 + g("mod", "Cls") + K + b"\x81.",
    "protocol_newobj_ex_kwargs": P4 + g("mod", "Cls") + b")" + g("mod", "A") + b")R\x92.",
    "protocol_build_state": P2 + NS + b")\x81" + K + b"b.",
    "protocol_build_slotstate": P2 + NS + b")\x81N" + K + b"\x86b.",
    "hash_real_set_target": P4 + g("mod", "SetMaker") + b")R(" + K + L + b"\x90.",
    "hash_real_dict_target": P2 + g("mod", "DictMaker") + b")R(" + K + b"N" + L + b"Nu.",
    "c_build_builtin_empty_dict": P2 + b"]}b.",
    "c_build_builtin_zero": P2 + b"]K\x00b.",
    # text literals then a call: each flavour reads the literal its own way, raises or goes on
    **{
        f"literal_{i:02}": line + b"\n0" + g("mod", "fn") + b")R."
        for i, line in enumerate(sorted(LITERALS))
    },
    "build_state_object_key": P2 + g("mod", "Cls") + b")\x81(" + K + b"I1\ndb.",
}

# Documented over-approximations: the VM reports more than the loader does, never less. Each line
# is in List C. A case here that starts to match fails, so the table cannot go stale.
_DYN = "non-str STACK_GLOBAL objects: VM reports <dynamic> (could be str); loader raises"
_EXT = "unregistered EXT code: VM can't see the loader's copyreg registry; loader raises"
_ARGS = "object as *args/**kwargs: VM reports the call (could be a tuple/dict); C raises"
_C_ARGS = ("protocol_star_args", "protocol_star_args_result", "protocol_newobj_args")
_C_ARGS += ("protocol_newobj_ex_kwargs",)
_SET = "object target: VM reports the method calls and HASH+EQ (a real set/dict calls no method)"
_NS = "VM reports BUILD on the target (it can't see whether __setstate__ exists)"
KNOWN: dict[tuple[str, str], str] = {
    ("ext_unregistered", "py_unpickler"): _EXT,
    ("ext_unregistered", "c_pickle"): _EXT,
    ("stack_global_object_operands", "py_unpickler"): _DYN,
    ("stack_global_object_operands", "c_pickle"): _DYN,
    ("reduce_object_args", "c_pickle"): "object as REDUCE args: VM reports the call (could be "
    "a tuple); C raises TypeError for a non-tuple",
    **{(c, "c_pickle"): _ARGS for c in _C_ARGS},
    **{(c, f): _SET for c in ("hash_real_set_target", "hash_real_dict_target") for f in REAL},
    **{(c, f): _NS for c in ("protocol_build_state", "protocol_build_slotstate") for f in REAL},
}


@pytest.fixture(autouse=True)
def _ext_registry() -> Iterator[None]:
    for code, key in EXT_KEYS.items():
        copyreg.add_extension(*key, code)  # type: ignore[attr-defined]
    try:
        yield
    finally:
        for code, key in EXT_KEYS.items():
            copyreg.remove_extension(*key, code)  # type: ignore[attr-defined]


@pytest.mark.parametrize("flavour", sorted(REAL))
@pytest.mark.parametrize("case", sorted(CASES))
def test_vm_matches_real_unpickler(case: str, flavour: str) -> None:
    diffs, vm, _ = compare(CASES[case], flavour)
    if (case, flavour) in KNOWN:
        assert diffs, f"{case}/{flavour} now matches: drop it from KNOWN"
        u = REAL[flavour](io.BytesIO(CASES[case]))
        with contextlib.suppress(Exception):
            u.load()
        assert covers(vm, u.rec.events), f"{case}/{flavour}: an over-report must not hide one"
    else:
        assert diffs == []


def test_recorder_never_resolves_a_real_object() -> None:
    u = REAL["c_pickle"](io.BytesIO(canary_reduce(MARKER, via="GLOBAL")))
    result = u.load()
    assert type(result).__name__ == "_Meta" and not MARKER.exists()
    assert u.rec.events == [("call", "builtins.open")]


@pytest.mark.parametrize("case", sorted(FOLD_CASES))
@pytest.mark.parametrize("flavour", ["py_unpickler", "c_pickle"])
def test_a_folded_callee_is_the_one_the_unpickler_calls(case: str, flavour: str) -> None:
    data = FOLD_CASES[case][0]
    u = REAL[flavour](io.BytesIO(data))
    u.rec.fold = True
    u.load()
    real_last = [label for kind, label in u.rec.events if kind == "call"][-1]
    r = resolve(run_streams([decode(data)], flavour, Limits()).effects)[-1]  # type: ignore[arg-type]
    assert f"{r.module}.{r.name}" == real_last
