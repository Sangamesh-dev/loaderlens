import pickletools
import struct
from pathlib import Path

import pytest
from canaries import call_pickle, canary_reduce, clean_state_dict

from loaderlens.decoder import StopReason, decode
from loaderlens.vm import MODELLED, NOT_MODELLED, Limits, VMResult, run_streams

P2, P4 = b"\x80\x02", b"\x80\x04"
FLAVOURS = ("c_pickle", "py_unpickler")


def su(s: str) -> bytes:  # SHORT_BINUNICODE
    return b"\x8c" + bytes([len(s.encode())]) + s.encode()


def bu(s: str) -> bytes:  # BINUNICODE
    return b"X" + struct.pack("<I", len(s.encode())) + s.encode()


def g(module: str, name: str) -> bytes:  # GLOBAL
    return b"c" + f"{module}\n{name}\n".encode()


def vm(data: bytes, flavour: str = "py_unpickler", limits: Limits | None = None) -> VMResult:
    return run_streams([decode(data)], flavour, limits or Limits())  # type: ignore[arg-type]


def calls(r: VMResult) -> list[tuple[str, str, str]]:
    return [(e.module, e.name, e.via) for e in r.effects]


# --- globals and invocations ---------------------------------------------------------------


@pytest.mark.parametrize("flavour", FLAVOURS)
@pytest.mark.parametrize("via", ["GLOBAL", "STACK_GLOBAL", "MEMO"])
def test_canary_reduces_builtins_open(tmp_path: Path, via: str, flavour: str) -> None:
    r = vm(canary_reduce(tmp_path / "m", via=via), flavour)  # type: ignore[arg-type]
    assert calls(r) == [("builtins", "open", "REDUCE")]
    assert r.stop is None and r.stop_pos is None


def test_effect_carries_positions_stream_and_pass() -> None:
    r = vm(P2 + g("mod", "fn") + b")R.")
    (e,) = r.effects
    assert (e.pos, e.global_pos, e.stream, e.pass_no) == (2 + 8 + 1, 2, 0, 1)


def test_clean_state_dict_has_no_effects() -> None:
    r = vm(clean_state_dict())
    assert r.effects == () and r.stop is None


def test_stack_global_from_memoized_strings() -> None:
    data = P4 + su("builtins") + b"\x94" + su("open") + b"\x94" + b"00" + b"h\x00h\x01\x93)R."
    assert calls(vm(data)) == [("builtins", "open", "REDUCE")]


def test_stack_global_from_call_result_is_dynamic_never_dropped() -> None:
    data = P4 + g("mod", "fn") + b")R" + su("name") + b"\x93)R."
    r = vm(data)
    assert calls(r) == [("mod", "fn", "REDUCE"), ("<dynamic>", "<dynamic>", "REDUCE")]
    assert [(gr.module, gr.name) for gr in r.globals] == [("mod", "fn"), ("<dynamic>", "<dynamic>")]


def test_stack_global_with_non_str_constants_raises() -> None:
    r = vm(P4 + b"K\x01K\x02\x93.")  # both unpicklers: "STACK_GLOBAL requires str"
    assert r.stop is StopReason.MALFORMED and r.stop_pos == 6 and r.globals == ()


def test_calling_a_call_result_names_the_result() -> None:
    data = P2 + g("builtins", "getattr") + g("mod", "obj") + bu("attr") + b"\x86R" + b")R."
    assert calls(vm(data)) == [("builtins", "getattr", "REDUCE"), ("<result of #0>", "", "REDUCE")]


def test_newobj_and_newobj_ex() -> None:
    assert calls(vm(P2 + g("mod", "Cls") + b")\x81.")) == [("mod", "Cls", "NEWOBJ")]
    assert calls(vm(P4 + g("mod", "Cls") + b")}\x92.")) == [("mod", "Cls", "NEWOBJ_EX")]


def test_obj_and_inst() -> None:
    assert calls(vm(b"(cmod\nCls\nI1\no.")) == [("mod", "Cls", "OBJ")]
    assert calls(vm(b"(I1\nimod\nCls\n.")) == [("mod", "Cls", "INST")]


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        # an instance made through __new__ calls its class's __setstate__
        (P2 + g("mod", "Cls") + b")\x81}b.", [("mod", "Cls", "NEWOBJ"), ("mod", "Cls", "BUILD")]),
        (b"(cmod\nCls\no}b.", [("mod", "Cls", "OBJ"), ("mod", "Cls", "BUILD")]),
        (b"(imod\nCls\n}b.", [("mod", "Cls", "INST"), ("mod", "Cls", "BUILD")]),
        # a call's result is unknown, so its setstate is named after the result
        (
            P2 + g("mod", "fn") + b")R}b.",
            [("mod", "fn", "REDUCE"), ("<result of #0>", "", "BUILD")],
        ),
        # BUILD on a global object
        (P2 + g("mod", "Cls") + b"}b.", [("mod", "Cls", "BUILD")]),
    ],
)
def test_build_calls_setstate_on_the_objects_class(data: bytes, expected: list[tuple]) -> None:
    assert calls(vm(data)) == expected


def test_build_on_a_container() -> None:
    assert vm(b"}Nb.").stop is None  # empty state: no-op
    r = vm(b"}(I1\nI2\ndb.")  # dict has no __dict__ for a non-empty state
    assert r.stop is StopReason.MALFORMED and r.stop_pos == 9
    r = vm(b"}cmod\nfn\n)Rb.")  # state is a call result: can't tell
    assert calls(r) == [("mod", "fn", "REDUCE")]
    assert r.stop is StopReason.UNMODELLED_OPCODE and r.stop_pos == 11


def test_ext_codes() -> None:
    r = vm(P2 + b"\x82\x05)R.")
    assert calls(r) == [("ext:5", "", "EXT"), ("ext:5", "", "REDUCE")]
    assert calls(vm(P2 + b"\x83\x05\x01N.")) == [("ext:261", "", "EXT")]
    r = vm(P2 + b"\x82\x00.")  # both unpicklers: "EXT specifies code <= 0"
    assert r.stop is StopReason.MALFORMED and r.stop_pos == 2


def test_persistent_ids() -> None:
    assert calls(vm(b"Pabc\n.")) == [("persistent_load", "", "PERSID")]
    assert calls(vm(P2 + bu("abc") + b"Q.")) == [("persistent_load", "", "BINPERSID")]
    pid = P2 + b"(" + bu("storage") + g("torch", "FloatStorage") + bu("0") + b"K\x01tQ."
    (e,) = vm(pid).effects  # the id's shape, for the profile to check
    assert e.const_args is not None and e.const_args[0::2] == ("storage", "0")
    assert vm(P2 + b"]Q.").effects[0].const_args is None  # not a tuple


def test_container_methods_on_objects_are_effects() -> None:
    obj = P2 + g("mod", "fn") + b")R"
    assert calls(vm(obj + b"Na."))[1:] == [("<result of #0>", "", "APPEND")]
    assert calls(vm(obj + b"(NNe."))[1:] == [("<result of #0>", "", "APPENDS")]
    assert calls(vm(obj + b"NNs."))[1:] == [("<result of #0>", "", "SETITEM")]
    assert calls(vm(obj + b"(NNNNu."))[1:] == [("<result of #0>", "", "SETITEMS")] * 2
    assert (
        calls(vm(P4 + g("mod", "fn") + b")R(NN\x90."))[1:]
        == [("<result of #0>", "", "ADDITEMS")] * 2
    )


def test_container_methods_on_builtin_containers_are_not_effects() -> None:
    for data in (b"]Na.", b"](NNe.", b"}NNs.", b"}(NNNNu.", P4 + b"\x8f(K\x01\x90."):
        r = vm(data)
        assert r.effects == () and r.stop is None, data


def test_nested_containers() -> None:
    import pickle

    r = vm(pickle.dumps({"a": [1, (2, {3}), frozenset({4})], "b": {"c": [[], {}]}}, protocol=4))
    assert r.effects == () and r.stop is None


# --- raises the real unpicklers make -------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "pos"),
    [
        (b"Np-1\n.", 1),  # negative PUT argument
        (b"g5\n.", 0),  # memo value not found
        (P2 + b"h\x03.", 2),  # BINGET of a missing index
        (b"t.", 0),  # TUPLE without a MARK
        (b".", 0),  # STOP on an empty stack
        (b"0.", 0),  # POP on an empty stack and no mark
        (b"(I1\nd.", 4),  # DICT with an odd number of items
        (b"Na.", 1),  # APPEND with no target under the value
        (b"NN)R.", 3),  # REDUCE on None
        (b"N)\x81.", 2),  # NEWOBJ on None
        (P4 + b"](]]d" + b".", 6),  # a list as a dict key
    ],
)
def test_raises_stop_malformed_at_the_op(data: bytes, pos: int) -> None:
    for flavour in FLAVOURS:
        r = vm(data, flavour)
        assert (r.stop, r.stop_pos) == (StopReason.MALFORMED, pos), flavour


def test_truncation_after_an_effect_keeps_the_effect(tmp_path: Path) -> None:
    data = canary_reduce(tmp_path / "m", via="GLOBAL")[:-1]
    r = vm(data)
    assert calls(r) == [("builtins", "open", "REDUCE")]
    assert (r.stop, r.stop_pos) == (StopReason.TRUNCATED, len(data))


# --- flavour differences --------------------------------------------------------------------


def test_empty_module_line_per_flavour() -> None:
    py = vm(b"c\nopen\nN.", "py_unpickler")
    assert [(x.module, x.name) for x in py.globals] == [("", "open")] and py.stop is None
    c = vm(b"c\nopen\nN.", "c_pickle")
    assert (c.stop, c.stop_pos, c.globals) == (StopReason.MALFORMED, 0, ())


def test_global_without_final_newline_per_flavour() -> None:
    py = vm(b"cbuiltins\nopen", "py_unpickler")
    assert [(x.module, x.name) for x in py.globals] == [("builtins", "ope")]
    assert (py.stop, py.stop_pos) == (StopReason.TRUNCATED, 14)
    c = vm(b"cbuiltins\nopen", "c_pickle")
    assert (c.stop, c.stop_pos, c.globals) == (StopReason.TRUNCATED, 0, ())


def test_frame_longer_than_the_data_per_flavour() -> None:
    data = P4 + b"\x95" + (100).to_bytes(8, "little") + b"N."
    assert vm(data, "py_unpickler").stop is None
    c = vm(data, "c_pickle")
    assert (c.stop, c.stop_pos) == (StopReason.MALFORMED, 2)


def test_new_frame_inside_a_frame_per_flavour() -> None:
    data = P4 + b"\x95" + (10).to_bytes(8, "little") + b"\x95" + (1).to_bytes(8, "little") + b"N."
    py = vm(data, "py_unpickler")
    assert (py.stop, py.stop_pos) == (StopReason.MALFORMED, 11)
    assert vm(data, "c_pickle").stop is None


@pytest.mark.parametrize("flavour", FLAVOURS)
def test_op_straddling_a_frame_end_is_unmodelled(flavour: str) -> None:
    # py raises; C over a file object loses the frame's tail, over a bytes buffer it reads on
    data = P4 + b"\x95" + (3).to_bytes(8, "little") + bu("a") + b"."
    r = vm(data, flavour)
    assert (r.stop, r.stop_pos) == (StopReason.UNMODELLED_OPCODE, 11)


def test_c_frame_inside_a_frame_starts_a_new_frame() -> None:
    data = P4 + b"\x95" + (9).to_bytes(8, "little") + b"\x95" + (3).to_bytes(8, "little") + bu("a")
    r = vm(data + b".", "c_pickle")
    assert (r.stop, r.stop_pos) == (StopReason.UNMODELLED_OPCODE, 20)


def test_inst_without_mark_per_flavour() -> None:
    py = vm(b"imod\nCls\n.", "py_unpickler")  # find_class, then pop_mark raises
    assert [(x.module, x.name) for x in py.globals] == [("mod", "Cls")]
    assert (py.stop, py.stop_pos) == (StopReason.MALFORMED, 0)
    c = vm(b"imod\nCls\n.", "c_pickle")  # _pickle.c load_inst looks for the MARK first
    assert (c.globals, c.stop, c.stop_pos) == ((), StopReason.MALFORMED, 0)


def test_reduce_args_must_be_a_tuple_in_c() -> None:
    data = P2 + g("mod", "fn") + b"]R."  # a list as the argument
    assert calls(vm(data, "py_unpickler")) == [("mod", "fn", "REDUCE")]
    c = vm(data, "c_pickle")
    assert (c.effects, c.stop, c.stop_pos) == ((), StopReason.MALFORMED, 11)


def test_empty_appends_per_flavour() -> None:
    obj = P2 + g("mod", "fn") + b")R(e."
    assert calls(vm(obj, "py_unpickler"))[1:] == [("<result of #0>", "", "APPENDS")]
    assert calls(vm(obj, "c_pickle"))[1:] == []
    assert vm(b")(e.", "c_pickle").stop is None  # C returns before looking at the target
    assert vm(b")(e.", "py_unpickler").stop is StopReason.MALFORMED  # tuple has no extend/append


def test_non_ascii_string_operand_is_unmodelled() -> None:
    r = vm(b"S'\\xe9'\n.")  # value depends on the loader's encoding (ADR 0003)
    assert (r.stop, r.stop_pos) == (StopReason.UNMODELLED_OPCODE, 0)


# --- decoder stops --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "reason", "pos"),
    [
        (b"\x80\x06N.", StopReason.UNSUPPORTED_PROTOCOL, 0),
        (b"\x80\x05\x97.", StopReason.BUFFER_OPCODE, 2),
        (b"N\xff.", StopReason.INVALID_OPCODE, 1),
        (b"NN", StopReason.TRUNCATED, 2),
    ],
)
def test_decoder_stops_carry_through(data: bytes, reason: StopReason, pos: int) -> None:
    r = vm(data)
    assert (r.stop, r.stop_pos) == (reason, pos)


# --- caps -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("limits", "data", "pos", "n_effects"),
    [
        (Limits(max_stack=3), b"NNNN.", 3, 0),
        (Limits(max_memo=1), b"Np0\np1\n.", 4, 0),
        (Limits(max_marks=2), b"(((t.", 2, 0),
        (Limits(max_nesting=2), b"]]]aa.", 4, 0),
        (Limits(max_effects=1), P2 + g("m", "f") + b")R" + g("m", "g") + b")R.", 15, 1),
    ],
)
def test_caps_stop_with_limit_exceeded(
    limits: Limits, data: bytes, pos: int, n_effects: int
) -> None:
    r = vm(data, limits=limits)
    assert (r.stop, r.stop_pos, len(r.effects)) == (StopReason.LIMIT_EXCEEDED, pos, n_effects)


def test_default_limits() -> None:
    assert Limits() == Limits(100_000, 100_000, 10_000, 1_000, 10_000, 1_000_000)


# --- streams --------------------------------------------------------------------------------


def test_streams_are_tagged_and_result_ids_continue() -> None:
    first = decode(call_pickle("mod", "fn", "x"))
    second = decode(P2 + g("mod", "gn") + b")R)R.")
    r = run_streams([first, second], "py_unpickler", Limits())
    assert [(e.module, e.stream) for e in r.effects] == [
        ("mod", 0),
        ("mod", 1),
        ("<result of #1>", 1),
    ]


def test_a_stop_ends_every_later_stream() -> None:
    r = run_streams(
        [decode(b"t."), decode(call_pickle("mod", "fn", "x"))], "py_unpickler", Limits()
    )
    assert r.effects == () and r.stop is StopReason.MALFORMED


# --- coverage -------------------------------------------------------------------------------


def test_every_opcode_is_modelled_or_listed() -> None:
    names = {op.name for op in pickletools.opcodes}
    assert MODELLED | NOT_MODELLED == names and not MODELLED & NOT_MODELLED


# --- hashing dict keys and set items (an object's __hash__ / __eq__ is code it chose) -------

K, L = g("mod", "K"), g("mod", "L")
HK, HL, EK, EL = ("mod", "K", "HASH"), ("mod", "L", "HASH"), ("mod", "K", "EQ"), ("mod", "L", "EQ")


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (P2 + b"(" + K + b"I1\nd.", [HK]),  # DICT
        (P2 + b"}" + K + b"I1\ns.", [HK]),  # SETITEM on a dict
        (P2 + b"}(" + K + b"I1\nu.", [HK]),  # SETITEMS on a dict
        (P4 + b"\x8f(" + K + b"\x90.", [HK]),  # ADDITEMS on a set
        (P4 + b"(" + K + b"\x91.", [HK]),  # FROZENSET
        (P2 + b"(" + K + b"\x85I1\nd.", [HK]),  # a tuple key hashes its items
        (
            P2 + b"}" + g("mod", "fn") + b")RI1\ns.",
            [("mod", "fn", "REDUCE"), ("<result of #0>", "", "HASH")],
        ),
        (
            P2 + b"}" + g("mod", "Cls") + b")\x81I1\ns.",
            [("mod", "Cls", "NEWOBJ"), ("mod", "Cls", "HASH")],
        ),
        (P2 + b"(I1\nI2\nd.", []),  # constants run no code
    ],
)
def test_object_keys_are_hashed(data: bytes, expected: list[tuple[str, str, str]]) -> None:
    for flavour in FLAVOURS:
        r = vm(data, flavour)
        assert (calls(r), r.stop) == (expected, None), flavour


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (P2 + b"(" + K + b"I1\n" + L + b"I2\nd.", [HK, HL, EK, EL]),  # K.__eq__(L), L.__eq__(K)
        (P2 + b"(I0\nI1\n" + K + b"I2\nd.", [HK, EK]),  # 0.__eq__(K) defers to K
        (P2 + b"(" + K + b"I1\nI0\nI2\nd.", [HK, EK]),
        (P2 + b"(" + K + b"q\x00I1\nh\x00I2\nd.", [HK, HK]),  # the same object: identity, no __eq__
        (P2 + b"(" + K + b"\x85I1\n" + L + b"\x85I2\nd.", [HK, HL, EK, EL]),  # tuples: item by item
        (P2 + b"(I1\n" + K + b"\x86I1\nI2\n" + L + b"\x86I2\nd.", [HK, HL]),  # 1 != 2 ends it
        (P4 + b"\x8f(" + K + L + b"\x90.", [HK, HL, EK, EL]),
    ],
)
def test_colliding_keys_are_compared(data: bytes, expected: list[tuple[str, str, str]]) -> None:
    # an object chooses its own hash, so any earlier key may collide with it
    for flavour in FLAVOURS:
        r = vm(data, flavour)
        assert (calls(r), r.stop) == (expected, None), flavour


def test_unhashable_item_in_a_tuple_key_raises_after_earlier_hashes() -> None:
    r = vm(P2 + b"(" + K + b"]\x86I1\nd.")
    assert (calls(r), r.stop) == ([HK], StopReason.MALFORMED)


@pytest.mark.parametrize(
    "data", [P2 + b"(" + K + b"I1\n" + L + b"d.", P2 + b"}(" + K + b"I1\n" + L + b"u."]
)
def test_odd_items_per_flavour(data: bytes) -> None:
    py = vm(data, "py_unpickler")  # pickle.py inserts the whole pairs, then hits IndexError
    assert (calls(py), py.stop) == ([HK], StopReason.MALFORMED)
    c = vm(data, "c_pickle")  # _pickle.c checks the count first
    assert (calls(c), c.stop) == ([], StopReason.MALFORMED)


def test_frozenset_keys_holding_objects_are_unmodelled() -> None:
    # frozenset == frozenset runs a subset check: how often each item's __eq__ runs is not modelled
    r = vm(P4 + b"((" + K + b"\x91I1\n(" + L + b"\x91I2\nd.")
    assert (calls(r), r.stop) == ([HK, HL], StopReason.UNMODELLED_OPCODE)


def test_build_with_object_keys_in_its_state_is_unmodelled() -> None:
    # without __setstate__ the loader re-inserts each state key into the instance __dict__
    r = vm(P2 + g("mod", "Cls") + b")\x81(" + K + b"I1\ndb.")
    assert calls(r) == [("mod", "Cls", "NEWOBJ"), HK, ("mod", "Cls", "BUILD")]
    assert r.stop is StopReason.UNMODELLED_OPCODE


def test_comparisons_are_capped() -> None:
    r = vm(P4 + b"\x8f(" + K * 5 + b"\x90.", limits=Limits(max_compares=3))
    assert r.stop is StopReason.LIMIT_EXCEEDED


@pytest.mark.parametrize("flavour", FLAVOURS)
def test_memo_index_at_or_past_max_memo_is_a_limit(flavour: str) -> None:
    # _pickle.c grows its memo array to 2 * index: index 2**32-1 asks for 64 GiB (MemoryError
    # under a 256 MiB cap; uncapped it depends on the machine: UNVERIFIED). Pickler-made memo
    # indices count up from 0, so an index this far out is a crafted stream.
    r = vm(P2 + b"Nr\xff\xff\xff\xff.", flavour)
    assert (r.stop, r.stop_pos) == (StopReason.LIMIT_EXCEEDED, 3)
    assert vm(P2 + b"Nr\x05\x00\x00\x00.", flavour, Limits(max_memo=6)).stop is None


# --- protocol calls: unpacking *args / **kwargs, or reading a BUILD state, runs the object's own
# __iter__ / __len__ / keys / __bool__ / items (pickle.py; _pickle.c raises on a non-tuple/dict) --

PK, PL = ("mod", "K", "PROTOCOL"), ("mod", "L", "PROTOCOL")
FN, A = ("mod", "fn", "REDUCE"), ("mod", "A", "REDUCE")
R0 = ("<result of #0>", "", "PROTOCOL")


@pytest.mark.parametrize(
    ("data", "py", "c"),
    [
        (P2 + g("mod", "fn") + K + b"R.", [PK, FN], [FN]),
        (P2 + g("mod", "fn") + g("mod", "A") + b")RR.", [A, R0, FN], [A, FN]),
        (
            P2 + g("mod", "Cls") + K + b"\x81.",
            [PK, ("mod", "Cls", "NEWOBJ")],
            [("mod", "Cls", "NEWOBJ")],
        ),
        (
            P4 + g("mod", "Cls") + b")" + g("mod", "A") + b")R\x92.",
            [A, R0, ("mod", "Cls", "NEWOBJ_EX")],
            [A, ("mod", "Cls", "NEWOBJ_EX")],
        ),
    ],
)
def test_unpacking_an_object_runs_its_protocol_methods(data: bytes, py: list, c: list) -> None:
    for flavour, expected in (("py_unpickler", py), ("c_pickle", c)):
        r = vm(data, flavour)
        assert calls(r) == expected, flavour


@pytest.mark.parametrize(
    ("state", "extra"), [(K, [PK]), (K + L + b"\x86", [PK, PL]), (b"N" + K + b"\x86", [PK])]
)
def test_build_reads_an_object_state_in_py(state: bytes, extra: list) -> None:
    # pickle.py load_build without __setstate__: `if state:` then state.items(), same for slotstate
    data = P2 + g("mod", "Cls") + b")\x81" + state + b"b."
    base = [("mod", "Cls", "NEWOBJ"), ("mod", "Cls", "BUILD")]
    assert calls(vm(data, "py_unpickler")) == base + extra
    assert calls(vm(data, "c_pickle")) == base  # C: setstate(state), or "not a dictionary"


@pytest.mark.parametrize(
    ("data", "via"),
    [
        (P4 + g("mod", "SetMaker") + b")R(" + K + L + b"\x90.", "ADDITEMS"),
        (P2 + g("mod", "DictMaker") + b")R(" + K + b"N" + L + b"Nu.", "SETITEMS"),
    ],
)
def test_object_target_may_hash_its_keys(data: bytes, via: str) -> None:
    # the target may be a real set or dict (C _PySet_Update hashes, calls no add): over-report
    r0 = ("<result of #0>", "", via)
    for flavour in FLAVOURS:
        r = vm(data, flavour)
        assert calls(r)[1:] == [r0, r0, HK, EK, HL, EL] and r.stop is None, flavour


def test_object_target_with_constant_keys_hashes_nothing() -> None:
    assert calls(vm(P2 + g("mod", "D") + b")RI1\nNs.")) == [
        ("mod", "D", "REDUCE"),
        ("<result of #0>", "", "SETITEM"),
    ]


@pytest.mark.parametrize("state", [b"}", b"K\x00", b"]"])
def test_c_build_on_a_builtin_needs_a_none_state(state: bytes) -> None:
    # _pickle.c load_build checks `state != Py_None`, then needs a dict and an instance __dict__
    data = P2 + b"]" + state + b"b."
    assert vm(data, "c_pickle").stop is StopReason.MALFORMED
    assert vm(data, "py_unpickler").stop is None  # pickle.py: `if state:`
    assert vm(P2 + b"]Nb.", "c_pickle").stop is None


# --- text literals are read per flavour (tests/test_literals.py has the observed table) ---------

SYSTEM = b"cos\nsystem\n(S'x'\ntR."


@pytest.mark.parametrize("literal", [b"I0x10\n", b"L0x10L\n", b"I0b11\n", b"F1.5\n", b"Finf\n"])
def test_a_sink_after_a_literal_both_flavours_read_is_reported(literal: bytes) -> None:
    for flavour in FLAVOURS:
        r = vm(literal + b"0" + SYSTEM, flavour)
        assert (calls(r), r.stop) == ([("os", "system", "REDUCE")], None), flavour


@pytest.mark.parametrize(
    ("literal", "py_stop", "c_stop"),
    [
        (b"I010\n", StopReason.MALFORMED, None),  # py int("010", 0) raises; C reads octal 8
        (b"I+01\n", StopReason.MALFORMED, None),
        (b"F1_0\n", None, StopReason.MALFORMED),  # C float has no underscores
        (b"F1e999\n", None, StopReason.MALFORMED),  # C: OverflowError
        (b"I07777777777777\n", StopReason.MALFORMED, StopReason.UNMODELLED_OPCODE),  # C long width
    ],
)
def test_a_literal_one_flavour_refuses_stops_only_that_flavour(
    literal: bytes, py_stop: StopReason | None, c_stop: StopReason | None
) -> None:
    for flavour, stop in (("py_unpickler", py_stop), ("c_pickle", c_stop)):
        r = vm(literal + b"0" + SYSTEM, flavour)
        assert r.stop is stop, flavour
        assert calls(r) == ([] if stop else [("os", "system", "REDUCE")]), flavour
        if stop:
            assert r.stop_pos == 0, flavour
