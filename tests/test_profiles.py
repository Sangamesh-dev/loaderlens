"""Loader profiles (PLAN Task 5): the cited profile data, and evaluate() per profile.

Every input is built here, opcode by opcode, and only decoded: nothing is loaded. The weights-only
expectations (messages included) are the ones tests/test_profiles_oracle.py checks against real
torch.load in each torch venv.
"""

import re
from pathlib import Path

import pytest
from canaries import PROTO2, canary_reduce, clean_state_dict, torch_zip
from test_resolver import CITATION
from test_vm import P2, bu, g

from loaderlens.containers import PickleStream, TorchZip, open_torch_zip
from loaderlens.decoder import decode
from loaderlens.profiles import branches, evaluate, load_profiles
from loaderlens.verdict import Effect, Outcome

T1, T2, T8, T8W, P1 = KEYS = (
    "T1@2.15.0[weights_only=True]",
    "T2@2.15.0[weights_only=False]",
    "T8@2.5.1[default]",
    "T8@2.5.1[weights_only=True]",
    "P1@3.1.2",
)
TORCH = (T1, T2, T8, T8W)
WO = (T1, T8W)
NONE, SAFE, UNKNOWN, SINK = Effect.NONE, Effect.SAFE_ONLY, Effect.UNKNOWN_CALLABLE, Effect.SINK
DONE, RAISE, BLOCKED, UNAN = (
    Outcome.COMPLETES,
    Outcome.RAISES_AFTER_EFFECTS,
    Outcome.BLOCKED_BY_LOADER,
    Outcome.UNANALYZABLE,
)
MARKER = Path("never-opened")  # data only: nothing here is loaded
CITED = re.compile(rf"(?:{CITATION.pattern})(?:-L\d+)?")  # a line or a line range


def zipped(tmp: Path, data: bytes, **kw: object) -> TorchZip:
    return open_torch_zip(torch_zip(tmp, data, **kw))  # type: ignore[arg-type]


def run(key: str, container: TorchZip | PickleStream) -> tuple[Effect, Outcome, tuple[str, ...]]:
    v = evaluate(load_profiles()[key], container, [decode(container_data(container))])
    assert (v.key, v.row) == (key, key[:2])
    return v.effect, v.outcome, v.notes


def container_data(c: TorchZip | PickleStream) -> bytes:
    return c.stream.data if isinstance(c, TorchZip) else c.data


def raw(data: bytes) -> PickleStream:
    return PickleStream("x.pkl", None, data)


def p1_branches(data: bytes) -> list:  # type: ignore[type-arg]
    return branches(load_profiles()[P1], raw(data), [decode(data)])


# --- the data ---------------------------------------------------------------------------------


def test_one_profile_per_row_version_mode() -> None:
    profiles = load_profiles()
    assert list(profiles) == list(KEYS)
    assert [(p.row, p.version, p.mode) for p in profiles.values()] == [
        ("T1", "2.15.0", "weights_only=True"),
        ("T2", "2.15.0", "weights_only=False"),
        ("T8", "2.5.1", "default"),
        ("T8", "2.5.1", "weights_only=True"),
        ("P1", "3.1.2", "default"),
    ]


def test_every_profile_field_cites_its_source() -> None:
    for p in load_profiles().values():
        assert p.sources.keys() == p.fields(), p.key
        for field, src in p.sources.items():
            assert CITED.fullmatch(src), (p.key, field, src)
        if p.weights_only:
            wo = p.weights_only
            assert wo.sources.keys() == wo.fields(), wo.name
            for field, src in wo.sources.items():
                assert CITED.fullmatch(src), (wo.name, field, src)


# torch 2.15.0 adds these to the 2.5.1 default allowlist and drops one (read from each venv's
# _get_allowed_globals(); tests/test_profiles_oracle.py checks the lists against live torch)
ADDED = {
    "builtins.complex", "builtins.set", "torch._utils._rebuild_device_tensor_from_cpu_tensor",
    "torch.bcomplex32", "torch.float4_e2m1fn_x2", "torch.float8_e8m0fnu",
    *(f"torch.int{n}" for n in range(1, 8)),
    *(f"torch.uint{n}" for n in (1, 2, 3, 4, 5, 6, 7, 16, 32, 64)),
}  # fmt: skip
DROPPED = {"torch._utils._rebuild_nested_tensor"}


def test_allowlist_parity_between_2_5_1_and_2_15_0() -> None:
    p = load_profiles()
    new, old = p[T1].weights_only, p[T8W].weights_only
    assert new and old
    assert (len(new.allowed), len(old.allowed)) == (144, 122)
    assert (new.allowed - old.allowed, old.allowed - new.allowed) == (ADDED, DROPPED)


# --- the weights-only machine (T1, T8 weights_only=True) ----------------------------------------

OD = g("collections", "OrderedDict")
WO_CASES: dict[str, tuple[bytes, dict[str, tuple[Effect, Outcome, str]]]] = {
    "stack_global": (
        canary_reduce(MARKER, via="STACK_GLOBAL"),
        {
            T1: (NONE, BLOCKED, "UnpicklingError: Unsupported operand 140"),
            T8W: (NONE, BLOCKED, "UnpicklingError: Unsupported operand 140"),
        },
    ),
    "global_open": (
        canary_reduce(MARKER, via="GLOBAL"),
        {
            T1: (NONE, BLOCKED, "UnpicklingError: Unsupported global: GLOBAL open was not an"),
            T8W: (NONE, BLOCKED, "UnpicklingError: Unsupported global: GLOBAL builtins.open was"),
        },
    ),
    "blocked_module": (
        P2 + g("os", "getcwd") + b")R.",
        {
            T1: (NONE, BLOCKED, "Trying to load unsupported GLOBAL os.getcwd whose module os is"),
            T8W: (NONE, BLOCKED, "Trying to load unsupported GLOBAL os.getcwd whose module os is"),
        },
    ),
    "py2_name_to_blocked_module": (
        P2 + g("__builtin__", "intern") + b".",
        {
            T1: (NONE, BLOCKED, "Trying to load unsupported GLOBAL sys.intern whose module sys"),
            T8W: (NONE, BLOCKED, "Trying to load unsupported GLOBAL sys.intern whose module sys"),
        },
    ),
    "py2_name_without_proto": (  # 2.5.1 maps names only after PROTO 2; 2.15.0 always
        g("__builtin__", "set") + b")R.",
        {
            T1: (SAFE, DONE, ""),
            T8W: (NONE, BLOCKED, "GLOBAL __builtin__.set was not an allowed global"),
        },
    ),
    "set_only_in_2_15_0": (
        P2 + g("__builtin__", "set") + b")R.",
        {T1: (SAFE, DONE, ""), T8W: (NONE, BLOCKED, "GLOBAL builtins.set was not an allowed")},
    ),
    "dtensor": (
        P2 + g("torch.distributed.tensor", "DTensor") + b".",
        {
            T1: (NONE, BLOCKED, "``torch.distributed.tensor`` must be imported to load DTensors"),
            T8W: (NONE, BLOCKED, "GLOBAL torch.distributed.tensor.DTensor was not an allowed"),
        },
    ),
    # A6 review 4: _maybe_decode_ascii(b"storage") == "storage", so torch reads on; a computed
    # typename's value is not modelled
    "computed_typename": (
        P2
        + b"("
        + g("_codecs", "encode")
        + bu("storage")
        + bu("latin1")
        + b"\x86R"
        + g("torch", "FloatStorage")
        + bu("0")
        + bu("cpu")
        + b"K\x01tQ.",
        {T1: (SAFE, UNAN, "typename"), T8W: (SAFE, UNAN, "typename")},
    ),
    "registered_on_import": (  # 2.15.0: import torch -> device_mesh's add_safe_globals
        P2 + g("torch.distributed._mesh_layout", "_FlatLayout") + b")\x81.",
        {
            T1: (SAFE, DONE, ""),
            T8W: (NONE, BLOCKED, "GLOBAL torch.distributed._mesh_layout._FlatLayout was not"),
        },
    ),
    "newobj_allowlisted_class": (
        P2 + OD + b")\x81.",
        {
            T1: (SAFE, DONE, ""),
            T8W: (NONE, BLOCKED, "Can only create new object for nn.Parameter or classes"),
        },
    ),
    "build_on_allowlisted_instance": (
        P2 + OD + b")R}b.",
        {T1: (SAFE, DONE, ""), T8W: (SAFE, DONE, "")},
    ),
    "effect_then_unsupported_opcode": (
        P2 + OD + b")R\x94.",
        {
            T1: (SAFE, BLOCKED, "UnpicklingError: Unsupported operand 148"),
            T8W: (SAFE, BLOCKED, "UnpicklingError: Unsupported operand 148"),
        },
    ),
    "reduce_on_a_non_global": (
        P2 + bu("x") + b")R.",
        {
            T1: (NONE, BLOCKED, "Trying to call reduce for unrecognized function"),
            T8W: (NONE, BLOCKED, "Trying to call reduce for unrecognized function"),
        },
    ),
    "build_on_a_dict": (
        P2 + b"}}b.",
        {
            T1: (NONE, BLOCKED, "Can only build Tensor, Parameter, OrderedDict or types"),
            T8W: (NONE, BLOCKED, "Can only build Tensor, Parameter, OrderedDict or types"),
        },
    ),
    "append_to_a_dict": (
        P2 + b"}" + bu("x") + b"a.",
        {
            T1: (NONE, BLOCKED, "Can only append to lists, but got"),
            T8W: (NONE, BLOCKED, "Can only append to lists, but got"),
        },
    ),
    "setitem_on_a_list": (  # 2.5.1 has no target check: the list itself raises (not modelled)
        P2 + b"]" + bu("k") + bu("v") + b"s.",
        {
            T1: (NONE, BLOCKED, "Can only SETITEM for dict, collections.OrderedDict"),
            T8W: (NONE, UNAN, "SETITEM on a list"),
        },
    ),
    "int_persistent_id": (
        P2 + b"K\x05Q.",
        {
            T1: (UNKNOWN, RAISE, "AssertionError: saved_id must be a tuple, got int"),
            T8W: (NONE, BLOCKED, "persistent_load id must be tuple or int, but got"),
        },
    ),
    "non_storage_persistent_id": (
        P2 + bu("module") + b"\x85Q.",
        {
            T1: (NONE, BLOCKED, "Only persistent_load of storage is allowed, but got"),
            T8W: (NONE, BLOCKED, "Only persistent_load of storage is allowed, but got"),
        },
    ),
    "bad_utf8_short_binstring": (
        P2 + b"U\x01\xff.",
        {T1: (NONE, BLOCKED, "UnicodeDecodeError"), T8W: (NONE, BLOCKED, "UnicodeDecodeError")},
    ),
    "plain_state_dict": (clean_state_dict(), {T1: (NONE, DONE, ""), T8W: (NONE, DONE, "")}),
    "truncated": (
        P2 + OD,
        {T1: (NONE, UNAN, "TRUNCATED"), T8W: (NONE, UNAN, "TRUNCATED")},
    ),
}


@pytest.mark.parametrize("case", WO_CASES)
@pytest.mark.parametrize("key", WO)
def test_weights_only_raise_points(case: str, key: str, tmp_path: Path) -> None:
    data, want = WO_CASES[case]
    effect, outcome, note = want[key]
    got_effect, got_outcome, notes = run(key, zipped(tmp_path, data))
    assert (got_effect, got_outcome) == (effect, outcome)
    assert note in " | ".join(notes)


# --- the pickle machine (T2, T8 default) ------------------------------------------------------

PICKLE_CASES: dict[str, tuple[bytes, tuple[Effect, Outcome]]] = {
    "stack_global": (canary_reduce(MARKER, via="STACK_GLOBAL"), (SINK, DONE)),
    "global_open": (canary_reduce(MARKER, via="GLOBAL"), (SINK, DONE)),
    "unknown_global": (P2 + g("mod", "fn") + b")R.", (UNKNOWN, DONE)),
    "allowlisted_only": (P2 + OD + b")R.", (SAFE, DONE)),
    "py2_builtins_name": (P2 + g("__builtin__", "set") + b")R.", (SAFE, DONE)),
    "plain_state_dict": (clean_state_dict(), (NONE, DONE)),
    "sink_then_c_raises": (  # POP on an empty stack: _pickle.c "unpickling stack underflow"
        P2 + g("builtins", "open") + bu(str(MARKER)) + bu("a") + b"\x86R00.",
        (SINK, RAISE),
    ),
    "truncated": (P2 + OD, (NONE, UNAN)),
    # A6 review 2: find_class imports the module even when nothing calls what it returns
    "uncalled_global": (P2 + g("mod", "x") + b".", (UNKNOWN, DONE)),
    "global_as_safe_arg": (P2 + OD + b"(" + g("mod", "x") + b"tR.", (UNKNOWN, DONE)),
    # A6 review 3: below protocol 3 the base find_class applies _compat_pickle (fix_imports)
    "py2_module_to_sink": (P2 + g("commands", "getoutput") + bu("x") + b"\x85R.", (SINK, DONE)),
    "py2_name_to_sink": (P2 + g("StringIO", "open") + bu("x") + b"\x85R.", (SINK, DONE)),
}


@pytest.mark.parametrize("case", PICKLE_CASES)
@pytest.mark.parametrize("key", (T2, T8))
def test_pickle_profiles(case: str, key: str, tmp_path: Path) -> None:
    data, want = PICKLE_CASES[case]
    assert run(key, zipped(tmp_path, data))[:2] == want


def sid(
    typename: bytes = bu("storage"),
    stype: bytes = g("torch", "FloatStorage"),
    key: bytes = bu("0"),
    loc: bytes = bu("cpu"),
    numel: bytes = b"K\x01",
) -> bytes:
    """BINPERSID (typename, storage type, key, location, numel), the id torch.save writes."""
    return P2 + b"(" + typename + stype + key + loc + numel + b"tQ."


REC = {"archive/data/0": bytes(4)}  # the record torch's reader opens: data/<key>
ALL = dict.fromkeys(TORCH)
# case -> (data.pkl, extra records, {profile: (effect, outcome)}); a missing profile takes "all"
STORAGE_CASES: dict[str, tuple[bytes, dict[str, bytes], dict[str, tuple[Effect, Outcome]]]] = {
    "accepted": (sid(), REC, {"all": (SAFE, DONE)}),
    "untyped_storage": (
        sid(stype=g("torch.storage", "UntypedStorage"), numel=b"K\x04"),
        REC,
        {"all": (SAFE, DONE)},
    ),
    # torch's find_class turns any "<legacy name>Storage" into a StorageType, whatever the module
    "legacy_name_any_module": (
        sid(stype=g("mod", "FloatStorage")),
        REC,
        {T2: (SAFE, DONE), T8: (SAFE, DONE), "all": (NONE, BLOCKED)},
    ),
    "record_missing": (sid(), {}, {"all": (UNKNOWN, RAISE)}),
    "wrong_length": (
        P2 + b"(" + bu("storage") + g("torch", "FloatStorage") + bu("0") + bu("cpu") + b"tQ.",
        REC,
        {"all": (UNKNOWN, RAISE)},
    ),
    "typename_not_storage": (  # weights-only refuses it before the reader runs
        sid(typename=bu("module")),
        REC,
        {T2: (UNKNOWN, RAISE), T8: (UNKNOWN, RAISE), "all": (NONE, BLOCKED)},
    ),
    # no raise is claimed where the source does not make one certain
    "not_a_storage_type": (
        sid(stype=g("collections", "OrderedDict")),
        REC,
        {"all": (UNKNOWN, DONE)},
    ),
    "numel_not_int": (sid(numel=bu("1")), REC, {"all": (UNKNOWN, DONE)}),
    "key_not_str": (sid(key=b"K\x00"), REC, {"all": (UNKNOWN, DONE)}),
    # A6 review 1: torch finds data/0 for this key (observed), so no missing-record raise
    "nul_in_key": (sid(key=bu("0\x00zz")), REC, {"all": (UNKNOWN, DONE)}),
    "nul_in_key_then_sink": (
        sid(key=bu("0\x00zz"))[:-1] + b"0" + g("builtins", "open") + bu("x") + bu("a") + b"\x86R.",
        REC,
        {T2: (SINK, DONE), T8: (SINK, DONE), "all": (UNKNOWN, RAISE)},
    ),
    "non_ascii_key": (
        sid(key=bu("\xe9")),
        {"archive/data/\xe9": bytes(4)},
        {"all": (UNKNOWN, DONE)},
    ),
}


def storage_want(case: str, key: str) -> tuple[Effect, Outcome]:
    want = STORAGE_CASES[case][2]
    return want.get(key, want["all"])


@pytest.mark.parametrize("case", STORAGE_CASES)
@pytest.mark.parametrize("key", TORCH)
def test_persistent_load_is_safe_only_for_the_id_torchs_reader_accepts(
    case: str, key: str, tmp_path: Path
) -> None:
    data, extra, _ = STORAGE_CASES[case]
    assert run(key, zipped(tmp_path, data, extra=extra))[:2] == storage_want(case, key)


@pytest.mark.parametrize("key", TORCH)
def test_torchscript_archives(key: str, tmp_path: Path) -> None:
    z = zipped(tmp_path, clean_state_dict(), extra={"archive/constants.pkl": PROTO2 + b"N."})
    assert z.is_torchscript
    effect, outcome, notes = run(key, z)
    if key == T1:  # RuntimeError before any unpickling
        assert (effect, outcome) == (NONE, BLOCKED)
        assert "Cannot use ``weights_only=True`` with TorchScript archives" in notes[0]
    else:  # dispatched to torch.jit.load: not modelled
        assert (effect, outcome) == (NONE, UNAN)
        assert "torch.jit.load" in notes[0]


# --- pandas P1: pass 1 C _pickle, retry with pickle_compat on the five exception types ---------

LIST_ARGS = P2 + g("builtins", "open") + b"](" + bu(str(MARKER)) + bu("a") + b"eR."


def test_p1_one_pass_when_pass_1_completes_with_known_globals() -> None:
    bs = p1_branches(canary_reduce(MARKER, via="GLOBAL"))
    assert [(b.effect, b.outcome) for b in bs] == [(SINK, DONE)]


def test_p1_retry_runs_what_c_refuses() -> None:
    # C _pickle wants a tuple of args; pickle_compat (pure Python) calls f(*list)
    bs = p1_branches(LIST_ARGS)
    assert [(b.effect, b.outcome) for b in bs] == [(NONE, BLOCKED), (SINK, DONE)]
    assert run(P1, raw(LIST_ARGS))[:2] == (SINK, DONE)  # the worse branch


def test_p1_undecidable_lookup_runs_both_branches_and_remaps_pass_2() -> None:
    data = P2 + g("pandas.core.indexes.numeric", "Int64Index") + b")R."
    a, b = p1_branches(data)
    assert (a.effect, a.outcome, b.effect, b.outcome) == (UNKNOWN, DONE, UNKNOWN, DONE)
    callees = [(c.module, c.name, c.effect.pass_no) for c in b.callables]
    assert ("pandas.core.indexes.base", "Index", 2) in callees
    assert ("pandas.core.indexes.numeric", "Int64Index", 1) in callees


def test_p1_tie_keeps_the_branch_that_runs_more_callables() -> None:
    # pass 1 (C _pickle) raises on the F1_0 float after builtins.open; pass 2 (pure Python)
    # accepts it and runs both opens to completion. Both branches are SINK, so severity ties;
    # the fuller branch (what really ran) must win, for the outcome and for the findings.
    red = g("builtins", "open") + bu(str(MARKER)) + bu("a") + b"\x86R"
    tie = PROTO2 + red + b"F1_0\n" + g("io", "open") + bu(str(MARKER)) + bu("a") + b"\x86R."
    assert run(P1, raw(tie))[:2] == (SINK, DONE)  # pandas completes, not RAISES_AFTER_EFFECTS
    v = evaluate(load_profiles()[P1], raw(tie), [decode(tie)])
    assert {(f.module, f.name) for f in v.findings} == {("builtins", "open"), ("io", "open")}


def test_p1_persistent_id_raises_without_retry() -> None:
    bs = p1_branches(P2 + bu("x") + b"Q.")
    assert [(b.effect, b.outcome) for b in bs] == [(NONE, BLOCKED)]


def test_p1_counts_a_lookup_nothing_calls() -> None:
    assert run(P1, raw(P2 + g("mod", "x") + b"."))[:2] == (UNKNOWN, DONE)


def test_py2_names_map_only_below_protocol_3(tmp_path: Path) -> None:
    p3 = b"\x80\x03" + g("commands", "getoutput") + bu("x") + b"\x85R."  # imports `commands`
    assert run(T2, zipped(tmp_path, p3))[:2] == (UNKNOWN, DONE)


def test_p1_plain_pickle_completes() -> None:
    assert run(P1, raw(clean_state_dict()))[:2] == (NONE, DONE)


# --- B4: the headline vector ------------------------------------------------------------------


def test_stack_global_canary_vector(tmp_path: Path) -> None:
    z = zipped(tmp_path, canary_reduce(MARKER, via="STACK_GLOBAL"))
    vector = {key: run(key, z)[:2] for key in TORCH}
    assert vector == {
        T1: (NONE, BLOCKED),
        T2: (SINK, DONE),
        T8: (SINK, DONE),
        T8W: (NONE, BLOCKED),  # torch 2.5.1's weights-only VM has no STACK_GLOBAL either (oracle)
    }
