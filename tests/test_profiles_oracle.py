"""Oracle for the loader profiles (PLAN Task 5, B3): evaluate() against this venv's real loader.

- weights_only=True: real torch.load on bytes built here. The real weights-only unpickler resolves
  only its own allowlist; the canaries' builtins.open is refused before it resolves.
- weights_only=False: torch.load(pickle_module=<recorder>). Every find_class the recorder sees
  returns a stub, so no real callable resolves. torch's own persistent_load runs (it only reads
  zip records), fed by torch's own find_class remap of legacy storage names to StorageType.
- P1: pandas.read_pickle with both of its unpicklers swapped for recorders (no persistent_load,
  as pandas sets none). Nothing real is resolved there either.

Each test runs in tmp_path, so the canaries' relative marker could only land there, and checks it
never appears. The venv decides the profiles: torch 2.15.0 -> T1, T2; torch 2.5.1 -> T8 x 2.
"""

import _compat_pickle
import _pickle
import io
import pickle
import sys
import types
import warnings
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from canaries import PROTO2, clean_state_dict, torch_zip
from test_benign_models import benign_objects
from test_profiles import (
    LIST_ARGS,
    MARKER,
    P1,
    PICKLE_CASES,
    STORAGE_CASES,
    T1,
    T2,
    T8,
    T8W,
    WO_CASES,
    storage_want,
)
from test_vm import P2, bu, g
from test_vm_oracle import REAL, covers

from loaderlens.containers import PickleStream, open_torch_zip
from loaderlens.decoder import decode
from loaderlens.profiles import branches, evaluate, load_profiles
from loaderlens.verdict import Effect, Outcome
from loaderlens.vm import Limits, run_streams

pytestmark = pytest.mark.oracle

# where evaluate() claims no raise (the id is UNKNOWN, so later effects still count) but torch's
# reader then fails: an over-report of the outcome only (List D); case -> observed exception
OVER_REPORTED = {
    "not_a_storage_type": "AttributeError",  # type object '...' has no attribute 'dtype'
    "numel_not_int": "TypeError",  # "1" * 4 == "1111" reaches get_storage_from_record
}


def _torch() -> Any:
    return pytest.importorskip("torch")


def _keys() -> tuple[str, str]:
    """(weights_only=True profile, pickle profile) for this venv's torch."""
    v = _torch().__version__.split("+")[0]
    if v == "2.15.0":
        return T1, T2
    if v == "2.5.1":
        return T8W, T8
    pytest.skip(f"no profile for torch {v}")


@pytest.fixture(autouse=True)
def _in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.chdir(tmp_path)  # the canaries' relative marker resolves in here
    yield
    assert not (tmp_path / MARKER).exists(), "a canary ran"


def _load(path: Path, **kw: Any) -> str | None:
    """None if torch.load returns; else 'Type: message'."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            _torch().load(path, **kw)
    except Exception as e:  # the outcome is compared, not swallowed
        return f"{type(e).__name__}: {e}"
    return None


# what the real loader does where evaluate() says UNANALYZABLE (List D): note -> observed
UNANALYZABLE_SEEN = {
    "decoder stopped": "EOFError",  # truncated: torch's weights-only VM runs out of input
    "TRUNCATED": "EOFError",  # truncated: C _pickle "Ran out of input"
    "SETITEM on a list": "TypeError",  # 2.5.1 only: list indices must be integers, not str
    # b"storage" passes the typename check, so the reader runs (and finds no data/0 in that zip)
    "persistent id typename computed in the stream": "RuntimeError",
}


def _core(real: str) -> str:
    """The loader's own message inside torch's weights-only wrapper."""
    start = real.find("WeightsUnpickler error: ")
    return real if start < 0 else real[start + 24 :].strip().split("\n")[0]


def _called(events: list[tuple[str, str]], lookups: list[tuple[str, str]]) -> set[str]:
    """Labels of the globals the unpickler called, as the base find_class would name them: the
    recorder sees a name before C _pickle's fix_imports maps it (Lib/_compat_pickle.py)."""
    names = {}
    for m, n in lookups:
        mm, nn = _compat_pickle.NAME_MAPPING.get(
            (m, n), (_compat_pickle.IMPORT_MAPPING.get(m, m), n)
        )
        names[f"{m}.{n}"] = f"{mm}.{nn}"
    return {names.get(x, x) for kind, x in events if kind == "call" and "<" not in x}


def _check(outcome: Outcome, notes: tuple[str, ...], real: str | None) -> None:
    if outcome is Outcome.UNANALYZABLE:  # nothing predicted: what really happens is pinned here
        seen = "loads" if real is None else real.partition(": ")[0]
        assert seen == UNANALYZABLE_SEEN.get(notes[0].split(":")[0], "?"), (notes, real)
        return
    assert (outcome is Outcome.COMPLETES) == (real is None), (outcome, notes, real)
    if real is not None and notes:
        exc, _, message = notes[0].partition(": ")
        assert real.startswith(f"{exc}: ") and message in real, (notes[0], _core(real))


# --- the allowlist read from source is the live one ---------------------------------------------


def test_allowlist_is_the_live_one() -> None:
    wo = load_profiles()[_keys()[0]].weights_only
    assert wo is not None
    from torch._weights_only_unpickler import _get_allowed_globals, _get_user_allowed_globals

    assert set(_get_allowed_globals()) == wo.allowed
    # other tests may have imported torch.distributed.tensor, which registers more (List D)
    assert wo.user_allowed <= set(_get_user_allowed_globals())


# --- weights_only=True: real torch.load ---------------------------------------------------------


def _wo_cases() -> dict[str, tuple[bytes, dict[str, bytes]]]:
    return {k: (data, {}) for k, (data, _) in WO_CASES.items()}


@pytest.mark.parametrize("case", sorted(_wo_cases()))
def test_weights_only_matches_real_torch_load(case: str, tmp_path: Path) -> None:
    key = _keys()[0]
    data, extra = _wo_cases()[case]
    path = torch_zip(tmp_path, data, extra=extra)
    v = evaluate(load_profiles()[key], open_torch_zip(path), [decode(data)])
    if case in WO_CASES:
        assert (v.effect, v.outcome) == WO_CASES[case][1][key][:2]  # the unit-test expectation
    real = _load(path, weights_only=True)
    if case == "dtensor" and key == T1 and "torch.distributed.tensor" in sys.modules:
        # List D: importing torch.distributed.tensor add_safe_globals the DTensor names
        # (torch/distributed/tensor/__init__.py#L61-L73 at v2.15.0); the profile models a
        # process that has only imported torch, where the load raises
        assert real is None, real
        return
    _check(v.outcome, v.notes, real)


def test_benign_models_under_weights_only(tmp_path: Path) -> None:
    torch, key = _torch(), _keys()[0]
    for name, obj in benign_objects().items():
        path = tmp_path / f"{name}.pt"
        torch.save(obj, path)
        z = open_torch_zip(path)
        v = evaluate(load_profiles()[key], z, [decode(z.stream.data)])
        real = _load(path, weights_only=True)
        _check(v.outcome, v.notes, real)
        if name.startswith("full_"):  # the module class is not on the default allowlist
            assert v.outcome is Outcome.BLOCKED_BY_LOADER, (name, v)
        else:
            assert v.outcome is Outcome.COMPLETES, (name, v)


# --- weights_only=False: the recorder as torch's pickle_module ----------------------------------


class _TorchRecorder(REAL["c_pickle"]):  # type: ignore[misc, valid-type]
    """torch subclasses this (UnpicklerWrapper) and assigns its own persistent_load: the base
    getset makes that assignment reach C _pickle, so torch's real storage reader runs."""

    last: Any = None
    persistent_load = _pickle.Unpickler.__dict__["persistent_load"]

    def __init__(self, file: io.BytesIO, **kwargs: object) -> None:  # torch passes encoding=
        super().__init__(file)
        _TorchRecorder.last = self  # self is torch's UnpicklerWrapper subclass


def _record_module() -> types.ModuleType:
    mod = types.ModuleType("loaderlens_recording_pickle")
    mod.Unpickler = _TorchRecorder  # type: ignore[attr-defined]
    return mod


def _pickle_cases() -> dict[str, bytes]:
    return {k: data for k, (data, _) in PICKLE_CASES.items()}


@pytest.mark.parametrize("case", sorted(_pickle_cases()))
def test_pickle_profile_matches_real_torch_load(case: str, tmp_path: Path) -> None:
    key = _keys()[1]
    data = _pickle_cases()[case]
    path = torch_zip(tmp_path, data, extra={"archive/data/0": bytes(4)})
    profile = load_profiles()[key]
    v = evaluate(profile, open_torch_zip(path), [decode(data)])
    _TorchRecorder.last = None
    real = _load(path, weights_only=False, pickle_module=_record_module())
    _check(v.outcome, v.notes if v.outcome is Outcome.UNANALYZABLE else (), real)
    rec = _TorchRecorder.last.rec
    vm = run_streams([decode(data)], profile.passes[0], Limits())  # type: ignore[arg-type]
    assert covers(vm, rec.events), (vm.effects, rec.events)
    called = _called(rec.events, rec.lookups)
    (b,) = branches(profile, open_torch_zip(path), [decode(data)])
    ours = {f"{c.module}.{c.name}" for c in b.callables if c.effect.via == "REDUCE"}
    assert called == {x for x in ours if "<" not in x}, (called, ours)


@pytest.mark.parametrize("weights_only", [True, False])
@pytest.mark.parametrize("case", sorted(STORAGE_CASES))
def test_storage_ids_match_torchs_real_reader(
    case: str, weights_only: bool, tmp_path: Path
) -> None:
    keys = _keys()
    key = keys[0] if weights_only else keys[1]
    if case == "untyped_storage" and not weights_only:
        pytest.skip("the recorder never resolves the real torch.storage.UntypedStorage class")
    data, extra, _ = STORAGE_CASES[case]
    path = torch_zip(tmp_path, data, extra=extra)
    v = evaluate(load_profiles()[key], open_torch_zip(path), [decode(data)])
    assert (v.effect, v.outcome) == storage_want(case, key)
    if weights_only:
        real = _load(path, weights_only=True)
    else:
        real = _load(path, weights_only=False, pickle_module=_record_module())
    if case in OVER_REPORTED and v.outcome is Outcome.COMPLETES:
        assert real is not None and real.startswith(OVER_REPORTED[case] + ": "), real
        return
    _check(v.outcome, v.notes, real)


@pytest.mark.parametrize("weights_only", [True, False])
def test_torchscript_archives(weights_only: bool, tmp_path: Path, monkeypatch: Any) -> None:
    torch, keys = _torch(), _keys()
    key = keys[0] if weights_only else keys[1]

    class JitLoad(Exception):
        pass

    def jit_load(*args: object, **kwargs: object) -> None:
        raise JitLoad("torch.jit.load")

    monkeypatch.setattr(torch.jit, "load", jit_load)
    extra = {"archive/constants.pkl": PROTO2 + b"N."}
    path = torch_zip(tmp_path, clean_state_dict(), extra=extra)
    v = evaluate(load_profiles()[key], open_torch_zip(path), [decode(clean_state_dict())])
    real = _load(path, weights_only=weights_only)
    if v.outcome is Outcome.UNANALYZABLE:  # dispatched to torch.jit.load
        assert real == "JitLoad: torch.jit.load", real
    else:
        assert v.outcome is Outcome.BLOCKED_BY_LOADER
        assert real is not None and real.startswith("RuntimeError: ") and v.notes[0][14:] in real


# --- P1: pandas.read_pickle with both passes recorded -------------------------------------------


class _Pass1(REAL["c_pickle"]):  # type: ignore[misc, valid-type]
    persistent_load = _pickle.Unpickler.__dict__["persistent_load"]  # unset, like pickle.load
    runs: list[Any] = []

    def __init__(self, file: io.BytesIO) -> None:
        super().__init__(file)
        self.runs.append(self)


def _pass2_class() -> Any:
    from pandas.compat import pickle_compat

    class Pass2(pickle_compat.Unpickler, REAL["py_unpickler"]):  # type: ignore[misc, valid-type]
        persistent_load = pickle._Unpickler.persistent_load  # type: ignore[attr-defined]

        def __init__(self, file: io.BytesIO) -> None:
            super().__init__(file)
            _Pass1.runs.append(self)

    return Pass2


def _read_pickle(path: Path, monkeypatch: pytest.MonkeyPatch) -> str | None:
    """pandas.read_pickle with both unpicklers recorded (_Pass1.runs): None, or 'Type: message'."""
    pd = pytest.importorskip("pandas")
    if pd.__version__ != "3.1.2":
        pytest.skip(f"no profile for pandas {pd.__version__}")
    import pandas.io.pickle as pp
    from pandas.compat import pickle_compat

    _Pass1.runs = []
    monkeypatch.setattr(pp, "pickle", types.SimpleNamespace(load=lambda f: _Pass1(f).load()))
    monkeypatch.setattr(pickle_compat, "Unpickler", _pass2_class())
    try:
        pd.read_pickle(path)
    except Exception as e:  # the outcome is compared, not swallowed
        return f"{type(e).__name__}: {e}"
    return None


P1_CASES = {
    "global_open": WO_CASES["global_open"][0],
    "stack_global": WO_CASES["stack_global"][0],
    "list_args": LIST_ARGS,
    "remapped_global": P2 + g("pandas.core.indexes.numeric", "Int64Index") + b")R.",
    "unknown_global": P2 + g("mod", "fn") + b")R.",
    "uncalled_global": P2 + g("mod", "x") + b".",
    "py2_module_to_sink": PICKLE_CASES["py2_module_to_sink"][0],
    "persistent_id": P2 + bu("x") + b"Q.",
    "plain": clean_state_dict(),
    "sink_then_c_raises": PICKLE_CASES["sink_then_c_raises"][0],
}


@pytest.mark.parametrize("case", sorted(P1_CASES))
def test_p1_matches_real_pandas_read_pickle(
    case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pd = pytest.importorskip("pandas")
    if pd.__version__ != "3.1.2":
        pytest.skip(f"no profile for pandas {pd.__version__}")

    data = P1_CASES[case]
    path = tmp_path / "x.pkl"
    path.write_bytes(data)
    real = _read_pickle(path, monkeypatch)
    ran_pass2 = len(_Pass1.runs) == 2
    bs = branches(load_profiles()[P1], PickleStream(str(path), None, data), [decode(data)])
    retried = [b for b in bs if b.notes[:1] and b.notes[0].startswith("retry")]
    match = retried[0] if ran_pass2 else bs[0]
    assert ran_pass2 <= bool(retried), (case, real, bs)
    assert (match.outcome is Outcome.COMPLETES) == (real is None), (case, match, real)
    called = set().union(*(_called(r.rec.events, r.rec.lookups) for r in _Pass1.runs))
    ours = {f"{c.module}.{c.name}" for c in match.callables if c.effect.via == "REDUCE"}
    assert called == {x for x in ours if "<" not in x}, (case, called, ours)


# --- A4: the false-positive gate ----------------------------------------------------------------


def test_benign_models_are_clean_under_every_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every benign model, every profile this venv's loaders back: no effect outside the loader's
    own allowlist, and BLOCKED_BY_LOADER only where the real loader raises too."""
    torch = _torch()
    wo, pk = _keys()
    profiles = load_profiles()
    clean = {Effect.NONE, Effect.SAFE_ONLY}
    rows = []
    for name, obj in benign_objects().items():
        path = tmp_path / f"{name}.pt"
        torch.save(obj, path)
        z = open_torch_zip(path)
        raw = path.read_bytes()
        real = {
            wo: _load(path, weights_only=True),
            pk: _load(path, weights_only=False, pickle_module=_record_module()),
            P1: _read_pickle(path, monkeypatch),
        }
        for key in (wo, pk, P1):
            if key == P1:
                v = evaluate(profiles[key], PickleStream(str(path), None, raw), [decode(raw)])
            else:
                v = evaluate(profiles[key], z, [decode(z.stream.data)])
            rows.append(f"{name:16} {key:30} {v.effect.value:16} {v.outcome.value}")
            assert v.effect in clean, (name, key, v)
            assert v.outcome in (Outcome.COMPLETES, Outcome.BLOCKED_BY_LOADER), (name, key, v)
            assert (v.outcome is Outcome.COMPLETES) == (real[key] is None), (
                name,
                key,
                v,
                real[key],
            )
    print("\n" + "\n".join(rows))
