"""Resolver: classify each callable a pickle reaches, from its strings only (ADR 0004).

Folding tests run the VM on bytes built here; nothing is loaded or imported.
"""

import re

import pytest
from test_vm import g, vm

from loaderlens.resolver import (
    CallableClass,
    classify,
    classify_name,
    load_seed_entries,
    normalize,
    resolve,
)
from loaderlens.vm import DYNAMIC, CallEffect, GlobalRef

D, G, A, U = (
    CallableClass.DIRECT_SINK,
    CallableClass.KNOWN_GADGET,
    CallableClass.ALLOWLISTED,
    CallableClass.UNKNOWN,
)


@pytest.mark.parametrize(
    ("module", "name"),
    [
        ("os", "system"),
        ("os", "popen"),
        ("os", "execv"),
        ("os", "execlp"),
        ("os", "spawnv"),
        ("os", "posix_spawn"),
        ("subprocess", "Popen"),
        ("subprocess", "run"),
        ("subprocess", "check_output"),
        ("subprocess", "getstatusoutput"),
        ("builtins", "eval"),
        ("builtins", "exec"),
        ("builtins", "compile"),
        ("builtins", "__import__"),
        ("builtins", "open"),
        ("builtins", "breakpoint"),
        ("pty", "spawn"),
        ("runpy", "_run_code"),
        ("runpy", "run_module"),
        ("runpy", "run_path"),
        ("importlib", "import_module"),
        ("socket", "socket"),
        ("socket", "create_connection"),
        ("shutil", "rmtree"),
    ],
)
def test_direct_sinks(module: str, name: str) -> None:
    assert classify_name(module, name)[0] is D


@pytest.mark.parametrize(
    ("module", "name"),
    [
        ("builtins", "getattr"),
        ("builtins", "setattr"),
        ("operator", "attrgetter"),
        ("operator", "methodcaller"),
        ("functools", "partial"),
        ("pickle", "loads"),
        ("pickle", "load"),
        ("pickle", "_loads"),
        ("torch", "load"),
        ("numpy", "load"),
        ("joblib", "load"),
        ("pandas", "read_pickle"),
        ("marshal", "loads"),
        ("types", "FunctionType"),
        ("types", "CodeType"),
        ("pydoc", "locate"),  # Hide-and-Seek Table VI
        ("cProfile", "Profile.run"),
        ("xml.etree.ElementTree", "ElementTree.write"),
    ],
)
def test_known_gadgets(module: str, name: str) -> None:
    assert classify_name(module, name)[0] is G


@pytest.mark.parametrize(
    ("module", "name", "cls"),
    [
        ("posix", "system", D),
        ("nt", "system", D),
        ("__builtin__", "eval", D),
        ("cPickle", "loads", G),
        ("_pickle", "loads", G),
    ],
)
def test_aliases_classify_as_their_module(module: str, name: str, cls: CallableClass) -> None:
    assert classify_name(module, name)[0] is cls


def test_normalize_maps_python2_and_c_module_names() -> None:
    assert [
        normalize(m, "f")
        for m in ("posix", "nt", "__builtin__", "cPickle", "copy_reg", "_pickle", "os.path")
    ] == [
        ("os", "f"),
        ("os", "f"),
        ("builtins", "f"),
        ("pickle", "f"),
        ("copyreg", "f"),
        ("pickle", "f"),
        ("os.path", "f"),
    ]


def test_torch_rebuild_is_allowlisted() -> None:
    cls, source = classify_name("torch._utils", "_rebuild_tensor_v2")
    assert cls is A and source is not None and "torch/_utils.py#L229" in source
    assert classify_name("collections", "OrderedDict")[0] is A
    assert classify_name("numpy._core.multiarray", "_reconstruct")[0] is A


def test_torch_nn_flatten_is_allowlisted() -> None:
    cls, source = classify_name("torch.nn.modules.flatten", "Flatten")
    assert cls is A and source is not None and "nn/modules/flatten.py#L12" in source


@pytest.mark.parametrize(
    ("module", "name"),
    [("mymod", "f"), (DYNAMIC, DYNAMIC), ("<result of #0>", ""), ("os", "path"), ("ext:1", "")],
)
def test_unknown_default(module: str, name: str) -> None:
    assert classify_name(module, name) == (U, None)


@pytest.mark.parametrize(
    ("module", "name", "cls"),
    [
        ("xml.etree", "ElementTree.ElementTree.write", G),  # the full dotted path matches
        ("anything", "os.system", D),  # the final attribute: os.system on any module's `os`
        ("os", "path.os.system", D),
        ("x", "pickle.loads", G),
        ("torch", "_utils._rebuild_tensor_v2", A),
    ],
)
def test_dotted_names_classify_full_path_and_final_attribute(
    module: str, name: str, cls: CallableClass
) -> None:
    assert classify_name(module, name)[0] is cls


def test_classify_returns_the_effect_and_its_source() -> None:
    e = CallEffect("posix", "system", "REDUCE", 9, 0, 0, 1)
    r = classify(e)
    assert (r.effect, r.module, r.name, r.cls) == (e, "os", "system", D)
    assert r.source is not None and r.source.endswith("posixmodule.c#L5746")


# --- constant getattr / __import__ chains fold to the callee they reach ---------------------

IMPORT = g("builtins", "__import__") + b"(S'os'\ntR"
CALL_X = b"(S'x'\ntR."


def folded(data: bytes) -> list[tuple[str, str, CallableClass]]:
    return [(r.module, r.name, r.cls) for r in resolve(vm(data).effects)]


# name -> (pickle, its last call as the resolver folds it). test_vm_oracle.py checks each
# against the callee the real unpicklers reach, with recorder stubs.
FOLD_CASES: dict[str, tuple[bytes, tuple[str, str, CallableClass]]] = {
    "getattr_of_import": (
        g("builtins", "getattr") + b"(" + IMPORT + b"S'system'\ntR" + CALL_X,
        ("os", "system", D),
    ),
    "getattr_chain_on_a_global": (
        g("builtins", "getattr")
        + b"("
        + g("builtins", "getattr")
        + b"("
        + g("os", "path")
        + b"S'os'\ntRS'system'\ntR"
        + CALL_X,
        ("os", "path.os.system", D),
    ),
    "import_module_then_getattr": (
        g("builtins", "getattr")
        + b"("
        + g("importlib", "import_module")
        + b"(S'subprocess'\ntRS'Popen'\ntR"
        + CALL_X,
        ("subprocess", "Popen", D),
    ),
}


@pytest.mark.parametrize("case", sorted(FOLD_CASES))
def test_constant_chains_fold_to_the_callee_they_reach(case: str) -> None:
    data, last = FOLD_CASES[case]
    assert folded(data)[-1] == last


def test_the_steps_of_a_folded_chain_keep_their_own_class() -> None:
    assert folded(FOLD_CASES["getattr_of_import"][0]) == [
        ("builtins", "__import__", D),
        ("builtins", "getattr", G),
        ("os", "system", D),
    ]


def test_a_getattr_with_a_name_the_stream_computes_stays_unknown() -> None:
    data = g("builtins", "getattr") + b"(" + g("os", "path") + g("mod", "f") + b")RtR" + CALL_X
    assert folded(data)[-1] == ("<result of #1>", "", U)


def test_const_args_hold_constants_and_references_only() -> None:
    e = vm(g("builtins", "getattr") + b"(" + g("os", "path") + b"S'os'\ntR.").effects[0]
    assert e.const_args is not None and e.const_args[1] == "os"
    assert isinstance(e.const_args[0], GlobalRef) and e.const_args[0].name == "path"
    assert vm(g("builtins", "eval") + b"(]tR.").effects[0].const_args is None  # a list arg
    assert vm(g("builtins", "eval") + b"(I5\nC\x02\x01\x02tR.").effects[0].const_args == (
        5,
        b"\x01\x02",
    )


# --- the seed table -----------------------------------------------------------------------------

# a GitHub blob at a version tag with a line anchor, or a paper with its table
CITATION = re.compile(
    r"https://github\.com/[\w.-]+/[\w.-]+/blob/v?\d+\.\d+(\.\d+)?/\S+#L\d+"
    r"|.+arXiv:\d{4}\.\d{4,5}v\d+.+Table [IVXLC]+\b.*"
)


def test_every_seed_entry_has_source() -> None:
    entries = load_seed_entries()
    assert entries
    for e in entries:
        assert CITATION.fullmatch(e["source"]), e
        assert e["class"] in {"direct_sink", "known_gadget", "allowlisted"}, e
        assert e["module"] and e["name"], e
    keys = [f"{e['module']}.{e['name']}" for e in entries]
    assert len(keys) == len(set(keys))


@pytest.mark.parametrize(
    ("module", "name", "cls", "cited"),
    [
        ("builtins", "eval.__call__", D, "builtins.eval"),
        ("subprocess", "Popen.__init__", D, "subprocess.Popen"),
        ("posix", "system.__call__", D, "os.system"),
        ("builtins", "getattr.__call__", G, "builtins.getattr"),
        ("torch", "load.__wrapped__", G, "torch.load"),
    ],
)
def test_a_prefix_that_is_a_sink_or_gadget_classifies_the_name(
    module: str, name: str, cls: CallableClass, cited: str
) -> None:
    got, source = classify_name(module, name)
    entry = next(e for e in load_seed_entries() if f"{e['module']}.{e['name']}" == cited)
    assert (got, source) == (cls, entry["source"])


def test_an_allowlisted_prefix_does_not_allowlist_its_attributes() -> None:
    assert classify_name("collections", "OrderedDict.fromkeys") == (U, None)


# --- methods on what an allowlisted class returns -------------------------------------------

ORDERED = g("collections", "OrderedDict") + b")R"


@pytest.mark.parametrize(
    "data",
    [ORDERED + b"S'a'\nI1\ns.", ORDERED + b"(S'a'\nI1\nu.", ORDERED + b"}b."],
)
def test_a_method_on_an_allowlisted_class_instance_is_allowlisted(data: bytes) -> None:
    *_, last = resolve(vm(data).effects)
    assert (last.module, last.name, last.cls) == ("collections", "OrderedDict", A)


@pytest.mark.parametrize(
    "data",
    [
        ORDERED + b")R.",  # calling the instance is not one of its container methods
        g("torch._utils", "_rebuild_tensor_v2") + b")RS'a'\nI1\ns.",  # a function's result
        g("builtins", "eval") + b")RS'a'\nI1\ns.",
    ],
)
def test_other_calls_on_a_result_stay_unknown(data: bytes) -> None:
    last = resolve(vm(data).effects)[-1]
    assert (last.module, last.cls) == ("<result of #0>", U)
