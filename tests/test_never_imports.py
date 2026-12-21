"""ADR 0004: LoaderLens never imports, looks up or calls anything a pickle names.

Runtime: classifying names, including modules whose import has effects, leaves sys.modules
identical, prints nothing and opens nothing. Static: no file in src/loaderlens uses an import
hook, eval/exec, a computed getattr, a real loader, subprocess or socket.
"""

import ast
import builtins
import io
import os
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from test_vm import g, vm

from loaderlens import resolver
from loaderlens.vm import CallEffect

SRC = Path(resolver.__file__).parent
# antigravity opens a web browser and `this` prints on import: neither may ever run
NAMES = [
    ("antigravity", "fly"),
    ("this", "s"),
    ("loaderlens_no_such_module", "f"),
    ("os", "system"),
    ("posix", "system"),
    ("os", "path.os.system"),
]


class _NoImports:
    """A meta path finder that fails the import of any module not loaded yet."""

    def __init__(self) -> None:
        self.tried: list[str] = []

    def find_spec(self, name: str, *args: object) -> None:
        self.tried.append(name)
        raise ImportError(f"loaderlens tried to import {name}")


@pytest.fixture
def no_side_effects(monkeypatch: pytest.MonkeyPatch) -> Iterator[_NoImports]:
    resolver._index()  # the seed table is read once; after that nothing may be opened
    finder = _NoImports()

    def refuse(*args: object, **kwargs: object) -> Any:
        raise AssertionError(f"opened {args!r}")

    for owner, attr in ((builtins, "open"), (io, "open"), (os, "open")):
        monkeypatch.setattr(owner, attr, refuse)
    sys.meta_path.insert(0, finder)
    try:
        yield finder
    finally:
        sys.meta_path.remove(finder)


def test_classifying_names_imports_prints_and_opens_nothing(
    no_side_effects: _NoImports, capsys: pytest.CaptureFixture[str]
) -> None:
    folded = vm(
        g("builtins", "getattr")
        + b"("
        + g("builtins", "__import__")
        + b"(S'antigravity'\ntRS'fly'\ntR(tR."
    ).effects
    before = dict(sys.modules)
    for module, name in NAMES:
        resolver.classify_name(module, name)
        resolver.classify(CallEffect(module, name, "REDUCE", 0, 0, 0, 1))
    resolved = resolver.resolve(folded)
    after = dict(sys.modules)
    assert after.keys() == before.keys()
    assert all(after[k] is before[k] for k in before)
    assert no_side_effects.tried == []
    assert capsys.readouterr() == ("", "")
    assert (resolved[-1].module, resolved[-1].name) == ("antigravity", "fly")  # folded, as strings


# --- static scan --------------------------------------------------------------------------------

BANNED_MODULES = {
    "importlib", "subprocess", "socket", "marshal", "pickle", "_pickle",
    "torch", "joblib", "numpy", "pandas", "runpy", "pty",
}  # fmt: skip
BANNED_NAMES = {"__import__", "eval", "exec"}
LOADER_CALLS = {
    ("pickle", "load"), ("pickle", "loads"), ("pickle", "Unpickler"), ("_pickle", "Unpickler"),
    ("torch", "load"), ("joblib", "load"), ("numpy", "load"), ("np", "load"),
    ("pandas", "read_pickle"), ("pd", "read_pickle"), ("marshal", "loads"),
}  # fmt: skip
# string constants that name the same things: allowed only at these sites, which compare a
# pickle's callee name against them (strings only, nothing is resolved)
BANNED_STRINGS = (
    BANNED_NAMES
    | {f"builtins.{n}" for n in BANNED_NAMES | {"getattr"}}
    | {f"{m}.{n}" for m, n in LOADER_CALLS}
    | {"importlib", "importlib.import_module", "subprocess", "socket", "marshal"}
)
STRING_SITES = {
    ("resolver.py", 119): "_returns: is the callee builtins.__import__ / importlib.import_module",
    ("resolver.py", 124): "_returns: __import__ returns the top package",
    ("resolver.py", 125): "_returns: is the callee builtins.getattr",
}


def _violations(path: Path) -> Iterator[tuple[str, int, str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"), str(path))
    for node in ast.walk(tree):
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name.split(".")[0] in BANNED_MODULES:
                    yield "use", line, f"import {a.name}"
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".")[0] in BANNED_MODULES:
                yield "use", line, f"from {node.module} import"
        elif isinstance(node, ast.Name) and node.id in BANNED_NAMES:
            yield "use", line, node.id
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if (node.value.id, node.attr) in LOADER_CALLS:
                yield "use", line, f"{node.value.id}.{node.attr}"
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in ("getattr", "setattr", "delattr")
        ):
            name = node.args[1] if len(node.args) > 1 else None
            if not (isinstance(name, ast.Constant) and isinstance(name.value, str)):
                yield "use", line, f"{node.func.id} with a computed name"
        elif isinstance(node, ast.Constant) and node.value in BANNED_STRINGS:
            yield "string", line, repr(node.value)


def test_no_source_file_imports_evaluates_or_loads() -> None:
    files = sorted(SRC.rglob("*.py"))
    assert len(files) >= 10
    found = [(p.name, line, kind, what) for p in files for kind, line, what in _violations(p)]
    uses = [f for f in found if f[2] == "use"]
    strings = {(name, line) for name, line, kind, _ in found if kind == "string"}
    assert uses == []
    assert strings - STRING_SITES.keys() == set()  # a new site: review it, then list it above
    assert STRING_SITES.keys() - strings == set()  # a listed site moved or went away


@pytest.mark.parametrize(
    "code",
    [
        "import importlib",
        "from subprocess import run",
        "import socket",
        "__import__('os')",
        "eval('1')",
        "exec('x = 1')",
        "getattr(obj, name)",
        "pickle.loads(b'')",
        "torch.load(f)",
        "np.load(f)",
        "pd.read_pickle(f)",
        "marshal.loads(b'')",
    ],
)
def test_the_scan_catches(code: str, tmp_path: Path) -> None:
    p = tmp_path / "bad.py"
    p.write_text(code, encoding="utf-8")
    assert [kind for kind, _, _ in _violations(p)] == ["use"]
