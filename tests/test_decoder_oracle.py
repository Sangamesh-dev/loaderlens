"""Differential oracle: our decoded (module, name) pairs vs what the real unpicklers' find_class
receives. Both unpicklers are subclassed so find_class records its arguments, resolves ONLY the
benign canary target builtins.open (marker in tmp_path) and refuses everything else. Every input
is built in this file; nothing external is loaded.
"""

import _pickle
import io
import pickle
import struct
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from canaries import canary_reduce
from test_literals import OBSERVED, PLATFORM, RAISES, same

from loaderlens.decoder import StopReason, decode

pytestmark = pytest.mark.oracle

BENIGN = ("builtins", "open")
STR_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE"}


def _recording(base: Any) -> Any:
    class Recording(base):  # type: ignore[misc, valid-type]
        def __init__(self, file: io.BytesIO) -> None:
            super().__init__(file)
            self.calls: list[tuple[str, str]] = []

        def find_class(self, module: str, name: str) -> Any:
            self.calls.append((module, name))
            if (module, name) == BENIGN:
                return open
            raise pickle.UnpicklingError(f"refused {module}.{name}")

    return Recording


PY = _recording(pickle._Unpickler)  # type: ignore[attr-defined]
C = _recording(_pickle.Unpickler)


def _real(cls: Any, data: bytes) -> tuple[list[tuple[str, str]], str]:
    u = cls(io.BytesIO(data))
    try:
        obj = u.load()
        outcome = "ok"
        if hasattr(obj, "close"):
            obj.close()
    except Exception as e:  # recorded, not swallowed: the outcome is asserted on
        outcome = type(e).__name__
    return u.calls, outcome


def _ours(data: bytes) -> list[tuple[str, str]]:
    strs: list[str] = []
    pairs: list[tuple[str, str]] = []
    for op in decode(data).ops:
        if op.name in ("GLOBAL", "INST"):
            assert isinstance(op.arg, tuple)
            pairs.append(op.arg)
        elif op.name in STR_OPS:
            assert isinstance(op.arg, str)
            strs.append(op.arg)
        elif op.name == "STACK_GLOBAL":
            pairs.append((strs[-2], strs[-1]))
    return pairs


def _bu(s: str) -> bytes:
    b = s.encode()
    return b"X" + struct.pack("<I", len(b)) + b


def _args(marker: Path) -> bytes:
    return _bu(str(marker)) + _bu("a") + b"\x86R."  # TUPLE2, REDUCE, STOP


Case = Callable[[Path], bytes]
CASES: dict[str, Case] = {
    "canary_global": lambda m: canary_reduce(m, via="GLOBAL"),
    "canary_stack_global": lambda m: canary_reduce(m, via="STACK_GLOBAL"),
    "canary_memo": lambda m: canary_reduce(m, via="MEMO"),
    "canary_inst": lambda m: b"(" + _bu(str(m)) + _bu("a") + b"ibuiltins\nopen\n.",
    "unicode_escape_stack_global": lambda m: b"\x80\x04Vbuilt\\u0069ns\nVopen\n\x93" + _args(m),
    "non_ascii_global": lambda m: b"\x80\x02c" + "b\u00fc".encode() + b"\nx\n.",
    "backslash_global": lambda m: b"cbuilt\\x69ns\nopen\n.",
    "space_in_name": lambda m: b"cbuiltins\nop en\n.",
    "surrogate_stack_global": lambda m: b"\x80\x04\x8c\x03\xed\xa0\x80\x8c\x01x\x93.",
    "trailing_after_stop": lambda m: canary_reduce(m, via="GLOBAL") + b"cbuiltins\nlen\n.",
    "empty_module_line": lambda m: b"c\nopen\n.",
    "global_no_final_newline": lambda m: b"cbuiltins\nopenX",
    "invalid_utf8_global": lambda m: b"cbu\xffx\nopen\n.",
    "inst_non_ascii": lambda m: "(ib\u00fc\nx\n.".encode(),
    "protocol_6": lambda m: b"\x80\x06cbuiltins\nlen\n.",
    "next_buffer": lambda m: b"\x80\x05\x97cbuiltins\nlen\n.",
    "readonly_buffer_on_bytes": lambda m: b"\x80\x05C\x01a\x98cbuiltins\nlen\n.",
}

# List B: where C _pickle and pickle._Unpickler disagree with each other (C's find_class calls).
# Observed in the main venv (CPython 3.12.10): C rejects both lines before calling find_class,
# while pickle._Unpickler calls find_class("", "open") and find_class("builtins", "open").
C_DIFFERS: dict[str, list[tuple[str, str]]] = {
    "empty_module_line": [],  # C load_global: a 1-byte line ("\n") is "pickle data was truncated"
    "global_no_final_newline": [],  # C readline has no newline at EOF: rejected as truncated
}

# Where our decoder deliberately stops before a real loader would (fail-closed, ADR 0001).
DECODER_STOPS_EARLY = {"readonly_buffer_on_bytes": StopReason.BUFFER_OPCODE}


@pytest.mark.parametrize("case", sorted(CASES))
def test_find_class_arguments_match(tmp_path: Path, case: str) -> None:
    data = CASES[case](tmp_path / "canary.marker")
    py_calls, py_outcome = _real(PY, data)
    c_calls, c_outcome = _real(C, data)
    ours = _ours(data)
    if case in DECODER_STOPS_EARLY:
        assert decode(data).stop_reason is DECODER_STOPS_EARLY[case]
        assert ours == py_calls[: len(ours)], (py_calls, py_outcome)
    else:
        assert ours == py_calls, (py_calls, py_outcome)
    assert c_calls == C_DIFFERS.get(case, py_calls), (c_calls, c_outcome, py_calls, py_outcome)


def _sg(put: bytes, get: bytes, marker: Path) -> bytes:
    head = b"\x80\x04\x8c\x08builtins\x8c\x04open\x93"
    return head + put + b"0" + get + _args(marker)  # "0" is POP


MEMO_CASES = {
    "binput0_binget0": (b"q\x00", b"h\x00"),
    "binput255_binget255": (b"q\xff", b"h\xff"),
    "longbinput256_longbinget256": (b"r\x00\x01\x00\x00", b"j\x00\x01\x00\x00"),
    "binput7_longbinget7": (b"q\x07", b"j\x07\x00\x00\x00"),
    "longbinput70000": (b"r\x70\x11\x01\x00", b"j\x70\x11\x01\x00"),
    "put00_get0": (b"p00\n", b"g0\n"),
    "put1_0_get10": (b"p1_0\n", b"g10\n"),
    "put_space3_get3": (b"p 3\n", b"g3\n"),
    "put_plus4_get4": (b"p+4\n", b"g4\n"),
    "memoize_binget0": (b"\x94", b"h\x00"),
    "binput1_binget2": (b"q\x01", b"h\x02"),
    "put_hex": (b"p0x1\n", b"g1\n"),
}


def _predict(data: bytes) -> bool:
    r = decode(data)
    if not r.complete:
        return False
    memo_writes = [o for o in r.ops if o.name in ("PUT", "BINPUT", "LONG_BINPUT", "MEMOIZE")]
    gets = [o for o in r.ops if o.name in ("GET", "BINGET", "LONG_BINGET")]
    put_index = 0 if memo_writes[0].name == "MEMOIZE" else memo_writes[0].arg
    return bool(put_index == gets[0].arg)


@pytest.mark.parametrize("case", sorted(MEMO_CASES))
@pytest.mark.parametrize("unpickler", ["py", "c"])
def test_memo_indices_predict_real_lookup(tmp_path: Path, case: str, unpickler: str) -> None:
    marker = tmp_path / "canary.marker"
    data = _sg(*MEMO_CASES[case], marker)
    _, outcome = _real(PY if unpickler == "py" else C, data)
    assert (outcome == "ok" and marker.exists()) == _predict(data), outcome


# Lines both unpicklers refuse: our decoder stops MALFORMED on them too. Nothing is resolved.
REFUSED = [b"S'\n.", b"P\xc3\xa9\n."]  # one-quote STRING (pickletools read ""); non-ASCII PERSID


def _pushed(cls: Any, data: bytes) -> object:
    u = cls(io.BytesIO(data))
    u.persistent_load = lambda pid: ("pid", pid)  # never resolves anything
    try:
        return u.load()
    except Exception as e:  # the outcome is asserted on
        return RAISES if isinstance(e, ValueError | OverflowError | pickle.UnpicklingError) else e


@pytest.mark.parametrize("data", REFUSED)
def test_lines_both_unpicklers_refuse_stop_malformed(data: bytes) -> None:
    assert _pushed(pickle._Unpickler, data) == _pushed(_pickle.Unpickler, data) == RAISES  # type: ignore[attr-defined]
    assert decode(data).stop_reason is StopReason.MALFORMED


@pytest.mark.parametrize("line", sorted(OBSERVED))
def test_literal_table_matches_both_unpicklers(line: bytes) -> None:
    # tests/test_literals.py OBSERVED: what each flavour pushes for an INT/LONG/FLOAT line
    data = line + b"\n."
    py, c = OBSERVED[line]
    assert same(_pushed(pickle._Unpickler, data), py)  # type: ignore[attr-defined]
    got = _pushed(_pickle.Unpickler, data)
    if c == PLATFORM:  # this host's C long decides: Windows 32-bit raises, 64-bit reads it
        long_bits = struct.calcsize("l") * 8
        assert got == RAISES if long_bits == 32 else isinstance(got, int)
    else:
        assert same(got, c)
    assert (decode(data).stop_reason is StopReason.MALFORMED) == (py == c == RAISES)


def test_persid_with_a_backslash_loads_in_both() -> None:
    # pickletools escape-decodes PERSID and refused this; both loaders read it as ASCII
    data = b"P\\x\n."
    for cls in (pickle._Unpickler, _pickle.Unpickler):  # type: ignore[attr-defined]
        u = cls(io.BytesIO(data))
        u.persistent_load = lambda pid: ("pid", pid)  # never resolves anything
        assert u.load() == ("pid", "\\x")
    assert decode(data).ops[0].arg == "\\x"
