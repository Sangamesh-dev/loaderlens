"""Pickle opcode decoder: bytes to an opcode stream, without executing anything.

pickletools is used ONLY as the opcode table (codes, names, argument readers for the ops below
that we do not parse ourselves). The arguments that decide what a loader resolves (GLOBAL and
INST lines, the UNICODE-family operands that feed STACK_GLOBAL, memo indices) are parsed from raw
bytes exactly as CPython's pure-Python pickle._Unpickler reads them (Lib/pickle.py at v3.12.10;
ADR 0003), and so is PERSID (ASCII, L1288). STRING-family operands keep pickletools' reading;
Op.raw has their bytes.
"""

import io
import pickletools
import struct
import sys
from dataclasses import dataclass
from enum import StrEnum

from loaderlens import literals
from loaderlens.budget import Budget, BudgetExceeded, elide

HIGHEST_PROTOCOL = 5  # pickle.HIGHEST_PROTOCOL at CPython v3.12.10; load_proto rejects higher
_OPCODES = {op.code.encode("latin-1"): op for op in pickletools.opcodes}
_PLATFORM = object()  # a C result that depends on the width of C long
_TRUNCATION_HINTS = ("not enough data", "no newline", "remain")  # pickletools reader messages


class StopReason(StrEnum):
    STOP = "STOP"
    TRUNCATED = "TRUNCATED"
    MALFORMED = "MALFORMED"
    OP_BUDGET = "OP_BUDGET"
    BUDGET = "BUDGET"  # the scan's work budget (budget.py) ran out, here or in the VM
    UNSUPPORTED_PROTOCOL = "UNSUPPORTED_PROTOCOL"
    BUFFER_OPCODE = "BUFFER_OPCODE"
    INVALID_OPCODE = "INVALID_OPCODE"
    # set by the VM (vm.py), never by decode()
    LIMIT_EXCEEDED = "LIMIT_EXCEEDED"
    UNMODELLED_OPCODE = "UNMODELLED_OPCODE"


@dataclass(frozen=True)
class Op:
    name: str
    arg: object  # GLOBAL/INST: (module, name) tuple; memo ops: int; str operands: str
    pos: int  # byte offset of the opcode
    raw: bytes  # the operand bytes exactly as read (b"" for ops without an argument)


@dataclass(frozen=True)
class DecodeResult:
    ops: tuple[Op, ...]  # kept whatever the stop reason
    stop_reason: StopReason
    error: str | None
    size: int  # len(data): C _pickle reads FRAME bytes even past STOP

    @property
    def complete(self) -> bool:
        return self.stop_reason is StopReason.STOP


class _Stop(Exception):
    def __init__(self, reason: StopReason, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def _read(f: io.BytesIO, n: int, what: str) -> bytes:
    data = f.read(n)
    if len(data) < n:
        raise _Stop(StopReason.TRUNCATED, f"{what}: expected {n} bytes, got {len(data)}")
    return data


def _line(f: io.BytesIO, what: str) -> bytes:
    line = f.readline()
    if not line.endswith(b"\n"):
        raise _Stop(StopReason.TRUNCATED, f"{what}: no newline before end of data")
    return line


def _decode(data: bytes, encoding: str, what: str, errors: str = "strict") -> str:
    try:
        return str(data, encoding, errors)
    except UnicodeDecodeError as e:
        raise _Stop(StopReason.MALFORMED, f"{what}: {e}") from e


def _int_line(f: io.BytesIO, what: str) -> int:
    line = _line(f, what)
    try:
        return int(line[:-1])  # pickle.py load_get/load_put: int(self.readline()[:-1])
    except ValueError as e:
        raise _Stop(StopReason.MALFORMED, f"{what}: {e}") from e


def _global_pair(f: io.BytesIO, name: str) -> tuple[tuple[str, str], bool]:
    # pickle.py load_global (L1569) / load_inst (L1540): readline()[:-1].decode(...).
    # _Unpickler.readline returns the rest of the data at EOF and [:-1] still chops one byte;
    # the pair is kept as _Unpickler sees it, and the bool reports the missing newline.
    encoding = "utf-8" if name == "GLOBAL" else "ascii"
    first, second = f.readline(), f.readline()
    module = _decode(first[:-1], encoding, f"{name} module")
    qualname = _decode(second[:-1], encoding, f"{name} name")
    return (module, qualname), not second.endswith(b"\n")


def _literal(name: str, line: bytes) -> object:
    """INT/LONG/FLOAT: each flavour reads the line its own way (literals.py), so the op is kept
    unless no flavour accepts it. The value is Op.arg only when both read the same value and
    type; otherwise None, and the VM reads Op.raw for its flavour."""
    values: list[object] = []
    for flavour in ("py_unpickler", "c_pickle"):
        try:
            values.append(literals.parse(name, line, flavour))
        except literals.PlatformDependent:
            values.append(_PLATFORM)
        except (ValueError, OverflowError):
            pass
    if not values:
        raise _Stop(StopReason.MALFORMED, f"{name}: no unpickler reads {line[:100]!r}")
    if len(values) < 2 or _PLATFORM in values:
        return None
    a, b = values
    return a if type(a) is type(b) and (a == b or a != a and b != b) else None  # nan == nan


def number_cost(length: int) -> int:
    """Budget steps for reading an INT/LONG/FLOAT line, which takes far longer than one step."""
    return length >> 5


def _parse_arg(f: io.BytesIO, info: pickletools.OpcodeInfo) -> tuple[object, bool]:
    """Return (arg, truncated_after_emit)."""
    name = info.name
    if name in ("GLOBAL", "INST"):
        return _global_pair(f, name)
    if name == "SHORT_BINUNICODE":  # pickle.py L1468: str(self.read(len), 'utf-8', 'surrogatepass')
        n = _read(f, 1, name)[0]
        return _decode(_read(f, n, name), "utf-8", name, "surrogatepass"), False
    if name == "BINUNICODE":
        (n,) = struct.unpack("<I", _read(f, 4, name))
        return _decode(_read(f, n, name), "utf-8", name, "surrogatepass"), False
    if name == "BINUNICODE8":
        (n,) = struct.unpack("<Q", _read(f, 8, name))
        if n > sys.maxsize:  # pickle.py L1415: UnpicklingError, before any read
            raise _Stop(StopReason.MALFORMED, f"{name}: length {n} exceeds sys.maxsize")
        return _decode(_read(f, n, name), "utf-8", name, "surrogatepass"), False
    if name == "UNICODE":  # pickle.py L1401: str(self.readline()[:-1], 'raw-unicode-escape')
        return _decode(_line(f, name)[:-1], "raw-unicode-escape", name), False
    if name == "PERSID":  # pickle.py L1288 and _pickle.c: ASCII, no escapes (pickletools unescapes)
        return _decode(_line(f, name)[:-1], "ascii", name), False
    if name in ("INT", "LONG", "FLOAT"):
        return _literal(name, _line(f, name)), False
    if name in ("PUT", "GET"):
        return _int_line(f, name), False
    if name in ("BINPUT", "BINGET"):
        return _read(f, 1, name)[0], False
    if name in ("LONG_BINPUT", "LONG_BINGET"):
        return struct.unpack("<I", _read(f, 4, name))[0], False
    if info.arg is None:
        return None, False
    start = f.tell()
    try:
        arg = info.arg.reader(f)
    except Exception as e:  # pickletools readers raise ValueError and friends on bad input
        msg = str(e)
        hit = any(h in msg for h in _TRUNCATION_HINTS)
        reason = StopReason.TRUNCATED if hit else StopReason.MALFORMED
        raise _Stop(reason, f"{name}: {type(e).__name__}: {msg}") from e
    line = f.getvalue()[start : f.tell()]
    if name == "STRING" and len(line) < 3:  # pickle.py load_string: needs both quote chars
        raise _Stop(StopReason.MALFORMED, f"{name}: argument must be quoted")
    return arg, False


def decode(data: bytes, *, max_ops: int = 1_000_000, budget: Budget | None = None) -> DecodeResult:
    """Decode one pickle stream, up to and including its first STOP. Never executes anything."""
    budget = budget or Budget()
    ops: list[Op] = []
    f = io.BytesIO(data)

    def stop(reason: StopReason, error: str | None) -> DecodeResult:
        return DecodeResult(tuple(ops), reason, elide(error) if error else error, len(data))

    while True:
        pos = f.tell()
        code = f.read(1)
        if not code:
            return stop(StopReason.TRUNCATED, "stream ended before STOP")
        if len(ops) >= max_ops:
            return stop(StopReason.OP_BUDGET, f"op budget exceeded ({max_ops})")
        try:
            budget.spend()
        except BudgetExceeded as e:
            return stop(StopReason.BUDGET, str(e))
        info = _OPCODES.get(code)
        if info is None:
            return stop(StopReason.INVALID_OPCODE, f"invalid opcode {code!r} at {pos}")
        start = f.tell()
        try:
            if info.name in ("INT", "LONG", "FLOAT"):  # read once per flavour
                newline = data.find(b"\n", start)
                budget.spend(2 * number_cost((len(data) if newline < 0 else newline) - start))
            arg, truncated = _parse_arg(f, info)
        except _Stop as s:
            return stop(s.reason, f"{s} at {pos}")
        except BudgetExceeded as e:
            return stop(StopReason.BUDGET, str(e))
        ops.append(Op(info.name, arg, pos, data[start : f.tell()]))
        if truncated:
            return stop(StopReason.TRUNCATED, f"{info.name} line without newline at {pos}")
        if info.name == "STOP":
            return stop(StopReason.STOP, None)
        if info.name == "PROTO" and isinstance(arg, int) and arg > HIGHEST_PROTOCOL:
            return stop(StopReason.UNSUPPORTED_PROTOCOL, f"protocol {arg} > {HIGHEST_PROTOCOL}")
        if info.name in ("NEXT_BUFFER", "READONLY_BUFFER"):
            return stop(StopReason.BUFFER_OPCODE, f"{info.name} at {pos}")
