"""INT / LONG / FLOAT text literals, read the way each unpickler flavour reads them.

Pure parsing of bytes: int() and float() on the literal, never anything named in a pickle.
`raw` is the operand line including its newline (decoder Op.raw).

- py_unpickler: Lib/pickle.py v3.12.10 load_int L1312, load_long L1335, load_float L1357.
- c_pickle: Modules/_pickle.c v3.12.10 load_int (strtol base 0, then PyLong_FromString(s, NULL, 0);
  a 3-byte line holding 0 or 1 is a bool), load_long (PyLong_FromString base 0 after dropping a
  final 'L'), load_float (PyOS_string_to_double; the next char must be '\\n' or NUL). Each line is
  copied and NUL-terminated first (_Unpickler_CopyLine), so C string functions stop at a NUL.
Observed table: tests/test_literals.py.
"""

import math
import re

_SPACE = b" \t\n\r\x0b\x0c"  # C isspace() in the "C" locale
_FLOAT = re.compile(rb"[+-]?(?:inf(?:inity)?|nan|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)", re.I)
_HEX = b"0123456789abcdefABCDEF"
_INT32, _INT64 = 2**31, 2**63


class PlatformDependent(Exception):
    """The C result depends on the width of C long (32-bit Windows, 64-bit Linux)."""


def _py(name: str, raw: bytes) -> object:
    if name == "INT":
        if raw in (b"00\n", b"01\n"):  # pickle.py FALSE[1:] / TRUE[1:]
            return raw == b"01\n"
        return int(raw, 0)
    if name == "LONG":
        val = raw[:-1]
        return int(val[:-1] if val.endswith(b"L") else val, 0)
    return float(raw[:-1])


def _strtol(s: bytes) -> tuple[int, int]:
    """C strtol(s, &end, 0) with unbounded range: (value, end index); end 0 if no digits."""
    i = len(s) - len(s.lstrip(_SPACE))
    sign = -1 if s[i : i + 1] == b"-" else 1
    i += s[i : i + 1] in (b"+", b"-")
    base, digits = 10, b"0123456789"
    if s[i : i + 2] in (b"0x", b"0X") and s[i + 2 : i + 3] and s[i + 2] in _HEX:
        base, digits, i = 16, _HEX, i + 2
    elif s[i : i + 1] == b"0":
        base, digits = 8, b"01234567"
    j = i
    while j < len(s) and s[j] in digits:
        j += 1
    return (sign * int(s[i:j], base), j) if j > i else (0, 0)


def _fallback(s: bytes) -> int | None:
    try:
        return int(s, 0)  # PyLong_FromString(s, NULL, 0)
    except ValueError:
        return None


def _c(name: str, raw: bytes) -> object:
    if len(raw) < 2:
        raise ValueError("bad_readline")
    s = raw.split(b"\x00", 1)[0]  # what C string functions see
    if name == "INT":
        x, end = _strtol(s)
        if end == 0 or s[end : end + 1] not in (b"\n", b""):
            return int(s, 0)  # not a whole strtol number: the PyLong_FromString fallback
        if abs(x) >= _INT32 and _fallback(s) != x:
            if -_INT64 <= x < _INT64:  # ERANGE only where long is 32-bit
                raise PlatformDependent(f"{s!r}: strtol range is the width of C long")
            return int(s, 0)  # ERANGE everywhere: the fallback raises
        return bool(x) if len(raw) == 3 and x in (0, 1) else x
    if name == "LONG":
        if raw[-2:-1] == b"L":
            s = raw[:-2].split(b"\x00", 1)[0]
        return int(s, 0)
    m = _FLOAT.match(s)
    if m is None or s[m.end() : m.end() + 1] not in (b"\n", b""):
        raise ValueError("could not convert string to float")
    value = float(m.group())
    if math.isinf(value) and b"inf" not in m.group().lower():
        raise OverflowError("PyOS_string_to_double: out of range")
    return value


def parse(name: str, raw: bytes, flavour: str) -> object:
    """The value `flavour` pushes for INT/LONG/FLOAT `name` (or I/L/F) with operand line `raw`.
    Raises ValueError/OverflowError where that flavour raises, PlatformDependent where the C
    long width decides, KeyError for any other name."""
    name = {"I": "INT", "L": "LONG", "F": "FLOAT"}.get(name, name)
    if name not in ("INT", "LONG", "FLOAT"):
        raise KeyError(name)
    return (_py if flavour == "py_unpickler" else _c)(name, raw)
