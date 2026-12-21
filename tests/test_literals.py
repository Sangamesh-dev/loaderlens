"""INT/LONG/FLOAT text literals per unpickler flavour.

Every row was observed on Python 3.12.10 (Windows) with pickle._Unpickler and _pickle.Unpickler,
over a file object and through loads() (the same: _pickle.c copies each line and NUL-ends it,
_Unpickler_CopyLine at v3.12.10). tests/test_vm_oracle.py re-checks each row against both.
"""

import math

import pytest

from loaderlens.literals import PlatformDependent, parse

RAISES = "raises"
PLATFORM = "platform"  # C long is 32-bit on Windows, 64-bit on Linux: the result depends on it

# op + literal (without the newline) -> (pickle._Unpickler, _pickle.Unpickler)
OBSERVED: dict[bytes, tuple[object, object]] = {
    b"I0x10": (16, 16),
    b"I010": (RAISES, 8),  # C strtol base 0: octal
    b"I-010": (RAISES, -8),
    b"I-0x1": (-1, -1),
    b"I0b11": (3, 3),  # C: strtol stops at "b", PyLong_FromString(s, NULL, 0) reads it
    b"I0o17": (15, 15),
    b"I0X1F": (31, 31),
    b"I1_0": (10, 10),
    b"I0_0": (0, 0),
    b"I000": (0, 0),
    b"I0_1": (RAISES, RAISES),
    b"I 5": (5, 5),
    b"I5 ": (5, 5),
    b"I\t5": (5, 5),
    b"I+0": (0, False),  # C: a 3-byte line holding 0 or 1 is a bool
    b"I 0": (0, False),
    b"I 1": (1, True),
    b"I+01": (RAISES, 1),
    b"I-01": (RAISES, -1),
    b"I 01": (RAISES, 1),
    b"I00": (False, False),
    b"I01": (True, True),
    b"I0": (0, 0),
    b"I-1": (-1, -1),
    b"I09": (RAISES, RAISES),
    b"I0x": (RAISES, RAISES),
    b"I0777777777": (RAISES, 134217727),
    b"I07777777777777": (RAISES, PLATFORM),  # Windows: ValueError; 64-bit long: 549755813887
    b"I99999999999": (99999999999, 99999999999),
    b"I5\x00junk": (RAISES, 5),  # C string functions stop at the NUL
    b"I": (RAISES, RAISES),
    b"I--1": (RAISES, RAISES),
    b"I1e3": (RAISES, RAISES),
    b"Ix1": (RAISES, RAISES),
    b"L0x10L": (16, 16),
    b"L010L": (RAISES, RAISES),  # LONG: PyLong_FromString base 0 on both sides
    b"L5L": (5, 5),
    b"L5": (5, 5),
    b"L0b11L": (3, 3),
    b"L1_0L": (10, 10),
    b"L 5L": (5, 5),
    b"LL": (RAISES, RAISES),
    b"L0L": (0, 0),
    b"L5\x00jL": (RAISES, 5),
    b"F1_0": (10.0, RAISES),  # C PyOS_string_to_double: no underscores
    b"F0x1": (RAISES, RAISES),
    b"Finf": (math.inf, math.inf),
    b"Fnan": (math.nan, math.nan),
    b"F-inf": (-math.inf, -math.inf),
    b"FInfinity": (math.inf, math.inf),
    b"F 1": (1.0, RAISES),  # C: no leading whitespace
    b"F1 ": (1.0, RAISES),  # C: nothing but the newline after the number
    b"F1e999": (math.inf, RAISES),  # C: OverflowError
    b"F1.5": (1.5, 1.5),
    b"F1e3": (1000.0, 1000.0),
    b"F+1": (1.0, 1.0),
    b"F.5": (0.5, 0.5),
    b"F5.": (5.0, 5.0),
    b"F1\x00j": (RAISES, 1.0),
    b"F": (RAISES, RAISES),
}


def outcome(line: bytes, flavour: str) -> object:
    try:
        return parse(chr(line[0]), line[1:] + b"\n", flavour)
    except PlatformDependent:
        return PLATFORM
    except (ValueError, OverflowError):
        return RAISES


def same(a: object, b: object) -> bool:
    """Equal value AND type (False is not 0 here); nan equals nan."""
    if isinstance(a, float) and isinstance(b, float) and math.isnan(a) and math.isnan(b):
        return True
    return type(a) is type(b) and a == b


@pytest.mark.parametrize("line", sorted(OBSERVED))
def test_each_flavour_reads_literals_as_observed(line: bytes) -> None:
    py, c = OBSERVED[line]
    assert same(outcome(line, "py_unpickler"), py)
    assert same(outcome(line, "c_pickle"), c)


def test_names_other_than_int_long_float_are_refused() -> None:
    with pytest.raises(KeyError):
        parse("S", b"'x'\n", "py_unpickler")
