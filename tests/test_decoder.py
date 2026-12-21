import pickle

import pytest

from loaderlens.decoder import Op, StopReason, decode


def test_decode_simple_dict() -> None:
    r = decode(pickle.dumps({"a": 1}, protocol=2))
    assert r.complete and r.error is None
    assert r.ops[0].name == "PROTO" and r.ops[-1].name == "STOP"


def test_decode_records_byte_positions() -> None:
    r = decode(pickle.dumps({"a": 1}, protocol=2))
    assert r.ops[0].pos == 0
    assert all(a.pos < b.pos for a, b in zip(r.ops, r.ops[1:], strict=False))


def test_decode_truncated_is_incomplete() -> None:
    r = decode(pickle.dumps({"a": 1}, protocol=2)[:-3])
    assert not r.complete and r.error


def test_decode_empty_is_incomplete() -> None:
    r = decode(b"")
    assert not r.complete and r.ops == ()


def test_decode_respects_max_ops() -> None:
    r = decode(pickle.dumps(list(range(1000)), protocol=2), max_ops=10)
    assert not r.complete and len(r.ops) == 10 and "budget" in (r.error or "")


@pytest.mark.parametrize("protocol", range(6))
def test_decode_protocols_0_to_5(protocol: int) -> None:
    assert decode(pickle.dumps([1, "x"], protocol=protocol)).complete


def test_decode_stops_at_first_stop() -> None:
    data = pickle.dumps(1, protocol=2) + pickle.dumps(2, protocol=2)
    r = decode(data)
    assert r.complete and [o.name for o in r.ops].count("STOP") == 1


def test_decode_garbage_is_incomplete() -> None:
    r = decode(b"\xff\xfe\xfd")
    assert not r.complete and r.error


# --- Step 4: raw-byte arguments (ADR 0003), matching pickle._Unpickler at CPython v3.12.10 ---


def _only(data: bytes, name: str) -> Op:
    ops = [o for o in decode(data).ops if o.name == name]
    assert len(ops) == 1, decode(data)
    return ops[0]


def test_global_arg_is_raw_tuple_without_escape_decoding() -> None:
    # Regression: pickletools escape-decoded this to the joined string 'builtins open'.
    op = _only(b"cbuilt\\x69ns\nopen\n.", "GLOBAL")
    assert op.arg == ("built\\x69ns", "open")
    assert op.raw == b"built\\x69ns\nopen\n"


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"cbuiltins\nop en\n.", ("builtins", "op en")),  # space stays inside the name
        ("cb\u00fc\nx\n.".encode(), ("b\u00fc", "x")),  # GLOBAL decodes utf-8
        (b"c\nopen\n.", ("", "open")),  # empty module line
    ],
)
def test_global_args_edge_cases(data: bytes, expected: tuple[str, str]) -> None:
    assert _only(data, "GLOBAL").arg == expected


def test_global_invalid_utf8_is_malformed_and_not_emitted() -> None:
    r = decode(b"cbu\xffx\nopen\n.")
    assert r.stop_reason is StopReason.MALFORMED and r.ops == ()


def test_inst_arg_is_ascii_tuple() -> None:
    assert _only(b"(ibuiltins\nlen\n.", "INST").arg == ("builtins", "len")


def test_inst_non_ascii_is_malformed() -> None:
    r = decode("(ib\u00fc\nx\n.".encode())
    assert r.stop_reason is StopReason.MALFORMED
    assert [o.name for o in r.ops] == ["MARK"]


def test_global_name_line_without_newline_at_eof() -> None:
    # pickle._Unpickler.readline()[:-1] chops the last byte even without a newline, then
    # calls find_class; the op is kept as _Unpickler sees it and the stream is TRUNCATED.
    r = decode(b"cbuiltins\nopenX")
    assert r.stop_reason is StopReason.TRUNCATED
    assert r.ops[-1].name == "GLOBAL" and r.ops[-1].arg == ("builtins", "open")


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"\x80\x04\x8c\x08builtins\x8c\x04open\x93.", "builtins"),
        (b"Vbuilt\\u0069ns\n.", "builtins"),  # UNICODE is raw-unicode-escape decoded
        (b"\x8c\x03\xed\xa0\x80.", "\ud800"),  # SHORT_BINUNICODE uses surrogatepass
        (b"X\x02\x00\x00\x00ab.", "ab"),
        (b"\x8d\x02\x00\x00\x00\x00\x00\x00\x00ab.", "ab"),
    ],
)
def test_unicode_operands(data: bytes, expected: str) -> None:
    assert decode(data).ops[0 if data[0] != 0x80 else 1].arg == expected


@pytest.mark.parametrize(
    ("op_bytes", "index"),
    [
        (b"p00\n", 0),  # pickletools returned False here
        (b"p01\n", 1),  # ... and True here
        (b"p1_0\n", 10),
        (b"p 3\n", 3),
        (b"p+4\n", 4),
        (b"q\xff", 255),
        (b"r\x70\x11\x01\x00", 70000),
        (b"g7\n", 7),
        (b"h\x00", 0),
        (b"j\x00\x01\x00\x00", 256),
    ],
)
def test_memo_indices_are_ints(op_bytes: bytes, index: int) -> None:
    op = decode(b"N" + op_bytes + b".").ops[1]
    assert type(op.arg) is int and op.arg == index
    assert op.raw == op_bytes[1:]


def test_memoize_has_no_arg() -> None:
    op = decode(b"N\x94.").ops[1]
    assert op.name == "MEMOIZE" and op.arg is None and op.raw == b""


def test_non_decimal_put_is_malformed() -> None:
    assert decode(b"Np0x1\n.").stop_reason is StopReason.MALFORMED


# --- stop reasons ---


@pytest.mark.parametrize(
    ("data", "reason", "last_op"),
    [
        (b"\x80\x02N.", StopReason.STOP, "STOP"),
        (b"", StopReason.TRUNCATED, None),
        (b"\x80\x02N", StopReason.TRUNCATED, "NONE"),
        (b"\x80\x02X\x05\x00\x00\x00ab", StopReason.TRUNCATED, "PROTO"),
        (b"\x80\x06K\x01.", StopReason.UNSUPPORTED_PROTOCOL, "PROTO"),
        (b"\x80\x05\x97.", StopReason.BUFFER_OPCODE, "NEXT_BUFFER"),
        (b"\x80\x05C\x01a\x98.", StopReason.BUFFER_OPCODE, "READONLY_BUFFER"),
        (b"\x80\x02\xff.", StopReason.INVALID_OPCODE, "PROTO"),
        (b"Ix1\n.", StopReason.MALFORMED, None),
    ],
)
def test_stop_reasons(data: bytes, reason: StopReason, last_op: str | None) -> None:
    r = decode(data)
    assert r.stop_reason is reason
    assert r.complete is (reason is StopReason.STOP)
    assert (r.ops[-1].name if r.ops else None) == last_op


def test_op_budget_stop_reason() -> None:
    r = decode(pickle.dumps(list(range(1000)), protocol=2), max_ops=10)
    assert r.stop_reason is StopReason.OP_BUDGET


def test_trailing_bytes_after_stop_are_ignored() -> None:
    r = decode(b"N.cbuiltins\nlen\n.")
    assert r.stop_reason is StopReason.STOP and [o.name for o in r.ops] == ["NONE", "STOP"]


@pytest.mark.parametrize("op", [b"\x8d", b"\x8e", b"\x96"])  # BINUNICODE8, BINBYTES8, BYTEARRAY8
def test_length_beyond_maxsize_is_malformed_not_a_crash(op: bytes) -> None:
    # pickle.py L1415 load_binunicode8 raises UnpicklingError for len > sys.maxsize
    r = decode(b"\x80\x05" + op + (2**64 - 1).to_bytes(8, "little") + b"abc")
    assert r.stop_reason is StopReason.MALFORMED
    assert [o.name for o in r.ops] == ["PROTO"]


def test_decode_result_carries_the_stream_size() -> None:
    # the VM needs it: C _pickle reads a FRAME's bytes even past STOP (tests/test_vm.py)
    assert decode(b"N.xyz").size == 5 and decode(b"").size == 0


# INT/LONG literals: pickle.py parses int(text, 0); _pickle.c uses strtol(text, 0) for INT (so
# "010" is octal 8) and int(text, 0) for LONG. Observed 2026-12-21 (Python 3.12.10):
#   literal   py          c            ours
#   0x10      16          16           MALFORMED (fail-closed: base prefixes not modelled)
#   -0x1      -1          -1           MALFORMED
#   0b11/0o17 3/15        3/15         MALFORMED
#   010       ValueError  8            MALFORMED (was 10: a value neither loader produces)
#   -010      ValueError  -8           MALFORMED
#   010L      ValueError  ValueError   MALFORMED
#   000, 0_0  0           0            0
INT_DIFFERS = {b"I0x10\n.", b"I-0x1\n.", b"I0b11\n.", b"I0o17\n.", b"L0x10L\n."}
LEADING_ZERO = {b"I010\n.", b"I-010\n.", b"L010L\n.", b"I0_1\n."}


@pytest.mark.parametrize("data", sorted(INT_DIFFERS | LEADING_ZERO))
def test_int_literals_the_loaders_read_differently_stop_malformed(data: bytes) -> None:
    r = decode(data)
    assert (r.stop_reason, len(r.ops)) == (StopReason.MALFORMED, 0)


@pytest.mark.parametrize(
    ("data", "value"),
    [
        (b"I000\n.", 0),
        (b"I0_0\n.", 0),
        (b"I1_0\n.", 10),
        (b"I 5\n.", 5),
        (b"I00\n.", False),
        (b"L0L\n.", 0),
    ],
)
def test_int_literals_both_loaders_agree_on(data: bytes, value: object) -> None:
    assert decode(data).ops[0].arg == value


def test_persid_is_read_as_ascii_without_escapes() -> None:
    # pickle.py L1288 / _pickle.c load_persid: the line ASCII-decoded; pickletools escape-decodes
    assert decode(b"P\\x\n.").ops[0].arg == "\\x"
    assert decode(b"P\xc3\xa9\n.").stop_reason is StopReason.MALFORMED


@pytest.mark.parametrize("data", [b"S'\n.", b'S"\n.', b"I+01\n.", b"I-01\n.", b"I 01\n."])
def test_lines_pickle_py_refuses_stop_malformed(data: bytes) -> None:
    # S: pickle.py needs two quote chars; INT "01" is True only as the exact line
    assert decode(data).stop_reason is StopReason.MALFORMED
