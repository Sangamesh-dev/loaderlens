import pickle

import pytest

from loaderlens.decoder import decode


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
