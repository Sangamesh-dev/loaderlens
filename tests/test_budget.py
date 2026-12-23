"""A crafted file must not make the scan slow, hang or end clean without being fully analysed.
Benign files only: the names in them do not exist, or are builtins.getattr."""

import bz2
import gzip
import json
import random
import struct
import tarfile
import time
import tracemalloc
from pathlib import Path

import pytest
from canaries import torch_zip

from loaderlens import resolver
from loaderlens.budget import Budget
from loaderlens.cli import exit_code, main
from loaderlens.decoder import StopReason, decode
from loaderlens.report import to_json
from loaderlens.resolver import CallableClass, classify_name, normalize
from loaderlens.scan import scan_path
from loaderlens.verdict import Effect, Outcome, ProfileVerdict, VerdictVector
from loaderlens.vm import Limits, run_streams

P = b"\x80\x02"
GETATTR = b"cbuiltins\ngetattr\nq\x000"
FOO = b"cfoo\nb\nq\x010"
SINK = b"cos\ngetcwd\n)R0"  # a call the seed table does not allow, and harmless
REASON = "analysis budget exceeded"


def u(s: str) -> bytes:
    return b"X" + struct.pack("<I", len(s)) + s.encode()


def chain(n: int, calls: int, attr: str = "a") -> bytes:
    """getattr(getattr(... foo.b ..., attr), attr), n deep, then `calls` calls of the result."""
    link = b"h\x00h\x01h\x02\x86Rq\x010"
    return P + GETATTR + FOO + u(attr) + b"q\x020" + link * n + b"h\x01)R0" * calls + b"N."


# a tuple holding the previous one twice, 60 deep: hashing it visits 2**60 items
DOUBLING = b"h\x03h\x03\x86q\x030" * 60
ENDLESS = P + b"K\x01q\x030" + DOUBLING + b"}h\x03Ns."


def scan(tmp_path: Path, data: bytes, **kw: int) -> VerdictVector:
    return scan_path(torch_zip(tmp_path, data), **kw)  # type: ignore[arg-type]


def seconds(tmp_path: Path, data: bytes, runs: int = 1) -> float:
    path = torch_zip(tmp_path, data)
    best = float("inf")
    for _ in range(runs):
        t = time.perf_counter()
        to_json(scan_path(path))
        best = min(best, time.perf_counter() - t)
    return best


# --- the algorithmic fixes ------------------------------------------------------------------------


@pytest.mark.perf
def test_scan_time_grows_linearly_with_a_getattr_chain(tmp_path: Path) -> None:
    before = None
    for n in (1000, 2000, 4000, 8000):
        now = seconds(tmp_path, chain(n, n // 5), runs=3)
        if before is not None:  # linear doubles; the old cubic code took 8 times as long
            assert now < 3.5 * before + 0.2, f"{n}: {now:.2f}s after {before:.2f}s"
        before = now


@pytest.mark.perf
@pytest.mark.parametrize(
    "data",
    [
        pytest.param(chain(4900, 4900), id="nested-getattr"),
        pytest.param(chain(9000, 900, "a" * 100_000), id="long-attribute"),
        pytest.param(
            P + FOO + b"(" + b"K\x01" * 90_000 + b"tq\x020" + b"h\x01h\x02R0" * 9000 + b"N.",
            id="one-wide-tuple-as-args",
        ),
        pytest.param(P * 200_000 + b"cfoo\nb\n)R0" * 9000 + b"N.", id="many-protos"),
        pytest.param(
            P + b"c" + b"m" * 10**6 + b"\nb\nq\x010" + b"h\x01)R0" * 5000 + b"N.", id="huge-name"
        ),
        pytest.param(
            P + u("m" * 10**6) + b"q\x020" + b"h\x02h\x02\x930" * 20_000 + b"N.",
            id="lookups-of-one-huge-name",
        ),
    ],
)
def test_a_small_file_scans_in_seconds(tmp_path: Path, data: bytes) -> None:
    assert seconds(tmp_path, data) < 6  # each takes under 2 s on the dev laptop


def test_classify_name_gives_what_checking_every_prefix_gave() -> None:
    def every_prefix(module: str, name: str) -> tuple[CallableClass, str | None]:
        module, name = normalize(module, name)
        keys = [f"{module}.{name}"]
        parts = name.split(".")
        if len(parts) > 1:
            keys.append(".".join(normalize(parts[-2], parts[-1])))
        index = resolver._index()
        hits = [index[k] for k in keys if k in index]
        path = f"{module}.{name}".split(".")
        for i in range(1, len(path)):
            hit = index.get(".".join(path[:i]))
            if hit and hit[0] in (CallableClass.DIRECT_SINK, CallableClass.KNOWN_GADGET):
                hits.append(hit)
        if not hits:
            return CallableClass.UNKNOWN, None
        return min(hits, key=lambda h: resolver._RANK[h[0]])

    rng = random.Random(0)
    names = sorted(resolver._index())
    words = ["", "x", "nt", "posix", "os", "system", "y" * 300, "__call__", "é"]
    for _ in range(20_000):
        parts: list[str] = []
        for _ in range(rng.randint(1, 4)):
            parts += rng.choice([rng.choice(names).split("."), [rng.choice(words)]])
        cut = rng.randint(0, len(parts))
        module, name = ".".join(parts[:cut]), ".".join(parts[cut:])
        assert classify_name(module, name) == every_prefix(module, name), (module, name)


def test_a_sink_at_either_end_of_a_very_long_chain_is_still_a_sink(tmp_path: Path) -> None:
    link = b"h\x00h\x01h\x02\x86Rq\x010"
    start = P + GETATTR + b"cos\nsystem\nq\x010" + u("a") + b"q\x020" + link * 3000 + b"h\x01)R."
    end = P + GETATTR + FOO + u("a") + b"q\x020" + link * 3000
    end += b"h\x00h\x00h\x01" + u("os") + b"\x86R" + u("system") + b"\x86R)R."
    for data in (start, end):
        v = scan(tmp_path, data)
        t2 = next(p for p in v.verdicts if p.row == "T2")
        assert t2.effect is Effect.SINK
        assert max(len(f.name) for f in t2.findings) < 2000


def test_a_literal_module_that_looks_like_a_call_result_is_only_a_name(tmp_path: Path) -> None:
    v = scan(tmp_path, P + b"c<result of #" + b"9" * 5000 + b">\nf\n)R.")
    assert next(p for p in v.verdicts if p.row == "T2").effect is Effect.UNKNOWN_CALLABLE


def test_the_report_of_many_long_names_stays_small(tmp_path: Path) -> None:
    lookups = P + u("m" * 10**4) + b"q\x020" + b"h\x02h\x02\x930" * 60_000 + b"N."
    v = scan(tmp_path, lookups)
    assert (
        sum(len(f.module) + len(f.name) for p in v.verdicts for f in p.findings) < 100 * 10**6
    )  # 240 MB without the length charge
    assert next(p for p in v.verdicts if p.row == "T2").effect is Effect.UNKNOWN_CALLABLE


# --- the budget -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(ENDLESS, id="hash"),
        pytest.param(P + b"K\x01" * 3000 + b"N.", id="long"),
        pytest.param(P + b"cfoo\nb\n0" * 3000 + b"N.", id="lookups"),
        pytest.param(P + (b"I" + b"1" * 4200 + b"\n0") * 30 + b"N.", id="long-numbers"),
        pytest.param(P + FOO + b"K\x01q\x030" + DOUBLING + b"h\x01)Rh\x03Ns.", id="object-keys"),
    ],
)
def test_over_budget_is_unanalyzable_for_every_loader_that_ran_out(
    tmp_path: Path, data: bytes
) -> None:
    v = scan(tmp_path, data, budget=2000)
    t2 = next(p for p in v.verdicts if p.row == "T2")
    assert t2.outcome is Outcome.UNANALYZABLE
    assert any(n.startswith("BUDGET: ") and REASON in n for n in t2.notes)
    assert exit_code(v) != 0


def test_a_file_built_to_exceed_the_budget_exits_2_with_the_reason(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = torch_zip(tmp_path, ENDLESS)
    assert main(["scan", str(path), "--json"]) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["worst"] == "MEDIUM"
    stopped = [v for v in out["verdicts"] if any(REASON in n for n in v["notes"])]
    assert {v["row"] for v in stopped} >= {"T2"}
    assert all(v["outcome"] == "UNANALYZABLE" for v in stopped)
    assert main(["scan", str(path)]) == 2
    assert REASON in capsys.readouterr().out


def test_what_was_found_before_the_budget_ran_out_is_kept(tmp_path: Path) -> None:
    v = scan(tmp_path, P + SINK + ENDLESS[2:])
    for p in v.verdicts:
        if p.row in ("T2",):
            assert p.outcome is Outcome.UNANALYZABLE
            assert [(f.module, f.name) for f in p.findings] == [("os", "getcwd")]
            assert p.effect is not Effect.NONE
    assert exit_code(v) == 1


def test_the_raw_pickle_loader_gets_the_budget_too(tmp_path: Path) -> None:
    path = tmp_path / "x.pkl"
    path.write_bytes(ENDLESS)
    v = scan_path(path, keys=["P1"])
    assert [p.outcome for p in v.verdicts] == [Outcome.UNANALYZABLE]
    assert exit_code(v) == 2


@pytest.mark.parametrize("budget", [1, 2, 3, 10, 50])
def test_a_tiny_budget_is_never_clean_nor_not_applicable(tmp_path: Path, budget: int) -> None:
    benign = P + b"K\x01" * 40 + b"N."
    path = tmp_path / "x.pkl"
    path.write_bytes(benign)
    assert exit_code(scan_path(path, budget=budget)) == 2
    assert exit_code(scan(tmp_path, benign, budget=budget)) == 2


def test_the_budget_flag(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = str(torch_zip(tmp_path, P + b"K\x01" * 3000 + b"N."))
    assert main(["scan", path]) == 0
    assert main(["scan", path, "--budget", "2000"]) == 2
    for bad in ("0", "-5", "many"):
        with pytest.raises(SystemExit) as e:
            main(["scan", path, "--budget", bad])
        assert e.value.code == 2


def test_a_scan_that_crashes_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def crash(*a: object, **k: object) -> None:
        raise MemoryError

    monkeypatch.setattr("loaderlens.cli.scan_path", crash)
    assert main(["scan", str(torch_zip(tmp_path, P + b"N."))]) == 2
    assert "UNANALYZABLE" in capsys.readouterr().err


def test_deeply_nested_keys_do_not_exhaust_the_python_stack() -> None:
    data = P + FOO + b"h\x01" + b"\x85" * 990 + b"q\x030h\x01)Rh\x03Ns."
    r = run_streams([decode(data)], "c_pickle", Limits())
    assert r.stop is None
    assert [e.via for e in r.effects] == ["REDUCE", "SETITEM", "HASH", "EQ"]
    assert StopReason.BUDGET.name == "BUDGET"


def test_a_compressed_tar_is_recognised_without_reading_what_it_claims(tmp_path: Path) -> None:
    path = tmp_path / "legacy.pt"
    claims = tarfile.TarInfo("x")
    claims.type, claims.size = tarfile.XHDTYPE, 2**40  # a 1 TB PAX header, not present
    with gzip.open(path, "wb") as f:
        f.write(claims.tobuf() + bytes(20 * 2**20))
    tracemalloc.start()
    try:
        v = scan_path(path, keys=["T2"])
        assert tracemalloc.get_traced_memory()[1] < 10 * 2**20
    finally:
        tracemalloc.stop()
    assert [p.outcome for p in v.verdicts] == [Outcome.UNANALYZABLE]


# --- found by the fresh reviewer (2026-12-22) -----------------------------------------------------

STORAGE = b"(" + u("storage") + b"ctorch\nFloatStorage\n"


def t2(v: VerdictVector) -> ProfileVerdict:
    return next(p for p in v.verdicts if p.row == "T2")


def test_a_module_named_persistent_load_is_not_torchs_reader(tmp_path: Path) -> None:
    spoof = P + b"cpersistent_load\nb\n" + STORAGE + u("0") + u("cpu") + b"K\x01tR."
    path = torch_zip(tmp_path, spoof, extra={"archive/data/0": bytes(4)})
    assert t2(scan_path(path)).effect is Effect.UNKNOWN_CALLABLE
    raw = tmp_path / "x.pkl"
    raw.write_bytes(P + b"cpersistent_load\nb\n)R0cos\nsystem\n)R0N.")
    v = scan_path(raw, keys=["P1"])
    assert v.verdicts[0].effect is Effect.SINK


@pytest.mark.parametrize("module", ["ext:foo", "<dynamic>x", "<dynamic>"])
def test_an_uncalled_lookup_is_kept_whatever_its_module_is_named(
    tmp_path: Path, module: str
) -> None:
    v = scan(tmp_path, P + f"c{module}\nb\n0N.".encode())
    assert t2(v).effect is Effect.UNKNOWN_CALLABLE


def test_a_huge_int_as_persistent_id_typename_does_not_lose_the_sink(tmp_path: Path) -> None:
    big = b"\x8b" + struct.pack("<i", 3000) + b"\x01" * 3000
    v = scan(tmp_path, P + b"cos\nsystem\n)R0" + big + b"\x85Q0N.")
    assert t2(v).effect is Effect.SINK
    assert len(scan(tmp_path, P + big + b"\x85Q0N.").verdicts) == 4  # the weights-only model too


@pytest.mark.perf
def test_a_long_storage_key_used_by_many_ids_is_bounded(tmp_path: Path) -> None:
    key = P + STORAGE + u("a" * 50_000_000) + b"K\x05K\x01tq\x000" + b"h\x00Q0" * 4000
    path = torch_zip(tmp_path, key + b"cos\nsystem\n)R0N.")
    start = time.perf_counter()
    v = scan_path(path)
    assert time.perf_counter() - start < 12  # 33 s before
    assert t2(v).outcome is Outcome.COMPLETES and t2(v).effect is Effect.SINK


@pytest.mark.perf
def test_a_file_of_empty_compressed_streams_is_not_walked(tmp_path: Path) -> None:
    path = tmp_path / "x.pkl"
    path.write_bytes(bz2.compress(b"") * (6 * 2**20 // 14))
    start = time.perf_counter()
    scan_path(path)
    assert time.perf_counter() - start < 2  # 6 s before
    path.write_bytes(b"\x1f\x8b\x08\x08" + bytes(6) + b"n" * 2**20)  # a gzip name without an end
    scan_path(path)


def test_a_long_import_result_is_not_copied_for_every_call(tmp_path: Path) -> None:
    data = P + SINK + b"cbuiltins\n__import__\nq\x000" + u("a" * 2**20 + ".b") + b"\x85q\x010"
    path = torch_zip(tmp_path, data + b"h\x00h\x01R0" * 100 + b"N.")
    tracemalloc.start()
    try:
        scan_path(path)
        assert tracemalloc.get_traced_memory()[1] < 40 * 2**20
    finally:
        tracemalloc.stop()


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b"I" + b"\x01" * 10**6 + b"\n.", id="number"),
        pytest.param(b"F" + b"x" * 10**6 + b"\n.", id="float"),
        pytest.param(b"c" + b"m" * 10**6 + b"\nb\n.", id="global"),
        pytest.param(P + u("x" * 10**6) + b"\x85Q.", id="typename"),
    ],
)
def test_notes_and_errors_are_short_whatever_they_quote(tmp_path: Path, data: bytes) -> None:
    raw = tmp_path / "x.pkl"
    raw.write_bytes(data)
    for v in (scan(tmp_path, data), scan_path(raw)):
        assert len(to_json(v)) < 100_000


@pytest.mark.perf
def test_one_enormous_number_is_charged_before_it_is_read(tmp_path: Path) -> None:
    data = b"I" + b"1" * (100 * 2**20) + b"\n."
    start = time.perf_counter()
    r = decode(data, budget=Budget(1_000_000))
    assert r.stop_reason is StopReason.BUDGET
    assert time.perf_counter() - start < 0.5


@pytest.mark.perf
def test_a_long_string_operand_is_checked_quickly() -> None:
    r = decode(b"T" + struct.pack("<i", 50_000_000) + b"a" * 50_000_000 + b".")
    start = time.perf_counter()
    assert run_streams([r], "c_pickle", Limits()).stop is None
    assert time.perf_counter() - start < 0.5


# --- found by the second fresh reviewer (e9f6c7b) -------------------------------------------------

SYSTEM = b"cos\nsystem\n)R0"  # scanned, never loaded


@pytest.mark.parametrize("number", [b"F" + b"x" * 2**20 + b"\n.", b"F" + b"9" * 2**20])
def test_a_number_too_long_to_read_does_not_hide_the_sink_before_it(
    tmp_path: Path, number: bytes
) -> None:
    v = scan(tmp_path, P + SYSTEM + number, budget=50_000)
    for p in v.verdicts:
        if p.mode in ("weights_only=False", "default"):
            assert (p.effect, p.outcome) == (Effect.SINK, Outcome.UNANALYZABLE)
    assert exit_code(v) == 1


def test_one_long_id_used_many_times_is_read_once(tmp_path: Path) -> None:
    key = u("k" * (4 * 2**20) + "\0")
    data = P + SYSTEM * 300 + STORAGE + key + u("cpu") + b"K\x01tq\x000" + b"h\x00Q0" * 9000 + b"N."
    for p in scan(tmp_path, data).verdicts:
        if p.effect is Effect.SINK:
            assert (p.outcome, len(p.findings)) == (Outcome.COMPLETES, 9300)
    assert [p.row for p in scan(tmp_path, data).verdicts if p.effect is Effect.SINK] == ["T2", "T8"]


def test_reading_long_ids_leaves_budget_to_report_every_finding(tmp_path: Path) -> None:
    key = u("k" * (4 * 2**20) + "\0") + b"q\x010"
    one = STORAGE + b"h\x01" + u("cpu") + b"K\x01tQ0"  # a new id tuple around the same key
    for p in scan(tmp_path, P + SYSTEM * 300 + key + one * 3000 + b"N.").verdicts:
        if p.mode in ("weights_only=False", "default"):
            assert (p.effect, p.outcome) == (Effect.SINK, Outcome.UNANALYZABLE)
            assert len(p.findings) == 3300
