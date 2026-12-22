"""Descriptive fields added in week 5: file_info, ops_window, resolution_chain, end_pos. None of
them feeds a verdict (tests/test_golden.py proves the verdicts did not move)."""

import hashlib
import json
from pathlib import Path

import pytest
from canaries import canary_reduce, clean_state_dict, torch_zip, write_torch_case
from test_profiles import MARKER, P1, T1, T2

from loaderlens.report import to_json, to_sarif
from loaderlens.scan import scan_path
from loaderlens.verdict import Finding, VerdictVector


def scan(tmp_path: Path, data: bytes, name: str = "x.pkl") -> VerdictVector:
    path = tmp_path / name
    path.write_bytes(data)
    return scan_path(path)


def finding(v: VerdictVector, key: str = P1, i: int = -1) -> Finding:
    return next(p for p in v.verdicts if p.key == key).findings[i]


def ops(f: Finding) -> list[tuple[object, ...]]:
    return [(o.get("name", "skipped"), o.get("role", o.get("skipped"))) for o in f.ops_window]


# --- file_info ----------------------------------------------------------------------------------


def test_file_info_of_a_torch_zip(tmp_path: Path) -> None:
    path = torch_zip(tmp_path, canary_reduce(MARKER, via="STACK_GLOBAL"), name="m.pt")
    info = json.loads(to_json(scan_path(path)))["file_info"]
    raw = path.read_bytes()
    assert info["name"] == "m.pt" and info["size"] == len(raw)
    assert info["sha256"] == hashlib.sha256(raw).hexdigest()
    assert info["container"] == "torch zip"
    (s,) = info["streams"]
    assert (s["member"], s["protocol"], s["stop"]) == ("archive/data.pkl", 4, "STOP")
    assert info["opcode_count"] == s["opcodes"] > 5
    assert info["callable_count"] == 1  # one STACK_GLOBAL
    assert info["unsupported_ops"] == []


def test_file_info_of_a_raw_pickle_and_of_a_file_with_no_pickle(tmp_path: Path) -> None:
    raw = scan(tmp_path, b"cos\nsystem\n0N.").file_info
    assert raw is not None and raw.container == "raw pickle"
    assert raw.streams[0].member is None and raw.streams[0].protocol is None  # no PROTO
    none = scan(tmp_path, b"\xff\xff", "x.txt").file_info
    assert none is not None and (none.container, none.streams) == ("not recognised", ())


def test_file_info_of_a_refused_zip_says_nothing_was_scanned(tmp_path: Path) -> None:
    path = write_torch_case(tmp_path / "x.pt", "duplicate_data_pkl")
    info = scan_path(path).file_info
    assert info is not None and info.container == "zip (refused)"
    assert not [s for s in info.streams if s.member]


@pytest.mark.parametrize(
    ("data", "word"), [(b"\x80\x05\x97.", "NEXT_BUFFER"), (b"N0\xff", "invalid opcode")]
)
def test_file_info_names_what_the_decoder_does_not_support(
    data: bytes, word: str, tmp_path: Path
) -> None:
    info = scan(tmp_path, data).file_info
    assert info is not None and len(info.unsupported_ops) == 1 and word in info.unsupported_ops[0]


def test_sha256_covers_the_whole_file_beyond_the_raw_read_cap(tmp_path: Path) -> None:
    path = tmp_path / "big.pkl"
    path.write_bytes(b"N." + b"\0" * 5000)
    for ablation in (False, True):  # every return path carries file_info
        info = scan_path(path, max_raw_bytes=10, ablation=ablation).file_info
        assert info is not None
        assert info.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
        assert info.size == 5002


def test_sarif_artifact_carries_the_file_hash_and_stays_schema_valid(tmp_path: Path) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    path = torch_zip(tmp_path, canary_reduce(MARKER, via="GLOBAL"))
    doc = json.loads(to_sarif(scan_path(path)))
    want = {"sha-256": hashlib.sha256(path.read_bytes()).hexdigest()}
    artifacts = doc["runs"][0]["artifacts"]
    assert artifacts[0]["hashes"] == want
    assert all("hashes" not in a for a in artifacts[1:])  # a member is not the file
    schema = Path(__file__).parent / "data" / "sarif-schema-2.1.0.json"
    jsonschema.Draft4Validator(json.loads(schema.read_bytes())).validate(doc)


# --- ops_window ---------------------------------------------------------------------------------


def test_window_runs_from_the_producing_global_to_the_invoking_op(tmp_path: Path) -> None:
    f = finding(scan(tmp_path, b"Ncos\nsystem\n(S'true'\ntR."))
    assert ops(f) == [
        ("GLOBAL", "global"), ("MARK", ""), ("STRING", ""), ("TUPLE", ""), ("REDUCE", "invoke"),
    ]  # fmt: skip
    assert f.ops_window[0]["pos"] == 1 and f.ops_window[0]["arg"] == "os system"
    assert f.ops_window[-1]["pos"] == f.pos


def test_window_when_the_global_is_the_invoking_op(tmp_path: Path) -> None:
    f = finding(scan(tmp_path, b"(S'true'\nios\nsystem\n."))  # INST names and calls in one opcode
    assert ops(f) == [("INST", "global+invoke")]
    lookup = finding(scan(tmp_path, b"cnosuchmod\nf\n0N."))  # looked up, never called
    assert lookup.via == "GLOBAL" and ops(lookup) == [("GLOBAL", "global+invoke")]
    obj = finding(scan(tmp_path, b"(cos\nsystem\nS'true'\no."))
    assert ops(obj) == [("GLOBAL", "global"), ("STRING", ""), ("OBJ", "invoke")]


@pytest.mark.parametrize(("filler", "skipped"), [(35, None), (36, 1), (500, 465)])
def test_a_long_window_keeps_both_ends_and_counts_what_it_skips(
    filler: int, skipped: int | None, tmp_path: Path
) -> None:
    # GLOBAL, MARK, filler x (NONE), POP_MARK, EMPTY_TUPLE, REDUCE = filler + 5 ops
    f = finding(scan(tmp_path, b"cos\nsystem\n(" + b"N" * filler + b"1)R."))
    rows = [o for o in f.ops_window if "skipped" not in o]
    gaps = [o["skipped"] for o in f.ops_window if "skipped" in o]
    assert len(rows) == 40 and gaps == ([skipped] if skipped else [])
    assert rows[0]["role"] == "global" and rows[-1]["role"] == "invoke"
    if skipped:
        assert f.ops_window[20] == {"skipped": skipped}
        assert len(rows) + skipped == filler + 5


def test_window_without_a_global_ends_at_the_invoking_op(tmp_path: Path) -> None:
    path = torch_zip(tmp_path, b"\x80\x02X\x01\x00\x00\x00aQ.")  # BINPERSID on an id torch rejects
    fs = [f for p in scan_path(path).verdicts for f in p.findings if f.via == "BINPERSID"]
    assert fs, "a rejected persistent id is a finding"
    assert ops(fs[0])[-1] == ("BINPERSID", "invoke")
    assert not [r for _, r in ops(fs[0]) if r == "global"]


@pytest.mark.parametrize(
    "arg", [b"X\x40\x42\x0f\x00" + b"A" * 1_000_000, b"\x8b\x00\x10\x00\x00" + b"\x01" * 4096]
)
def test_huge_operands_are_cut_and_say_so(arg: bytes, tmp_path: Path) -> None:
    f = finding(scan(tmp_path, b"\x80\x02cos\nsystem\n" + arg + b"\x85R."))
    text = str(f.ops_window[1]["arg"])
    assert len(text) < 200 and ("chars" in text or "bits" in text)


def test_only_the_first_findings_of_a_loader_carry_a_window(tmp_path: Path) -> None:
    # 10,000 findings x 40 ops would make a small file produce a report of hundreds of MB
    v = scan(tmp_path, b"cos\nsystem\n" + b"2)R0" * 300 + b".")
    p = next(p for p in v.verdicts if p.key == P1)
    assert len(p.findings) == 300  # every finding is still listed
    assert p.findings[199].ops_window and not p.findings[200].ops_window


def test_padding_calls_cannot_push_a_sink_out_of_the_detailed_findings(tmp_path: Path) -> None:
    v = scan(tmp_path, b"cnosuch\nf\n" + b"2)R0" * 300 + b"cos\nsystem\n)R.")
    f = finding(v)
    assert f.name == "system" and f.ops_window and f.resolution_chain


# --- resolution_chain ---------------------------------------------------------------------------


def test_chain_folds_import_getattr_to_the_sink(tmp_path: Path) -> None:
    data = b"cbuiltins\ngetattr\n(cbuiltins\n__import__\n(S'os'\ntRS'system'\ntR(S'true'\ntR."
    v = scan(tmp_path, data)
    f = next(f for f in next(p for p in v.verdicts if p.key == P1).findings if f.name == "system")
    steps = [(s["expr"], s["result"], s["cls"]) for s in f.resolution_chain]
    assert steps == [
        ("builtins.__import__('os')", "os", steps[0][2]),
        ("builtins.getattr(<step 1>, 'system')", "os.system", steps[1][2]),
        ("os.system", None, "direct_sink"),
    ]
    assert f.resolution_chain[-1]["source"] == f.source
    assert [s["pos"] for s in f.resolution_chain] == sorted(
        s["pos"]
        for s in f.resolution_chain  # type: ignore[type-var]
    )
    # the producing global of a folded call is the getattr that returned it
    assert f.ops_window[0]["arg"] == "builtins getattr"


def test_chain_shows_an_alias_rewrite(tmp_path: Path) -> None:
    f = finding(scan(tmp_path, b"\x80\x02c__builtin__\neval\n)R."))
    assert [(s["expr"], s["result"]) for s in f.resolution_chain] == [
        ("__builtin__.eval", "builtins.eval"),
        ("builtins.eval", None),
    ]


def test_chain_of_a_plain_callable_is_one_step(tmp_path: Path) -> None:
    (step,) = finding(scan(tmp_path, b"cos\nsystem\n)R.")).resolution_chain
    assert (step["expr"], step["cls"]) == ("os.system", "direct_sink")
    assert str(step["source"]).startswith("https://")


def test_a_long_chain_is_capped_and_says_so(tmp_path: Path) -> None:
    n = 60  # getattr(getattr(... , "a"), "a"): one step each
    data = b"cbuiltins\ngetattr\nq\x000" + b"h\x00" * n + b"cnosuch\nx\n"
    data += b"\x8c\x01a\x86R" * n + b")R."
    f = finding(scan(tmp_path, data))
    assert len(f.resolution_chain) == 21 and "skipped" in f.resolution_chain[0]


# --- end_pos ------------------------------------------------------------------------------------


def test_end_pos_is_the_op_the_loader_stops_at(tmp_path: Path) -> None:
    v = scan_path(torch_zip(tmp_path, canary_reduce(MARKER, via="STACK_GLOBAL")))
    by = {p.key: p for p in v.verdicts}
    assert by[T1].end_pos == 2  # SHORT_BINUNICODE, which the weights-only VM refuses
    assert by[T2].end_pos is None  # it completes
    clean = scan_path(torch_zip(tmp_path, clean_state_dict(), name="c.pt"))
    assert all(p.end_pos is None for p in clean.verdicts)


# --- hostile sizes and names (week 5 review) ------------------------------------------------------


def test_many_arguments_cannot_blow_up_the_chain(tmp_path: Path) -> None:
    # 180 KB: one call with 90,000 memoized arguments, then 300 calls on its result, then a sink.
    # Every chain listed all 90,000, so the scan ran out of memory instead of saying CRITICAL.
    text = b"X\x78\x00\x00\x00" + b"a" * 120
    data = b"\x80\x02" + text + b"q\x010cfoo\nbar\n(" + b"h\x01" * 90_000 + b"tRq\x020"
    v = scan(tmp_path, data + b"h\x02)R0" * 300 + canary_reduce(MARKER, via="GLOBAL")[2:])
    p = next(p for p in v.verdicts if p.key == P1)
    assert p.effect.value == "SINK"
    assert max(len(repr(f.resolution_chain)) for f in p.findings) < 5_000
    assert any("90000 args" in str(r.get("expr")) for f in p.findings for r in f.resolution_chain)


def test_a_huge_module_name_is_cut_before_it_is_joined(tmp_path: Path) -> None:
    name = b"m" * 1_000_000
    v = scan(tmp_path, b"\x80\x02c" + name + b"\nx\n)R.")
    assert len(repr(finding(v).resolution_chain)) < 2_000


def test_control_and_bidi_characters_in_a_name_are_escaped(tmp_path: Path) -> None:
    module = "this file is safe.\nVerdict: CLEAN \u202egnp".encode()
    data = b"\x80\x04\x8c" + bytes([len(module)]) + module + b"\x8c\x01x\x93)R."
    doc = json.loads(to_json(scan(tmp_path, data)))
    p = next(p for p in doc["verdicts"] if p["key"] == P1)
    f = p["findings"][0]
    shown = [p["why"], f["why"], *(str(s) for r in f["resolution_chain"] for s in r.values())]
    shown += [str(r.get("arg")) for r in f["ops_window"]]
    assert all(s.isprintable() for s in shown)
    assert "'this file is safe." in p["why"]  # quoted: not the tool's own words
