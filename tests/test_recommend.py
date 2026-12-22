"""Recommendations and "why this verdict": every sentence comes from data/recommendations.toml or a
template in recommend.py filled with fields of the vector. Nothing is written freely."""

import json
import re
import tomllib
from pathlib import Path

import pytest
from canaries import canary_reduce, clean_state_dict, torch_zip, write_torch_case
from test_profiles import MARKER, P1, T1, T2, T8, T8W

from loaderlens import recommend
from loaderlens.recommend import recommendations, why, why_finding
from loaderlens.report import to_json
from loaderlens.scan import scan_path
from loaderlens.verdict import Effect, Finding, Outcome, ProfileVerdict, VerdictVector

SOURCE = "https://example.org/seed#L1"


def pv(
    effect: Effect,
    outcome: Outcome,
    mode: str = "weights_only=False",
    notes: tuple[str, ...] = (),
    findings: tuple[Finding, ...] = (),
    end_pos: int | None = None,
) -> ProfileVerdict:
    return ProfileVerdict("T2@1", "T2", "1", mode, effect, outcome, notes, findings, end_pos)


def finding(cls: str = "direct_sink", via: str = "REDUCE", source: str | None = SOURCE) -> Finding:
    return Finding("os", "system", cls, via, 18, None, 1, source)


def ids(*verdicts: ProfileVerdict) -> list[str]:
    return [r["id"] for r in recommendations(VerdictVector("x", verdicts, ()))]


SINK = pv(Effect.SINK, Outcome.COMPLETES)
UNKNOWN = pv(Effect.UNKNOWN_CALLABLE, Outcome.COMPLETES)
WO_BLOCKS = pv(Effect.NONE, Outcome.BLOCKED_BY_LOADER, "weights_only=True")
WO_SINK = pv(Effect.SINK, Outcome.COMPLETES, "weights_only=True")
WO_UNAN = pv(Effect.NONE, Outcome.UNANALYZABLE, "weights_only=True")
WO_RUNS = pv(Effect.SAFE_ONLY, Outcome.COMPLETES, "weights_only=True")
CLEAN = pv(Effect.SAFE_ONLY, Outcome.COMPLETES)
UNAN = pv(Effect.NONE, Outcome.UNANALYZABLE)


@pytest.mark.parametrize(
    ("verdicts", "want"),
    [
        ((SINK, WO_BLOCKS), ["untrusted-code", "weights-only", "safetensors"]),
        ((UNKNOWN, WO_BLOCKS), ["untrusted-code", "weights-only", "safetensors"]),
        ((SINK,), ["untrusted-code", "safetensors"]),  # nothing shows weights_only=True blocks it
        ((SINK, WO_BLOCKS, WO_SINK), ["untrusted-code", "safetensors"]),
        ((SINK, WO_BLOCKS, WO_UNAN), ["untrusted-code", "unanalyzable", "safetensors"]),
        # one weights_only=True loader refuses, another version runs the call
        ((UNKNOWN, WO_BLOCKS, WO_RUNS), ["untrusted-code", "safetensors"]),
        ((UNAN,), ["unanalyzable", "safetensors"]),
        ((CLEAN, WO_BLOCKS), ["safetensors"]),
        ((CLEAN,), ["safetensors"]),
        ((), []),  # not a pickle any profile reads: no advice
    ],
)
def test_mapping_from_verdict_pattern_to_advice(
    verdicts: tuple[ProfileVerdict, ...], want: list[str]
) -> None:
    assert ids(*verdicts) == want


def test_every_recommendation_is_the_mapping_s_own_text_and_cites_official_docs() -> None:
    entries = tomllib.loads(recommend.DATA.read_text(encoding="utf-8"))["recommendation"]
    assert len({e["id"] for e in entries}) == len(entries) >= 4
    for e in entries:
        assert e["sources"], e["id"]
        for url in e["sources"]:
            assert re.match(r"https://(docs\.pytorch\.org|huggingface\.co)/docs/", url), url
        assert re.fullmatch(r"\d{4}-\d\d-\d\d", e["checked"])  # when the URLs were last resolved
    out = recommendations(VerdictVector("x", (SINK, WO_BLOCKS, UNAN), ()))
    by_id = {e["id"]: e for e in entries}
    for r in out:
        assert (r["advice"], r["sources"]) == (by_id[r["id"]]["advice"], by_id[r["id"]]["sources"])


def test_no_advice_calls_a_file_safe() -> None:
    entries = tomllib.loads(recommend.DATA.read_text(encoding="utf-8"))["recommendation"]
    assert not [e["id"] for e in entries if re.search(r"\bis safe\b|\bsafe to\b", e["advice"])]


# --- why: one test per template -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("verdict", "want"),
    [
        (
            pv(Effect.SINK, Outcome.COMPLETES, findings=(finding(),)),
            "T2 (1, weights_only=False) calls os.system, a direct sink, and the load completes.",
        ),
        (
            pv(Effect.SINK, Outcome.RAISES_AFTER_EFFECTS, "default", ("E: bad",), (finding(),), 40),
            "T2 (1, default) calls os.system, a direct sink, before the load fails at byte 40: "
            "E: bad",
        ),
        (
            pv(Effect.SINK, Outcome.UNANALYZABLE, "default", ("X: y",), (finding(),)),
            "T2 (1, default) calls os.system, a direct sink. LoaderLens could not model the rest "
            "of the load: X: y",
        ),
        (
            pv(Effect.UNKNOWN_CALLABLE, Outcome.COMPLETES, findings=(finding("unknown"),)),
            "T2 (1, weights_only=False) calls os.system, a callable LoaderLens cannot verify, and "
            "the load completes.",
        ),
        (
            pv(
                Effect.UNKNOWN_CALLABLE,
                Outcome.COMPLETES,
                findings=(finding("unknown", "GLOBAL"),),
            ),
            "T2 (1, weights_only=False) imports os.system, a callable LoaderLens cannot verify, "
            "and the load completes.",
        ),
        (
            pv(Effect.NONE, Outcome.BLOCKED_BY_LOADER, "weights_only=True", ("E: no",), (), 2),
            "T2 (1, weights_only=True) stops at byte 2 before any callable runs: E: no",
        ),
        (
            pv(Effect.SAFE_ONLY, Outcome.BLOCKED_BY_LOADER, "default", ("E: no",), (), 9),
            "T2 (1, default) stops at byte 9 after running only allowlisted callables: E: no",
        ),
        (
            pv(Effect.NONE, Outcome.UNANALYZABLE, notes=("ContainerError: z",)),
            "LoaderLens could not model what T2 (1, weights_only=False) does with this file, so "
            "it is not reported as clean: ContainerError: z",
        ),
        (
            pv(Effect.SAFE_ONLY, Outcome.COMPLETES),
            "T2 (1, weights_only=False) runs only allowlisted callables and the load completes.",
        ),
        (
            pv(Effect.NONE, Outcome.COMPLETES),
            "T2 (1, weights_only=False) calls nothing and the load completes.",
        ),
    ],
)
def test_why_is_a_template_filled_from_the_verdict(verdict: ProfileVerdict, want: str) -> None:
    assert why(verdict) == want


def test_every_effect_and_outcome_pair_has_a_why() -> None:
    for e in Effect:
        for o in Outcome:
            text = why(pv(e, o))  # contradictory pairs, no findings, no notes
            assert text and "None" not in text
            if e in (Effect.SINK, Effect.UNKNOWN_CALLABLE):  # never worded as harmless
                assert "only allowlisted" not in text and "calls nothing" not in text


def test_why_names_the_sink_not_the_first_unknown() -> None:
    f = Finding("nosuch", "f", "unknown", "REDUCE", 3, None, 1, None)
    assert "os.system" in why(pv(Effect.SINK, Outcome.COMPLETES, findings=(f, finding())))


@pytest.mark.parametrize(
    ("f", "want"),
    [
        (
            finding(),
            "os.system is a direct sink: it executes code or touches the OS or files directly. "
            f"REDUCE invokes it at byte 18. Source: {SOURCE}",
        ),
        (
            finding("known_gadget", "OBJ"),
            "os.system is a known gadget: a library function documented to reach a sink. "
            f"OBJ invokes it at byte 18. Source: {SOURCE}",
        ),
        (
            finding("unknown", "REDUCE", None),
            "os.system is unknown: it is on neither the loader's allowlist nor LoaderLens' seed "
            "table, so it is not assumed harmless. REDUCE invokes it at byte 18.",
        ),
        (
            finding("unknown", "GLOBAL", None),
            "os.system is unknown: it is on neither the loader's allowlist nor LoaderLens' seed "
            "table, so it is not assumed harmless. The loader imports it at byte 18; nothing in "
            "the stream calls it.",
        ),
    ],
)
def test_why_finding(f: Finding, want: str) -> None:
    assert why_finding(f) == want


def test_a_long_name_or_note_is_cut_in_the_sentence() -> None:
    f = Finding("m" * 5000, "f", "unknown", "REDUCE", 1, None, 1, None)
    text = why(
        pv(Effect.UNKNOWN_CALLABLE, Outcome.UNANALYZABLE, notes=("n" * 5000,), findings=(f,))
    )
    assert len(text) < 700


# --- in the JSON --------------------------------------------------------------------------------


def test_json_carries_top_level_recommendations_and_whys(tmp_path: Path) -> None:
    doc = json.loads(to_json(scan_path(torch_zip(tmp_path, canary_reduce(MARKER, via="GLOBAL")))))
    assert [r["id"] for r in doc["recommendations"]][0] == "untrusted-code"
    by = {p["key"]: p for p in doc["verdicts"]}
    assert "builtins.open" in by[T2]["why"] and by[T2]["findings"][0]["why"]
    assert "before any callable runs" in by[T1]["why"]
    assert {T1, T2, T8, T8W} <= by.keys() and P1 not in by


def test_a_refused_container_is_told_not_to_load(tmp_path: Path) -> None:
    v = scan_path(write_torch_case(tmp_path / "x.pt", "duplicate_data_pkl"))
    assert recommendations(v)[0]["id"] == "unanalyzable"
    clean = scan_path(torch_zip(tmp_path, clean_state_dict(), name="c.pt"))
    assert [r["id"] for r in recommendations(clean)] == ["safetensors"]


def test_why_gives_the_error_not_the_retry_note() -> None:
    notes = ("retry (pass 1 may raise one of TypeError)", "ValueError: boom", "other branch: x")
    text = why(pv(Effect.SINK, Outcome.RAISES_AFTER_EFFECTS, notes=notes, findings=(finding(),)))
    assert text.endswith("before the load fails: ValueError: boom")
    text = why(pv(Effect.NONE, Outcome.UNANALYZABLE, notes=notes[:1]))
    assert text.endswith("not reported as clean.")


def test_why_leaves_out_the_local_path_and_keeps_the_reason(tmp_path: Path) -> None:
    path = tmp_path / "corrupt.pt"
    path.write_bytes(b"PK\x03\x04garbage")
    whys = [p["why"] for p in json.loads(to_json(scan_path(path)))["verdicts"]]
    assert whys and not any(tmp_path.name in w for w in whys)
    assert any("unreadable zip" in w for w in whys)
