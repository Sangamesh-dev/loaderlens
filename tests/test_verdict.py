import pytest

from loaderlens.verdict import (
    Effect,
    Outcome,
    ProfileVerdict,
    Severity,
    VerdictVector,
    severity,
)

E, Out, S = Effect, Outcome, Severity

# ADR 0001 (amended 2026-12-21): every (effect, outcome) pair and its severity.
EXPECTED = {
    (E.SINK, Out.COMPLETES): S.CRITICAL,
    (E.SINK, Out.RAISES_AFTER_EFFECTS): S.CRITICAL,  # exception-directed payload: still a sink
    (E.SINK, Out.BLOCKED_BY_LOADER): S.CRITICAL,
    (E.SINK, Out.UNANALYZABLE): S.CRITICAL,
    (E.UNKNOWN_CALLABLE, Out.COMPLETES): S.HIGH,
    (E.UNKNOWN_CALLABLE, Out.RAISES_AFTER_EFFECTS): S.HIGH,
    (E.UNKNOWN_CALLABLE, Out.BLOCKED_BY_LOADER): S.HIGH,
    (E.UNKNOWN_CALLABLE, Out.UNANALYZABLE): S.HIGH,
    (E.SAFE_ONLY, Out.UNANALYZABLE): S.MEDIUM,
    (E.NONE, Out.UNANALYZABLE): S.MEDIUM,
    (E.SAFE_ONLY, Out.RAISES_AFTER_EFFECTS): S.LOW,
    (E.NONE, Out.RAISES_AFTER_EFFECTS): S.LOW,
    (E.SAFE_ONLY, Out.BLOCKED_BY_LOADER): S.LOW,
    (E.NONE, Out.BLOCKED_BY_LOADER): S.LOW,
    (E.SAFE_ONLY, Out.COMPLETES): S.CLEAN,
    (E.NONE, Out.COMPLETES): S.CLEAN,
}


def test_expected_table_covers_every_pair() -> None:
    assert set(EXPECTED) == {(e, o) for e in Effect for o in Outcome}


@pytest.mark.parametrize(("effect", "outcome"), sorted(EXPECTED))
def test_severity_of_every_pair(effect: Effect, outcome: Outcome) -> None:
    assert severity(effect, outcome) is EXPECTED[(effect, outcome)]


@pytest.mark.parametrize("effect", list(Effect))
def test_unanalyzable_never_clean(effect: Effect) -> None:
    assert severity(effect, Outcome.UNANALYZABLE) > Severity.CLEAN


@pytest.mark.parametrize("outcome", list(Outcome))
def test_sink_is_highest_whatever_the_outcome(outcome: Outcome) -> None:
    assert severity(Effect.SINK, outcome) == max(Severity)


def _pv(key: str, effect: Effect, outcome: Outcome) -> ProfileVerdict:
    return ProfileVerdict(key=key, row=key[:2], version="2.15.0", mode="m", effect=effect,
                          outcome=outcome)


def test_profile_verdict_severity_is_derived() -> None:
    pv = _pv("T2@2.15.0", Effect.SINK, Outcome.RAISES_AFTER_EFFECTS)
    assert pv.severity is Severity.CRITICAL and pv.notes == ()


def test_vector_worst_is_max_over_profiles() -> None:
    v = VerdictVector(
        path="m.pt",
        verdicts=(
            _pv("T1@2.15.0", Effect.NONE, Outcome.BLOCKED_BY_LOADER),
            _pv("T2@2.15.0", Effect.SINK, Outcome.COMPLETES),
        ),
        not_applicable=("P1@3.1.2",),
    )
    assert v.worst() is Severity.CRITICAL
    assert v.not_applicable == ("P1@3.1.2",)


def test_vector_with_only_not_applicable_profiles_has_no_summary() -> None:
    # Fail-closed: nothing analysed is not "clean".
    v = VerdictVector(path="x.bin", verdicts=(), not_applicable=("T1@2.15.0",))
    assert v.worst() is None


def test_vector_of_unanalyzable_is_not_clean() -> None:
    v = VerdictVector(path="x.pt", verdicts=(_pv("T1@2.15.0", Effect.NONE, Outcome.UNANALYZABLE),),
                      not_applicable=())
    assert v.worst() is Severity.MEDIUM
