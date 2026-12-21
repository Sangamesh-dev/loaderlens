# ADR 0001: Per-loader verdict vector, fail-closed

- **Status:** Accepted
- **Date:** 2026-12-12
- **Amended:** 2026-12-21. The single verdict enum became two axes, `(effect, outcome)`; see "Amendment log" below.
- **Supersedes:** the verdict values `clean/suspicious/malicious/blocked/not_applicable/inconclusive` used in the first drafts of SCOPE.md, PLAN.md and CLAUDE.md.

## Context

The same bytes behave differently depending on which loader reads them:
- A STACK_GLOBAL payload in a torch zip is rejected by the weights-only VM (LOADER_MATRIX T1), but runs under `weights_only=False` (T2) and under the torch 2.5.1 default (T8).
- pandas re-runs a failed stream under a second unpickler (P1).
- numpy wraps any exception raised after opcodes have already run (N3).

A single per-file verdict hides exactly these differences. Scanners that report "clean" on a parse error under-report the retry and fallback paths (matrix observation 1).

A single verdict per profile also hides something: **exception-directed payloads**. These are a sink that runs and then makes the load raise on purpose, e.g. so that P1 retries, or so the caller treats the file as "failed to load" and ignores it. What ran and how the load ended are separate facts. Folding them into one value forces a choice between "it executed" and "it failed", and either choice loses information.

## Decision

- **Output.** LoaderLens emits a `VerdictVector`: one `ProfileVerdict` per (loader path × version × mode), plus `not_applicable`, the keys of profiles whose container test did not match.
- **Each `ProfileVerdict` is a pair `(effect, outcome)`:**
  - `effect` is the most severe class of callable that actually ran before the outcome: `SINK` (a direct sink or known gadget) | `UNKNOWN_CALLABLE` | `SAFE_ONLY` (allowlisted only) | `NONE`.
  - `outcome` is how the modelled load ends: `COMPLETES` | `RAISES_AFTER_EFFECTS` (the loader raises after at least one effect ran) | `BLOCKED_BY_LOADER` (the loader raises before any non-allowlisted effect) | `UNANALYZABLE` (we cannot follow the stream to its end).
- **Severity is derived from the pair** by `verdict.severity()`, never stored:

  | effect \ outcome | COMPLETES | RAISES_AFTER_EFFECTS | BLOCKED_BY_LOADER | UNANALYZABLE |
  |---|---|---|---|---|
  | SINK | CRITICAL | CRITICAL | CRITICAL | CRITICAL |
  | UNKNOWN_CALLABLE | HIGH | HIGH | HIGH | HIGH |
  | SAFE_ONLY | CLEAN | LOW | LOW | MEDIUM |
  | NONE | CLEAN | LOW | LOW | MEDIUM |

  `SINK` + anything is the highest, and a sink that runs and then raises is still `SINK` severity. Every pair is defined, including pairs the pipeline should never produce (e.g. `SINK` + `BLOCKED_BY_LOADER`), and each gets the conservative value.
- **Fail-closed.** These yield `outcome = UNANALYZABLE`, which never summarises as `CLEAN`:
  - container corruption or ambiguity;
  - op-budget hits and partial decodes;
  - protocol > 5;
  - protocol-5 buffer opcodes;
  - unmodelled opcodes;
  - VM limits.

  Ops decoded before the stop still reach the VM, so a sink that ran first still yields `effect = SINK`. Protocol > 5 and buffer opcodes may become a modelled raise (`BLOCKED_BY_LOADER`) for a profile only after an oracle test confirms that profile's loader rejects them.
- **Effects after the raise point do not count.** Effects after the modelled loader's raise point never contribute to `effect`. A profile with several passes (P1) takes the most severe effect over all passes, and the outcome of its last pass.
- **The summary is secondary.** `VerdictVector.worst()` returns the highest severity, or `None` when no profile applied. It is always shown next to the vector.

## Alternatives considered

- **Single per-file verdict** (PickleScan, ModelScan style): this loses the T1-vs-T2 difference, which is the product's point.
- **Per-file verdict plus per-path notes:** the primary signal would still be the collapsed one.
- **Treating unparseable as clean or "unknown, pass":** this is the evasion that exception-driven payloads exploit.
- **One flat per-profile enum** (`EXECUTES_SINK`, `FAILS_AFTER_EFFECTS`, `EXECUTES_UNKNOWN_CALLABLE`, `UNANALYZABLE`, `BLOCKED_BY_LOADER`, `CLEAN`): this was the original decision, replaced by the amendment. `FAILS_AFTER_EFFECTS` could not say whether the effect before the failure was a sink, an unknown callable or an allowlisted constructor.

## Consequences

- `verdict.py` implements `Effect`, `Outcome`, `Severity`, `severity()`, `ProfileVerdict` and `VerdictVector` (BUILT 2026-12-21, `tests/test_verdict.py` covers all 16 pairs).
- The pipeline needs per-pass raise positions and stop reasons, not just a list of calls.
- CLI exit codes and SARIF levels are derived from severity, per profile.
- We report more `UNANALYZABLE` outcomes than other scanners do. This is intended, and the benchmark must count them explicitly rather than as a miss or a hit.

## Amendment log

- **2026-12-21:** replaced the flat per-profile enum with the `(effect, outcome)` pair, and made severity a derived function. The flat enum hid exception-directed payloads (a sink that runs and then raises on purpose). Nothing had been built on the flat enum yet, so the ADR was amended rather than superseded. `VerdictVector.worst()` now returns `None` when no profile applied, instead of implying clean.
