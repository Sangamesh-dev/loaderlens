# ADR 0001: Per-loader verdict vector, fail-closed

- **Status:** Accepted
- **Date:** 2026-12-12
- **Supersedes:** the verdict values `clean/suspicious/malicious/blocked/not_applicable/inconclusive` in SCOPE.md, PLAN.md and CLAUDE.md. Those files are not yet updated; see ARCHITECTURE.md §10.

## Context

The same bytes behave differently depending on which loader reads them. A STACK_GLOBAL payload in a torch zip is rejected by the weights-only VM (LOADER_MATRIX T1) but runs under `weights_only=False` (T2) and under the torch 2.5.1 default (T8). pandas re-runs a failed stream under a second unpickler (P1), and numpy wraps any exception raised after opcodes have already run (N3).

A single per-file verdict hides exactly these differences. Scanners that report "clean" on a parse error under-report the retry and fallback paths (matrix observation 1).

## Decision

- **Output.** LoaderLens emits a `VerdictVector`: one `ProfileVerdict` per (loader path × version × mode), plus a list of profiles that are not applicable because their container test did not match.
- **Verdict values, in severity order:** `EXECUTES_SINK` > `FAILS_AFTER_EFFECTS` > `EXECUTES_UNKNOWN_CALLABLE` > `UNANALYZABLE` > `BLOCKED_BY_LOADER` > `CLEAN`.
- **How a verdict is computed.**
  - A pass's verdict is the most severe fact observed in it. A profile's verdict is the most severe of its passes.
  - Effects after the modelled loader's raise point do not count.
  - Ops decoded before an error still reach the VM.
- **Fail-closed.** None of these ever map to `CLEAN`; they map to `UNANALYZABLE`:
  - container errors and ambiguity;
  - op-budget hits;
  - partial decodes;
  - protocol > 5;
  - protocol-5 buffer opcodes;
  - unmodelled opcodes;
  - VM limits.

  The exception is a sink that ran before the stop point, which yields `EXECUTES_SINK`. Protocol > 5 and buffer opcodes may become a modelled raise (`BLOCKED_BY_LOADER`) for a profile only after an oracle test confirms that profile's loader rejects them.
- **The `worst` summary is secondary.** `VerdictVector.worst()` may be shown, but always next to the vector.

## Alternatives considered

- **Single per-file verdict** (PickleScan, ModelScan style): this loses the T1-vs-T2 difference, which is the product's point.
- **Per-file verdict plus per-path notes:** the primary signal would still be the collapsed one.
- **Treating unparseable as clean or "unknown, pass":** this is the evasion that exception-driven payloads exploit.

## Consequences

- The data model needs `PassResult` (raise position, stop reason) and per-profile raise points, not just a list of calls.
- CLI exit codes and SARIF results are emitted per profile.
- More `UNANALYZABLE` results than other scanners report. This is intended, and the benchmark (ARCHITECTURE.md §9) must count it explicitly rather than as a miss or a hit.
- SCOPE.md, PLAN.md and CLAUDE.md must be updated to these values before PLAN Task 6 (week 3).
