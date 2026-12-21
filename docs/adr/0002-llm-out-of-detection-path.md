# ADR 0002: The LLM is never in the detection path

- **Status:** Accepted
- **Date:** 2026-12-12

## Context

LoaderLens's verdicts must be reproducible, auditable and available offline (CLAUDE.md hard rules: no network, local-first). An LLM's output is non-deterministic and needs a network service or a large local model. It can also be steered by text inside the scanned file, for example strings embedded in a pickle. Prior work already covers ML-based detection (SafePickle, arXiv 2602.19818; see COMPETITORS.md), so it is not a differentiator for us.

## Decision

- **Verdicts are fully deterministic.** Every verdict comes from container emulation, the decoder, the VM, the resolver's cited seed tables and the profile rules, with **zero LLM calls**.
- **An optional explainer may be added later.** It reads a finished `VerdictVector` and narrates it. It cannot change, add or remove a verdict or a finding, and the tool must work identically when it is absent.
- **The explainer is not scheduled in PLAN.md.**

## Alternatives considered

- **LLM triage of `unknown` callables:** rejected. It would make the verdict depend on a model and on file-controlled text.
- **LLM-generated sink lists:** rejected. Every seed entry needs a citation (PLAN Task 4: `test_every_seed_entry_has_source`).

## Consequences

- No LLM dependency in `pyproject.toml`; runtime `dependencies = []` today.
- If an explainer is added, it lives outside the detection modules, is opt-in, and its output is labelled as narration.
- Unknown callables stay `effect = UNKNOWN_CALLABLE` (ADR 0001) until a cited seed entry or the depth-capped reachability signal (ADR 0004) says more.
