# LoaderLens — project guide for Claude

## What this is

LoaderLens is a defensive, open-source (Apache-2.0), local-first static analyzer for pickle-based ML model files (Python 3.12, `src/` layout, hatchling, pytest, ruff, mypy).

Rule-based scanners (PickleScan, ModelScan, fickling) miss payloads because they don't model how real loaders behave. LoaderLens is differentiated by three things only:

1. **Loading-path coverage** across frameworks: which containers each loader unpacks and how it reaches `pickle` (see `docs/LOADER_MATRIX.md`).
2. **Loader-faithful exception and fallback handling**: what the real loader does when a stream is malformed, such as retrying with a second unpickler, falling through to another format, or swallowing the error.
3. **Callable classification and sink reachability** instead of denylists.

Module map: `containers.py` → `decoder.py` → `vm.py` → `resolver.py` → `verdict.py` → `report.py`, with `cli.py` on top. Built: `decoder.py` (+ `literals.py`, per-flavour INT/LONG/FLOAT), `containers.py` (torch zip), `vm.py`, `resolver.py` (+ the cited seed table `data/sinks.toml`), the verdict model in `verdict.py`, and `profiles.py` + `weights_only.py` (+ the cited `data/profiles.toml`: T1, T2, T8 × 2, P1, with `evaluate()`), and (branch `feat/week3-scan`, not merged) `scan.py`, `report.py` (text/JSON/SARIF 2.1.0) and `cli.py` (`loaderlens scan`). Week 5 (branch `feat/week5-intel`, not merged) adds `evidence.py` and `recommend.py` (+ the cited `data/recommendations.toml`): descriptive fields only, never an input to a verdict. `budget.py` (branch `fix/scan-budget`): the scan's work budget; any new loop whose length a file controls must pay into it, and running out is `UNANALYZABLE`, never clean. `tests/test_golden.py` pins the full verdict vectors.

## Hard rules (MUST hold in every session)

- NEVER create, download or load a malicious or untrusted pickle/model file.
- Test corpus: **benign canaries only**, which write a marker file or append to a log inside the test's `tmp_path`. NEVER reverse shells, exfiltration, persistence, destructive or network payloads. See `corpus/README.md`.
- The tool and its tests make **NO network calls**. Web access is for research only.
- NEVER call `pickle.load(s)` / `torch.load` / `joblib.load` / `np.load(allow_pickle=True)` / `pandas.read_pickle` on anything except bytes the same test just created, and only in tests marked `@pytest.mark.oracle` (deselected by default). Detection code never calls a real loader.
- The LLM is never in the detection path. Full verdicts must work with zero LLM calls.
- Every factual claim in `docs/COMPETITORS.md` and `docs/LOADER_MATRIX.md` needs a citation (URL at a tag, or file:line at a tag) or an `UNVERIFIED` tag. No versions or behaviours from memory. Read library source at a release tag on GitHub; do not pip-install torch/numpy/joblib/pandas to research them.

## Before any merge into master

Spawn ONE fresh reviewer subagent that hasn't seen the session. Its question is always: find any input where LoaderLens reports less than the real loader executes, or reports CLEAN/SAFE where the loader would run non-allowlisted code. (Standing explicit request from the user, 2026-12-21.)

## Stop and ask the user before

- adding any dependency beyond the dev extras (`pytest`, `ruff`, `mypy`)
- deleting or overwriting a file you did not create in the current session
- any `git push` or remote setup

## Output: per-loader verdict vector

LoaderLens emits a `VerdictVector`: one `ProfileVerdict(effect, outcome)` per (loader path × version × mode), plus a `not_applicable` list (ADR 0001, amended 2026-12-21). E.g. T1@torch 2.15.0 `weights_only=True` = `(NONE, BLOCKED_BY_LOADER)` while T2 = `(SINK, COMPLETES)`. It never emits a single per-file verdict as the primary output. `effect`: `SINK`, `UNKNOWN_CALLABLE`, `SAFE_ONLY`, `NONE`. `outcome`: `COMPLETES`, `RAISES_AFTER_EFFECTS`, `BLOCKED_BY_LOADER`, `UNANALYZABLE`. `severity()` derives `CLEAN` < `LOW` < `MEDIUM` < `HIGH` < `CRITICAL` from the pair: any `SINK` is `CRITICAL` even if the load then raises, and `UNANALYZABLE` (truncation, unmodelled opcode, corrupt or ambiguous container) is never `CLEAN`. Target versions: latest (see `docs/LOADER_MATRIX.md`) plus torch 2.5.1.

## Sink-model decision

Classify the **resolved callable first**: each callable a pickle would invoke (GLOBAL / STACK_GLOBAL / INST / OBJ + REDUCE / NEWOBJ / BUILD) gets one of:

- **direct sink**: executes code or touches OS/IO directly (e.g. `os.system`, `builtins.exec`)
- **known gadget**: a library function documented to reach a sink
- **allowlisted safe constructor**: on the per-loader allowlist (e.g. `torch._utils._rebuild_tensor_v2`)
- **unknown**: everything else

Import-graph reachability (module → transitive imports → sink) is a **secondary, depth-capped** signal only, because naive transitive reachability flags almost everything.

## Not our headline (already exists; do not claim as novel)

- Abstract pickle VM / stack simulation: PickleGuard
- STACK_GLOBAL reconstruction, nested-payload decoding, SARIF output: modelaudit-picklescan
- ML-based detection that catches Hide-and-Seek models: SafePickle, arXiv 2602.19818
- Adversarial / structure-aware pickle fuzzing: Cisco pickle-fuzzer

We may *use* these techniques internally. We just don't lead with them.

## How to run

### How to run the gates

**Rebuild the UI bundles BEFORE running any gate.** The report-HTML tests read the built
`src/loaderlens/data/report_template.html` and the e2e tests serve `site/dist`, so a gate run on a
stale build passes or fails against old UI. Order: `build_ui.py`, then `build_site.py`, then gates.

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
.venv\Scripts\python scripts\build_ui.py    # rebuild the static report bundle FIRST
.venv\Scripts\python scripts\build_site.py  # rebuild the live demo site FIRST
.venv\Scripts\python -m pytest -q            # oracle tests deselected
.venv\Scripts\python -m pytest -q -m oracle  # stdlib pickle oracles; torch ones skip here
.venv-oracle-215\Scripts\python -m pytest -q -m oracle  # real torch 2.15.0 (extra oracle-215, CPU)
.venv-oracle-251\Scripts\python -m pytest -q -m oracle  # real torch 2.5.1 (extra oracle-251, CPU)
.venv\Scripts\python -m ruff check .
.venv\Scripts\python -m mypy src
.venv\Scripts\python -m loaderlens   # prints the version
```

## Key docs

- `docs/LOADER_MATRIX.md`: per-loader paths, unpickler classes, restrictions and fallbacks, with citations
- `docs/COMPETITORS.md`: prior tools and positioning
- `docs/SCOPE.md`: MVP vertical slice and non-goals
- `docs/PLAN.md`: ordered build plan
- `docs/ARCHITECTURE.md`: system architecture (components, pipeline, data model, trust boundaries), BUILT vs PLANNED
- `docs/adr/`: architecture decision records 0001–0006
