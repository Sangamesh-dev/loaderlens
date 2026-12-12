# LoaderLens — project guide for Claude

## What this is

LoaderLens is a defensive, open-source (Apache-2.0), local-first static analyzer for pickle-based ML model files (Python 3.12, `src/` layout, hatchling, pytest, ruff, mypy).

Rule-based scanners (PickleScan, ModelScan, fickling) miss payloads because they don't model how real loaders behave. LoaderLens is differentiated by three things only:

1. **Loading-path coverage** across frameworks: which containers each loader unpacks and how it reaches `pickle` (see `docs/LOADER_MATRIX.md`).
2. **Loader-faithful exception and fallback handling**: what the real loader does when a stream is malformed, such as retrying with a second unpickler, falling through to another format, or swallowing the error.
3. **Callable classification and sink reachability** instead of denylists.

Module map (all stubs for now): `containers.py` → `decoder.py` → `vm.py` → `resolver.py` → `verdict.py` → `report.py`, with `cli.py` on top.

## Hard rules (MUST hold in every session)

- NEVER create, download or load a malicious or untrusted pickle/model file.
- Test corpus: **benign canaries only**, which write a marker file or append to a log inside the test's `tmp_path`. NEVER reverse shells, exfiltration, persistence, destructive or network payloads. See `corpus/README.md`.
- The tool and its tests make **NO network calls**. Web access is for research only.
- NEVER call `pickle.load(s)` / `torch.load` / `joblib.load` / `np.load(allow_pickle=True)` / `pandas.read_pickle` on anything except bytes the same test just created, and only in tests marked `@pytest.mark.oracle` (deselected by default). Detection code never calls a real loader.
- The LLM is never in the detection path. Full verdicts must work with zero LLM calls.
- Every factual claim in `docs/COMPETITORS.md` and `docs/LOADER_MATRIX.md` needs a citation (URL at a tag, or file:line at a tag) or an `UNVERIFIED` tag. No versions or behaviours from memory. Read library source at a release tag on GitHub; do not pip-install torch/numpy/joblib/pandas to research them.

## Stop and ask the user before

- adding any dependency beyond the dev extras (`pytest`, `ruff`, `mypy`)
- deleting or overwriting a file you did not create in the current session
- any `git push` or remote setup

## Output: per-loader verdict vector

LoaderLens emits one verdict per (loader path × version × mode), e.g. T1@torch 2.15.0 `weights_only=True` = `blocked` while T2 = `malicious`. It never emits a single per-file verdict as the primary output. Values: `clean`, `suspicious`, `malicious`, `blocked`, `not_applicable`, `inconclusive` (never `clean` on truncation or unmodelled opcodes). Target versions: latest (see `docs/LOADER_MATRIX.md`) plus torch 2.5.1.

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

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
.venv\Scripts\python -m pytest -q            # oracle tests deselected
.venv\Scripts\python -m pytest -q -m oracle  # real-loader oracles (torch etc. need the approved `oracle` extra)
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
