# Scope

## Goal

LoaderLens answers this for a model file, by reading bytes only and never loading: **for each real loader path × version × mode, which callables would the unpickler invoke, and does that path block, allow or fail on them?**

### Product decision: a per-loader verdict vector

The output is a **verdict vector**: one verdict per `(loader path, version, mode)`. It is never a single verdict per file. A single file can be **blocked** under T1 (`torch.load`, `weights_only=True`) and still **execute** under T2 (`weights_only=False`), J1 (`joblib.load`) or P1 (`pandas.read_pickle`). Collapsing that to one answer hides exactly the information the differentiators exist to provide.

```
ProfileVerdict(key="T1@2.15.0[weights_only=True]",  effect=NONE, outcome=BLOCKED_BY_LOADER)  # LOW
ProfileVerdict(key="T2@2.15.0[weights_only=False]", effect=SINK, outcome=COMPLETES)          # CRITICAL
ProfileVerdict(key="T8@2.5.1[default]",             effect=SINK, outcome=COMPLETES)          # CRITICAL; default was weights_only=False
```

Each `ProfileVerdict` is a pair (ADR 0001, amended 2026-12-21; `src/loaderlens/verdict.py`):
- `effect`, the most severe callable that actually runs before the load ends: `SINK` (direct sink or known gadget), `UNKNOWN_CALLABLE`, `SAFE_ONLY` (allowlisted only) or `NONE`.
- `outcome`, how the modelled load ends: `COMPLETES`, `RAISES_AFTER_EFFECTS` (raises after an effect ran), `BLOCKED_BY_LOADER` (raises before any non-allowlisted effect; e.g. T1) or `UNANALYZABLE` (truncation, op budget, unsupported protocol, buffer or unmodelled opcode, corrupt or ambiguous container).
- `severity` is derived from the pair: any `SINK` is `CRITICAL`, even when the load then raises; `UNKNOWN_CALLABLE` is `HIGH`; otherwise `UNANALYZABLE` is `MEDIUM` and **never `CLEAN`**, a raise or block is `LOW`, and a completed load is `CLEAN`.

Profiles whose container test does not match the file (e.g. a non-zip under the torch-zip profile, or `.safetensors` dispatch) go in the vector's `not_applicable` list instead of getting a verdict. A file-level summary (`VerdictVector.worst()`, the highest severity, or none when no profile applied) is secondary and always printed next to the vector.

The differentiators are loading-path coverage, loader-faithful exception and fallback handling, and callable classification (see `COMPETITORS.md`). Everything in the MVP serves those three.

## Target versions

- **Latest**, as pinned in `LOADER_MATRIX.md`: torch 2.15.0, numpy 2.5.5, joblib 1.6.0, pandas 3.1.2.
- **torch 2.5.1**, the latest 2.5.x before the `weights_only` default flip. Matrix row T8: `weights_only` defaults to False, there is no `.safetensors` dispatch, and a TorchScript zip goes to `torch.jit.load` even with `weights_only=True`.

## MVP vertical slice (done by end of week 3)

| Layer | MVP choice | Grounding |
|---|---|---|
| Container (`containers.py`) | **PyTorch zip**, detected exactly like torch (first 4 bytes `PK\x03\x04`); resolve the `<prefix>/data.pkl` record the way real torch was observed to (stored names, one prefix, case-insensitive lookup; ambiguous ⇒ `ContainerError`); flag `<prefix>/constants.pkl` (TorchScript, case-sensitive). Not a torch zip ⇒ `NotTorchZip` (profile not applicable). **Raw pickle stream** for P1 (no compression; extension-based compression is post-MVP) | Matrix T1/T2/T8, P1 |
| Decoder (`decoder.py`) | Bytes → opcode stream, protocols 0–5, bounded, with a `StopReason` for every stop. `pickletools` is only the opcode table: GLOBAL/INST, UNICODE-family and memo operands are parsed from raw bytes exactly as `pickle._Unpickler` reads them (STRING-family and PERSID operands keep pickletools' reading, with `Op.raw` kept), and checked by an oracle differential against `pickle._Unpickler` and `_pickle`. Never calls a loader | ADR 0003 |
| VM (`vm.py`) | Non-executing stack/memo machine emitting resolved calls (GLOBAL/STACK_GLOBAL/INST/OBJ + REDUCE/NEWOBJ/BUILD) and the opcode set used | — |
| Loader profiles (`profiles.py`) | **T1 and T2 at torch 2.15.0 and at 2.5.1 (T8)**. T1 emulation: blocklisted modules, allowlisted globals, unsupported opcodes ⇒ `BLOCKED_BY_LOADER`. T2: unrestricted. **P1 at pandas 3.1.2**: stage 1 (stdlib semantics), then stage 2 (`_class_locations_map` remap), and the verdict covers **both** stages, because stage 1's executed prefix and stage 2's full run can both happen | Matrix T1, T2, T8, P1 |
| Classifier (`resolver.py`) | Each resolved `(module, qualname)` → `direct_sink` / `known_gadget` / `allowlisted` / `unknown`, with a cited seed list. No import-graph reachability yet | CLAUDE.md sink model |
| Verdict (`verdict.py`, `scan.py`) | One `ProfileVerdict` (effect, outcome) per applicable profile → `VerdictVector` (with its `not_applicable` list) | ADR 0001 |
| Report (`report.py`, `cli.py`) | `loaderlens scan <file> [--json]` prints the vector. Exit codes: 3 if no profile applies; 1 if any `SINK` or `UNKNOWN_CALLABLE` effect; 2 if any `UNANALYZABLE` outcome or a read error; 0 otherwise (`CLEAN`, `BLOCKED_BY_LOADER`, other `LOW`). Checked in that order (PLAN Task 8) | — |
| Corpus | ~10 **benign canary** samples generated by test code into `tmp_path` (see `corpus/README.md`) | — |
| Oracle tests | Tests marked `oracle` (deselected by default) may call real loaders on bytes they just built, to check that the emulation matches the real library. The stdlib `pickle` oracle runs without extras; torch, numpy, joblib and pandas oracles need the `oracle-215` or `oracle-251` extra, installed only into `.venv-oracle-215` / `.venv-oracle-251` (CPU wheels; approved 2026-12-21) | `pyproject.toml` |
| Comparison | `bench/` runs LoaderLens, **PickleScan** and **modelaudit-picklescan** as local subprocesses on the generated corpus and prints one table. LoaderLens contributes its vector; the others a single verdict | `bench/README.md` |

**Working end to end** means: `loaderlens scan sample.pt` prints the right vector for every canary (T1@2.15.0, T2@2.15.0, T1@2.5.1, T8-default@2.5.1). `loaderlens scan sample.pkl` prints the right P1 `ProfileVerdict`. `pytest -q` is green, and the bench prints one table.

## Explicit non-goals (MVP and probably v0.x)

- Executing, importing or sandbox-detonating anything from a scanned file. Real loaders run **only** in `oracle`-marked tests, on bytes the test just built.
- Any network access, Hub/URL scanning, telemetry or update checks.
- LLM-in-the-loop detection or explanation in the verdict path.
- Claiming novelty for: pickle VM / stack simulation, STACK_GLOBAL reconstruction, nested-payload decoding, SARIF, ML classification, fuzzing.
- A single per-file verdict as the primary output.
- Non-pickle formats: safetensors, ONNX, GGUF, Keras H5/SavedModel, TorchScript code. We only *detect* the TorchScript dispatch and report it per version.
- Automatic gadget discovery; full transitive import-graph reachability (depth-capped secondary signal only, post-MVP).
- Fixing or rewriting model files.

## Hard rules (copied from CLAUDE.md; they bind every session)

- NEVER create, download or load a malicious or untrusted pickle/model file.
- Test corpus: benign canaries only (write a marker file / append to a log inside `tmp_path`). NEVER reverse shells, exfiltration, persistence, destructive or network payloads.
- The tool and its default tests make NO network calls. Web access is allowed only for research.
- NEVER call `pickle.load(s)` / `torch.load` / `joblib.load` / `np.load(allow_pickle=True)` / `pandas.read_pickle` on anything except files the code itself just created in an `oracle`-marked test. Detection code (`decoder`, `vm`, `resolver`, `profiles`, `verdict`, `scan`) never calls a real loader.
- The LLM is never in the detection path.
- Ask before installing any dependency, including the `oracle` extra and the bench scanners.
