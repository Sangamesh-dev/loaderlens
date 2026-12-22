# LoaderLens architecture

As of the week-3 profiles merge (loader profiles T1, T2, T8 × 2 and P1 in `profiles.py`, `weights_only.py` and `data/profiles.toml`), on top of the week-2 resolver merge. **BUILT** means the code exists in `src/` and is tested. **PLANNED (week N)** means it is scheduled in [PLAN.md](PLAN.md); anything PLAN.md does not yet schedule says so. Loader behaviour is cited by row id from [LOADER_MATRIX.md](LOADER_MATRIX.md) (T1, P1, J1, …). Decisions are recorded in [adr/](adr/).

Diagram legend (all diagrams are Mermaid and use the same palette): blue = user or CI, red = untrusted input or a failure outcome, green = BUILT, orange dashed = PLANNED, grey = external tool or environment.

## 1. Purpose & non-goals

**Purpose.** For one model file, say what each real loader would do with it. The output is one verdict per (loader path × version × mode), derived by reading bytes only. Three things differentiate LoaderLens from other scanners:
- **Loading-path coverage:** which containers each loader unpacks and how it reaches `pickle`.
- **Loader-faithful exception and fallback handling:** what the loader does when a stream fails, including retries and fallthroughs.
- **Callable classification** instead of denylists.

**Non-goals.**
- Executing, importing or detonating anything from a scanned file.
- Any network access.
- An LLM in the detection path.
- A single per-file verdict as the primary output.
- Non-pickle formats (safetensors, ONNX, TorchScript code).
- Automatic gadget discovery.
- Claiming novelty for pickle-VM simulation, STACK_GLOBAL reconstruction, SARIF, ML detection or fuzzing (see [SCOPE.md](SCOPE.md), [COMPETITORS.md](COMPETITORS.md)).

## 2. System context

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Inter, Segoe UI, Arial, sans-serif", "fontSize": "14px", "lineColor": "#5F5E5A", "primaryTextColor": "#2C2C2A"}}}%%
flowchart LR
    dev(["Developer or CI job"]):::client
    model["Model file<br/>untrusted bytes: .pt .pkl .joblib .npy"]:::risk
    subgraph local["Local machine, no network"]
        ll["LoaderLens<br/>Python 3.12, stdlib only at runtime"]:::process
        out["Verdict vector<br/>SARIF + per-path report"]:::planned
    end
    subgraph testonly["Test and benchmark time only"]
        oracle["Oracle environments<br/>.venv-oracle-215, .venv-oracle-251"]:::external
        bench["Benchmark scanners<br/>PickleScan, ModelScan,<br/>modelaudit-picklescan, fickling"]:::external
    end
    explainer["Optional explainer<br/>LLM narrates a finished verdict"]:::planned
    dev -->|"loaderlens scan FILE"| ll
    model -->|"bytes are read, never loaded"| ll
    ll -->|"one verdict per path × version × mode"| out
    out -->|"exit code, SARIF, report"| dev
    oracle -.->|"confirms emulation on test-built canaries"| ll
    bench -.->|"same canary corpus, one comparison table"| ll
    out -.->|"finished verdict only"| explainer
    classDef client fill:#E6F1FB,stroke:#185FA5,color:#0C447C,stroke-width:1.5px
    classDef secure fill:#EAF3DE,stroke:#3B6D11,color:#27500A,stroke-width:1.5px
    classDef process fill:#FAEEDA,stroke:#854F0B,color:#633806,stroke-width:1.5px
    classDef risk fill:#FCEBEB,stroke:#A32D2D,color:#791F1F,stroke-width:1.5px
    classDef external fill:#F1EFE8,stroke:#5F5E5A,color:#2C2C2A,stroke-width:1.5px
    classDef planned fill:#FFFFFF,stroke:#854F0B,color:#633806,stroke-width:1.5px,stroke-dasharray:5 4
    style local fill:#F4F8FD,stroke:#85B7EB,stroke-dasharray:4 3
    style testonly fill:#F7F6F2,stroke:#B4B2A9,stroke-dasharray:4 3
    linkStyle default stroke:#5F5E5A,stroke-width:1.5px
```

- **Who calls LoaderLens:** a developer or a CI job, through the `loaderlens scan` CLI (PLANNED, week 3). Today, `python -m loaderlens` only prints the version (`src/loaderlens/__main__.py`).
- **Oracle environments and benchmark scanners:** these never run inside the scanning process. They run only at test or benchmark time, on canary files the test itself generated (sections 7 and 9).
- **The explainer:** optional and not scheduled in PLAN.md. It only narrates a verdict that has already been computed ([ADR 0002](adr/0002-llm-out-of-detection-path.md)).

## 3. Component architecture

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Inter, Segoe UI, Arial, sans-serif", "fontSize": "14px", "lineColor": "#5F5E5A", "primaryTextColor": "#2C2C2A"}}}%%
flowchart TB
    subgraph entry["Entry points"]
        main["__main__.py<br/>prints version · BUILT"]:::secure
        cli["cli.py<br/>scan command · BUILT wk3"]:::secure
    end
    subgraph core["Detection core: src/loaderlens"]
        scan["scan.py<br/>runs the profile fan-out · BUILT wk3"]:::secure
        profiles["profiles.py<br/>LoaderProfile per row × version × mode, evaluate() · BUILT wk3"]:::secure
        wo["weights_only.py<br/>model of torch's weights-only VM · BUILT wk3"]:::secure
        containers["containers.py<br/>torch zip, matched to real torch · BUILT wk1–2"]:::secure
        decoder["decoder.py<br/>raw-byte operands, stop reasons · BUILT wk1–2"]:::secure
        vm["vm.py<br/>call effects with byte offsets · BUILT wk2"]:::secure
        resolver["resolver.py<br/>classify callables, fold getattr chains · BUILT wk2"]:::secure
        verdict["verdict.py<br/>effect × outcome, VerdictVector · BUILT wk2"]:::secure
        report["report.py<br/>SARIF + JSON + text · BUILT wk3"]:::secure
    end
    data[("data/sinks.toml, data/profiles.toml<br/>cited sinks, gadgets, allowlists, profiles · BUILT wk2–3")]:::secure
    snapshot[("Wheel snapshot index<br/>JSON, read as data · PLANNED wk2")]:::planned
    subgraph repo["Repository, outside the package"]
        canaries["tests/canaries.py<br/>benign canary builders · BUILT wk1"]:::secure
        corpus["corpus/README.md<br/>canary rules · BUILT"]:::secure
        bench["bench/<br/>comparison + ablation · PLANNED wk3"]:::planned
        builder["scripts/build_snapshot.py<br/>wheels to JSON, only network use · PLANNED wk2"]:::planned
    end
    main -.->|"dispatch, PLANNED wk3"| cli
    cli -->|"file path"| scan
    scan -->|"applicable profiles"| profiles
    scan -->|"container entries"| containers
    scan -->|"stream bytes"| decoder
    decoder -->|"DecodeResult"| vm
    vm -->|"CallEffect"| resolver
    resolver -->|"seed lookup"| data
    resolver -.->|"AST read, secondary signal"| snapshot
    resolver -->|"ResolvedCallable"| verdict
    profiles -->|"raise points, fallback passes"| verdict
    profiles -->|"weights-only rows"| wo
    verdict -->|"VerdictVector"| report
    corpus -->|"rules for"| canaries
    canaries -->|"canary bytes"| bench
    bench -->|"runs"| cli
    builder -->|"writes"| snapshot
    classDef client fill:#E6F1FB,stroke:#185FA5,color:#0C447C,stroke-width:1.5px
    classDef secure fill:#EAF3DE,stroke:#3B6D11,color:#27500A,stroke-width:1.5px
    classDef process fill:#FAEEDA,stroke:#854F0B,color:#633806,stroke-width:1.5px
    classDef risk fill:#FCEBEB,stroke:#A32D2D,color:#791F1F,stroke-width:1.5px
    classDef external fill:#F1EFE8,stroke:#5F5E5A,color:#2C2C2A,stroke-width:1.5px
    classDef planned fill:#FFFFFF,stroke:#854F0B,color:#633806,stroke-width:1.5px,stroke-dasharray:5 4
    style entry fill:#F4F8FD,stroke:#85B7EB,stroke-dasharray:4 3
    style core fill:#F4F8FD,stroke:#85B7EB,stroke-dasharray:4 3
    style repo fill:#F7F6F2,stroke:#B4B2A9,stroke-dasharray:4 3
    linkStyle default stroke:#5F5E5A,stroke-width:1.5px
```

Nothing in the detection core calls a real loader or imports a module named in a pickle.

| Module | Owns | Status |
|---|---|---|
| `__init__.py` | `__version__ = "0.0.1"` | BUILT |
| `__main__.py` | `main()` exits with `cli.main()` (no arguments: prints the version); registered as the `loaderlens` script in `pyproject.toml` | BUILT |
| `containers.py` | Finding pickle streams exactly as each loader would. Today: `is_torch_zip` (first 4 bytes, matrix T1/T8) and `open_torch_zip`, which follows the record-resolution rules observed against real torch 2.15.0 and 2.5.1 (LOADER_MATRIX "Observed" section) and raises `NotTorchZip` (profile not applicable) or `ContainerError` (UNANALYZABLE). Legacy tar/raw (T3–T5), npz/npy (N1–N3), joblib prefixes (J2), pandas extensions (P1) and nested containers come later | BUILT (torch zip, weeks 1–2); rest PLANNED (weeks 5, 6, 7, 9) |
| `budget.py` | The work budget of one scan (`--budget`, default 10,000,000 steps). Decode, VM, weights-only model, resolver and findings all pay into it; each profile has an equal share, a quarter of which is kept for reporting what was found. Running out → that profile is `UNANALYZABLE` with a `BUDGET:` note, findings kept | BUILT |
| `decoder.py` | Bytes → opcode stream: one stream per call, op budget, a `StopReason` for every stop, never executes. GLOBAL/INST, UNICODE-family and memo operands are parsed from raw bytes as `pickle._Unpickler` reads them (STRING family and PERSID: pickletools, `Op.raw` kept) ([ADR 0003](adr/0003-raw-byte-argument-parsing.md)); `pickletools` is only the opcode table | BUILT (weeks 1–2) |
| `vm.py` | Non-executing symbolic stack/memo machine: `run_streams(results, flavour, limits) -> VMResult` emits a `CallEffect` for every invocation the `c_pickle` or `py_unpickler` flavour would make, every `find_class` lookup, and the stop (a raise the real unpickler makes → `MALFORMED`; a cap → `LIMIT_EXCEEDED`; anything not modelled → `UNMODELLED_OPCODE`). Checked against both real unpicklers by recorder stubs (`tests/test_vm_oracle.py`) | BUILT (week 2, PLAN Task 3) |
| `resolver.py` | Classifies the resolved callable first, from strings only: `normalize` (posix/nt → os, `__builtin__` → builtins, cPickle/`_pickle` → pickle, copy_reg → copyreg), `classify_name` (full dotted path, the final attribute, and any prefix that is a sink or gadget; the more severe class wins), `resolve(effects)` which folds constant `__import__` / `importlib.import_module` / `getattr` chains through `CallEffect.const_args`, and `classify(effect)`. Never imports (`tests/test_never_imports.py`). Depth-capped reachability second | BUILT (week 2, Task 4); reachability PLANNED (week 8, Task 14) |
| `scripts/build_snapshot.py` (outside the package) | Downloads the pinned wheels (`pip download --no-deps --only-binary :all:`), reads them as zips, AST-parses the `.py` files and writes a JSON index (module → defined callables → called names). No install, no import; the only code with network access, run by hand | PLANNED (week 2, PLAN Task 4b) |
| `profiles.py` | `load_profiles()`: one `LoaderProfile` per matrix row × version × mode, read from `data/profiles.toml` (every field cites its source line). `evaluate(profile, container, decode_results) -> ProfileVerdict` applies the profile's raise points so only effects before the raise count; `branches()` gives P1's two passes (retry on the five exception types, or when stage-1 resolution is undecidable) and `evaluate()` reports the worse. A `persistent_load` effect is SAFE_ONLY only for the storage id torch's reader accepts, with its record in the zip (LOADER_MATRIX observation 9). Assumption D1: the torch profiles model a process that has only imported torch (LOADER_MATRIX observation 8). Oracle: `tests/test_profiles_oracle.py` against real `torch.load` / `pandas.read_pickle` in both torch venvs, including the benign false-positive gate | BUILT (week 3, Task 5); not yet called by a `scan.py` |
| `weights_only.py` | A non-executing walk of torch's `_weights_only_unpickler.load` driven by a `[weights_only.*]` table: handled opcodes, the `{sys, os, posix, nt}` blocklist after the name mapping, the default allowlist, the REDUCE/NEWOBJ/BUILD/APPEND/SETITEM/BINPERSID checks and their messages, with the 2.5.1 differences as knobs. Values are tags, nothing is imported | BUILT (week 3, Task 5) |
| `verdict.py` | `Effect`, `Outcome`, `Severity`, `severity()`, `ProfileVerdict`, `VerdictVector` (ADR 0001, amended) | BUILT (week 2, PLAN Task 2a); findings and the scan mapping PLANNED (week 3, Task 6) |
| `scan.py` | `scan_path(path, keys=None, max_raw_bytes=MAX_RAW_BYTES) -> VerdictVector`: container inventory → each profile's own container test (`NotTorchZip` → not applicable; `ContainerError` → UNANALYZABLE; P1: no complete opcode → not applicable, a compression suffix pandas infers → UNANALYZABLE, over the raw-file cap → UNANALYZABLE) → decode cached per stream bytes → `evaluate()`. Findings carry member and byte offset | BUILT (week 3, Task 6; branch `feat/week3-scan`) |
| `report.py` | `to_text` (one row per profile with its first sink, then not-applicable, then the worst), `to_json` (the full vector), `to_sarif` (one result per profile × finding; ruleId = callable class; the zip member is a child artifact with `region.byteOffset`). Validated offline against the official SARIF 2.1.0 schema in `tests/data/` JSON, SARIF and HTML list at most 1,000 findings per profile, sinks first, and give the exact `finding_count` and "N more findings not shown" | BUILT (week 3, Task 8; branch `feat/week3-scan`) |
| `evidence.py` | Descriptive only, computed after the verdict: `ops_window` (the opcodes from the one that names a callable to the one that invokes it; over 40, the first and last 20 with an "ops skipped" marker) and `resolution_chain` (each fold with its class, source and byte). Detailed for the first 200 findings of a loader, sinks first | BUILT (week 5, branch `feat/week5-intel`) |
| `recommend.py` | `recommendations(vector)` from the cited, version-controlled `data/recommendations.toml`, and the `why` sentences, filled from templates with the verdict's own fields. Never feeds a verdict | BUILT (week 5, branch `feat/week5-intel`) |
| `cli.py` | `loaderlens scan <file> [--json] [--sarif OUT] [--profiles T1,T8] [--budget STEPS]`; exit codes 3 (no profile applies) → 1 (sink or unknown) → 2 (unanalyzable or unreadable) → 0 | BUILT (week 3, Task 8; branch `feat/week3-scan`) |
| `data/` | Cited TOML seed tables. `sinks.toml`: direct sinks, known gadgets (incl. Hide-and-Seek Table VI) and benign model globals, every entry with a pinned-tag `#Lnn` or paper-table source, shipped in the wheel (`tests/test_packaging.py`). `profiles.toml`: the profiles, the per-version weights-only tables (allowlists read at their source lines and pinned against live `_get_allowed_globals()`), torch's name mapping and the pandas remap map | `sinks.toml` BUILT (week 2, Task 4); `profiles.toml` BUILT (week 3, Task 5) |
| `ui/` | Preact source of the single-file HTML report (embedded in the package) and of the live site, which runs the wheel in a Pyodide Web Worker. File strings are rendered as text nodes only. A worker error, an invalid vector or five minutes of silence shows "Scan failed: treat this file as UNANALYZABLE" | BUILT (weeks 4–5) |
| `tests/canaries.py` | Benign canary pickles built opcode by opcode, plus a torch-zip writer | BUILT (week 1) |
| `corpus/` | Rules for the benign corpus. No sample binaries are committed; samples are generated in `tmp_path` | BUILT (rules only) |
| `bench/` | Comparison harness against other scanners, plus an ablation run with loader emulation on and off | PLANNED (week 3, Task 9); only a README placeholder today |

## 4. Analysis pipeline

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Inter, Segoe UI, Arial, sans-serif", "fontSize": "14px", "lineColor": "#5F5E5A", "primaryTextColor": "#2C2C2A"}}}%%
flowchart TB
    file["Model file<br/>untrusted bytes"]:::risk
    unpack["Container unpack<br/>raw member names, size caps"]:::secure
    refuse["Refused: ambiguous, corrupt,<br/>encrypted or oversized"]:::risk
    fan["Loader-profile fan-out<br/>T1, T2, T8, P1, J1, J2, N1 to N3"]:::planned
    test{"Profile's own<br/>container test matches?"}
    na["Listed as not applicable<br/>no verdict for this profile"]:::external
    sched["Per-profile stream schedule<br/>stream count, nested streams, retry passes"]:::planned
    dec["Decode<br/>stop reason, partial ops kept"]:::secure
    vm["VM<br/>CallEffect events with byte offsets"]:::secure
    res["Resolver<br/>callable class first, reachability second"]:::secure
    pv["Verdict per profile<br/>raise point and fallback rules · BUILT wk3"]:::secure
    vec["Verdict vector<br/>plus not-applicable list"]:::planned
    outp["SARIF + per-path report"]:::planned
    file --> unpack
    unpack -->|"container inventory"| fan
    unpack -->|"ContainerError"| refuse
    fan -->|"for each profile"| test
    test -->|"no"| na
    test -->|"yes"| sched
    refuse -->|"UNANALYZABLE for matching profiles"| pv
    sched -->|"stream bytes"| dec
    dec -->|"ops, even when incomplete"| vm
    vm -->|"effects + stop reason"| res
    res -->|"ResolvedCallable"| pv
    pv -->|"retry pass, e.g. P1 stage 2"| sched
    pv -->|"ProfileVerdict"| vec
    na --> vec
    vec --> outp
    classDef client fill:#E6F1FB,stroke:#185FA5,color:#0C447C,stroke-width:1.5px
    classDef secure fill:#EAF3DE,stroke:#3B6D11,color:#27500A,stroke-width:1.5px
    classDef process fill:#FAEEDA,stroke:#854F0B,color:#633806,stroke-width:1.5px
    classDef risk fill:#FCEBEB,stroke:#A32D2D,color:#791F1F,stroke-width:1.5px
    classDef external fill:#F1EFE8,stroke:#5F5E5A,color:#2C2C2A,stroke-width:1.5px
    classDef planned fill:#FFFFFF,stroke:#854F0B,color:#633806,stroke-width:1.5px,stroke-dasharray:5 4
    linkStyle default stroke:#5F5E5A,stroke-width:1.5px
```

**How it flows.**
- **Unpack once, inventory everything.** The container step runs once per file and records every layout it recognises, keyed by raw member name.
- **Each profile picks its own entries.** Container tests disagree between loaders (matrix observation 4). For example, torch checks only the first 4 bytes for `PK\x03\x04` (T1), while numpy also accepts `PK\x05\x06` (N2). So each profile applies its own test to the inventory.
- **Applicability is not a verdict.** A profile whose test does not match is listed as not applicable rather than given a verdict.
- **Refusal is a verdict.** A profile whose test matches but whose entry was refused gets UNANALYZABLE ([ADR 0006](adr/0006-raw-member-names-refuse-ambiguity.md)).
- **Decode and VM results are cached.** They are keyed by stream bytes, so several profiles over the same `data.pkl` decode it once. Profiles differ in where the loader would raise and in which passes run.

**Profiles in scope** (fields defined in section 6):

| Profile key | Matrix row | Container test | Stream schedule | Unpickler flavour | `find_class` restriction | Exception / fallback | Status |
|---|---|---|---|---|---|---|---|
| `T1@2.15.0[weights_only=True]` (default) | T1 | first 4 bytes `PK\x03\x04` | one `<prefix>/data.pkl` | torch weights-only VM | allowlist; modules `sys/os/posix/nt` raise; STACK_GLOBAL, INST and OBJ raise "Unsupported operand" | `UnpicklingError` re-raised, no retry. `constants.pkl` → `RuntimeError` | BUILT (wk3) |
| `T2@2.15.0[weights_only=False]` | T2 | same as T1 | same | C `_pickle` via `UnpicklerWrapper` | none for security (Storage-name remap only) | errors propagate. `constants.pkl` → `torch.jit.load` | BUILT (wk3) |
| `T8@2.5.1[default]` | T8 | same as T1 | same | C `_pickle` (default `weights_only=False`) | none | as T2; no `.safetensors` branch | BUILT (wk3) |
| `T8@2.5.1[weights_only=True]` (PLAN calls it `T1@2.5.1`) | T8 | same as T1 | same | torch weights-only VM (same 34 opcodes and blocklist as 2.15.0); default allowlist 122 globals vs 2.15.0's 144 (+23 / −1, LOADER_MATRIX T8) | T1-style, but NEWOBJ/BUILD only for `add_safe_globals` types, no SETITEM target check, name mapping only after PROTO 2 | TorchScript → `torch.jit.load` even with `weights_only=True` | BUILT (wk3) |
| `P1@3.1.2` | P1 | raw stream (compression by extension: wk7) | one stream, **two passes** | pass 1: C `_pickle`; pass 2: pure-Python `pickle._Unpickler` subclass | pass 2 remaps `(module, name)` via `_class_locations_map` | pass 1 raising `AttributeError`, `ImportError`, `ModuleNotFoundError`, `TypeError` or `ValueError` → `seek(0)` and re-run the whole stream as pass 2 | BUILT (wk3); compression PLANNED (wk7) |
| `T3`/`T4`/`T5` legacy | T3, T4, T5 | tar first, then not-zip raw | up to 5 sequential streams; the first is fully unpickled before the magic check | T3/T4 C `_pickle`; T5 weights-only VM | as T2 / T1 | `TarError` → fall through to raw (T3). T5 tar → `RuntimeError` | PLANNED (wk5) |
| `N1`–`N3` | N1, N2, N3 | npy magic / zip (`PK\x03\x04` or `PK\x05\x06`) / anything else | one stream per object-dtype array; npz is lazy per key | C `_pickle` | none; default `allow_pickle=False` refuses before unpickling | N3 wraps any `Exception` after earlier opcodes have run | PLANNED (wk6) |
| `J1`/`J2` | J1, J2 | raw / compressor chosen by magic prefix | outer stream plus **nested inner streams** mid-BUILD, sharing the outer `find_class` | pure-Python `pickle._Unpickler` (`NumpyUnpickler`) | none | `UnicodeDecodeError` → `ValueError` | PLANNED (wk6) |

**Fail-closed verdict rules** ([ADR 0001](adr/0001-verdict-vector-fail-closed.md), amended 2026-12-21). Each pass yields an `effect` and an `outcome`; severity is derived from the pair, never stored. Only effects before the loader's raise point or the analyzer's stop count.

| Fact in a pass | Sets |
|---|---|
| A `direct_sink` or `known_gadget` effect runs | `effect = SINK` |
| An `unknown` effect runs, and no sink | `effect = UNKNOWN_CALLABLE` |
| Only allowlisted effects run | `effect = SAFE_ONLY` |
| No callable runs | `effect = NONE` |
| Decode reaches `STOP`, the VM models every op and the modelled loader does not raise | `outcome = COMPLETES` |
| The modelled loader raises after at least one effect ran (P1 pass 1, N3, T3 first stream) | `outcome = RAISES_AFTER_EFFECTS` |
| The modelled loader raises before any non-allowlisted effect runs (T1 unsupported opcode or blocked global, T1@2.15.0 TorchScript `RuntimeError`, N1 `allow_pickle=False`, T5 legacy tar) | `outcome = BLOCKED_BY_LOADER` |
| `ContainerError`; any `StopReason` other than `STOP` (`TRUNCATED`, `MALFORMED`, `OP_BUDGET`, `BUDGET`, `UNSUPPORTED_PROTOCOL`, `BUFFER_OPCODE`, `INVALID_OPCODE`); an opcode the VM does not model; a TorchScript zip dispatched to `torch.jit.load` (T2, and T8 in every mode, observed) | `outcome = UNANALYZABLE` |

**Severity** (`verdict.severity()`, BUILT; `tests/test_verdict.py` covers all 16 pairs):

| effect \ outcome | COMPLETES | RAISES_AFTER_EFFECTS | BLOCKED_BY_LOADER | UNANALYZABLE |
|---|---|---|---|---|
| `SINK` | CRITICAL | CRITICAL | CRITICAL | CRITICAL |
| `UNKNOWN_CALLABLE` | HIGH | HIGH | HIGH | HIGH |
| `SAFE_ONLY` | CLEAN | LOW | LOW | MEDIUM |
| `NONE` | CLEAN | LOW | LOW | MEDIUM |

A sink that runs and then raises is still `CRITICAL`: an exception-directed payload is the case the second axis exists for. `UNANALYZABLE` never summarises as `CLEAN`. A profile with several passes (P1) takes the most severe effect over its passes and the outcome of its last pass; when the stage-1 namespace is unknown, it also covers both branches (stage 1 succeeds; stage 1 raises and pass 2 runs). `VerdictVector.worst()` is the highest severity over the profiles, or `None` when no profile applied.

Ops decoded before a stop still reach the VM. `decode()` keeps the ops it parsed whatever the `StopReason` (BUILT), so a sink invoked before a truncation yields `(SINK, UNANALYZABLE)`, which is `CRITICAL`.

Protocol > 5 and the buffer opcodes stay UNANALYZABLE until an oracle test shows the profile's real loader rejects them. They are reclassified as a modelled raise only after that.

## 5. Sequence diagrams

### (a) One torch zip, two verdicts: T1 blocks, T2 executes

The file is the BUILT STACK_GLOBAL canary from `tests/canaries.py` (`canary_reduce(..., via="STACK_GLOBAL")`), written into `archive/data.pkl` by `torch_zip()`. Here *o0* is the offset of the first `SHORT_BINUNICODE` (byte 2), *o1* the offset of `STACK_GLOBAL` (byte 18) and *o2* the offset of `REDUCE` (byte 41).

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Inter, Segoe UI, Arial, sans-serif", "fontSize": "14px", "lineColor": "#5F5E5A", "primaryTextColor": "#2C2C2A"}}}%%
sequenceDiagram
    autonumber
    actor U as Developer or CI
    participant S as scan, PLANNED wk3
    participant C as containers.py, BUILT
    participant D as decoder.py, BUILT
    participant V as vm.py, BUILT
    participant P as T1 and T2 profiles, BUILT wk3
    participant R as resolver.py, BUILT
    U->>S: scan model.pt
    S->>C: open_torch_zip(path)
    C-->>S: archive/data.pkl bytes, is_torchscript False
    S->>D: decode(data.pkl bytes)
    D-->>S: PROTO, SHORT_BINUNICODE at o0, SHORT_BINUNICODE, STACK_GLOBAL at o1, ..., REDUCE at o2, STOP, stop reason STOP
    S->>V: run(ops)
    V-->>S: CallEffect builtins.open via REDUCE at o2, global at o1
    rect rgb(234, 243, 222)
    S->>P: evaluate T1, torch 2.15.0, weights_only=True
    P-->>S: raise at o0, SHORT_BINUNICODE (operand 140) is unsupported by the weights-only VM (matrix T1)
    Note over S,P: the global at o1 and the effect at o2 both lie after the raise point o0, so neither runs
    S->>S: T1 = effect NONE, outcome BLOCKED_BY_LOADER: LOW
    end
    rect rgb(252, 235, 235)
    S->>P: evaluate T2, torch 2.15.0, weights_only=False
    P-->>S: no raise point, C _pickle, no security find_class (matrix T2)
    S->>R: classify builtins.open
    R-->>S: direct_sink
    S->>S: T2 = effect SINK, outcome COMPLETES: CRITICAL
    end
    S-->>U: VerdictVector: T1 NONE/BLOCKED_BY_LOADER, T2 SINK/COMPLETES
```

### (b) pandas P1: pass 1 fails after effects, pass 2 re-runs the stream

Here *A* is a callable invoked at *o1*, and *G* is a global at *o2* that the stage-1 (stdlib) namespace cannot resolve but `_class_locations_map` can remap. The real remap entries live in pandas `compat/pickle_compat.py#L36` (matrix P1). No specific entry is asserted here.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Inter, Segoe UI, Arial, sans-serif", "fontSize": "14px", "lineColor": "#5F5E5A", "primaryTextColor": "#2C2C2A"}}}%%
sequenceDiagram
    autonumber
    actor U as Developer or CI
    participant S as scan, PLANNED wk3
    participant D as decoder.py and vm.py
    participant P1 as P1 profile, pandas 3.1.2, BUILT wk3
    participant R as resolver.py, BUILT
    U->>S: scan frame.pkl
    S->>D: decode and run the raw stream
    D-->>S: effect E1 calls A at o1, GLOBAL G at o2, later effects
    rect rgb(250, 238, 218)
    Note over S,P1: Pass 1, stdlib pickle.load, C _pickle (matrix P1 stage 1)
    S->>P1: does G resolve in the stage-1 namespace?
    P1-->>S: no, so find_class raises at o2, a retry type such as ImportError
    S->>R: classify A
    R-->>S: unknown
    S->>S: pass 1 = effect UNKNOWN_CALLABLE, outcome RAISES_AFTER_EFFECTS, E1 already ran
    end
    rect rgb(230, 241, 251)
    Note over S,P1: Pass 2, seek(0), pickle_compat.Unpickler, pure-Python _Unpickler (matrix P1 retry)
    S->>P1: remap G through _class_locations_map
    P1-->>S: G becomes G2 and the whole stream re-runs from offset 0
    S->>R: classify A again, then G2 and the later effects
    R-->>S: one class per callable
    S->>S: pass 2 = effect and outcome by the same rules, e.g. SINK, COMPLETES
    end
    S->>S: P1 = most severe effect of both passes, outcome of pass 2
    S-->>U: P1 ProfileVerdict, both passes kept in notes
```

If LoaderLens cannot tell whether *G* resolves in stage 1, both branches are evaluated and the one with the higher severity is reported. Whether a name resolves depends on what is installed where the file is loaded. The pinned snapshot (section 6, [ADR 0004](adr/0004-classify-callable-first-never-import.md)) narrows this case but does not remove it.

## 6. Core data model

Type names follow the code (Step 2 naming decision, 2026-12-21): `Op`, `DecodeResult`, `StopReason`, `PickleStream` and `TorchZip` keep their `src/` names. Two planned names are chosen to avoid ambiguity: `CallEffect` (not `Call`, which reads as "a call site" or "the act of calling") and `ResolvedCallable` (not `Finding`, which suggests a verdict rather than a classified callable).

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Inter, Segoe UI, Arial, sans-serif", "fontSize": "14px", "lineColor": "#5F5E5A", "primaryTextColor": "#2C2C2A"}}}%%
classDiagram
    direction LR
    class Op {
        +str name
        +object arg
        +int pos
        +bytes raw
    }
    class DecodeResult {
        +tuple~Op~ ops
        +StopReason stop_reason
        +Optional~str~ error
        +bool complete
    }
    class StopReason {
        <<enumeration>>
        STOP
        TRUNCATED
        MALFORMED
        OP_BUDGET
        BUDGET
        UNSUPPORTED_PROTOCOL
        BUFFER_OPCODE
        INVALID_OPCODE
    }
    class PickleStream {
        +str source
        +Optional~str~ member
        +bytes data
    }
    class TorchZip {
        +PickleStream stream
        +bool is_torchscript
        +tuple~str~ records
    }
    class LoaderProfile {
        +str key
        +str row
        +str version
        +str mode
        +str container
        +str machine
        +tuple~str~ passes
        +tuple~str~ retry_on
        +dict remap
        +str torchscript
        +str persistent_load
        +WeightsOnly weights_only
        +dict sources
    }
    class CallEffect {
        +str module
        +str name
        +str via
        +int pos
        +int global_pos
        +int stream
        +int pass_no
        +tuple const_args
    }
    class ResolvedCallable {
        +CallEffect effect
        +str module
        +str name
        +CallableClass cls
        +str source
        +tuple~str~ reach_path PLANNED
    }
    class CallableClass {
        <<enumeration>>
        DIRECT_SINK
        KNOWN_GADGET
        ALLOWLISTED
        UNKNOWN
    }
    class PassResult {
        +int pass_no
        +tuple~ResolvedCallable~ findings
        +Optional~int~ raise_pos
        +StopReason stop_reason
        +Effect effect
        +Outcome outcome
    }
    class ProfileVerdict {
        +str key
        +str row
        +str version
        +str mode
        +Effect effect
        +Outcome outcome
        +tuple~str~ notes
        +Severity severity
    }
    class VerdictVector {
        +str path
        +tuple~ProfileVerdict~ verdicts
        +tuple~str~ not_applicable
        +worst() Optional~Severity~
    }
    class Effect {
        <<enumeration>>
        SINK
        UNKNOWN_CALLABLE
        SAFE_ONLY
        NONE
    }
    class Outcome {
        <<enumeration>>
        COMPLETES
        RAISES_AFTER_EFFECTS
        BLOCKED_BY_LOADER
        UNANALYZABLE
    }
    class Severity {
        <<enumeration>>
        CLEAN
        LOW
        MEDIUM
        HIGH
        CRITICAL
    }
    DecodeResult "1" *-- "*" Op : ops
    DecodeResult --> StopReason
    TorchZip *-- PickleStream : stream
    LoaderProfile ..> PickleStream : selects
    PickleStream ..> DecodeResult : decoded into
    DecodeResult ..> CallEffect : VM emits
    ResolvedCallable *-- CallEffect : effect
    ResolvedCallable --> CallableClass
    PassResult "1" *-- "*" ResolvedCallable : findings
    ProfileVerdict "1" *-- "1..*" PassResult : passes
    ProfileVerdict ..> LoaderProfile : evaluated under
    ProfileVerdict --> Effect
    ProfileVerdict --> Outcome
    ProfileVerdict ..> Severity : derives
    VerdictVector "1" *-- "*" ProfileVerdict : verdicts
```

Typed signatures. The BUILT ones are copied from `src/`; the rest are design targets.

```python
# ---- BUILT: src/loaderlens/decoder.py ----
class StopReason(StrEnum):  # every member except STOP maps to Outcome.UNANALYZABLE
    STOP = "STOP"
    TRUNCATED = "TRUNCATED"
    MALFORMED = "MALFORMED"
    OP_BUDGET = "OP_BUDGET"
    BUDGET = "BUDGET"  # the scan's work budget ran out, in decode() or the VM
    UNSUPPORTED_PROTOCOL = "UNSUPPORTED_PROTOCOL"  # PROTO > 5
    BUFFER_OPCODE = "BUFFER_OPCODE"  # NEXT_BUFFER / READONLY_BUFFER
    INVALID_OPCODE = "INVALID_OPCODE"
    LIMIT_EXCEEDED = "LIMIT_EXCEEDED"  # set by vm.py only (a Limits cap)
    UNMODELLED_OPCODE = "UNMODELLED_OPCODE"  # set by vm.py only


@dataclass(frozen=True)
class Op:
    name: str
    arg: object  # GLOBAL/INST: (module, name) tuple, raw-parsed (ADR 0003); memo ops: int
    pos: int  # byte offset of the opcode
    raw: bytes  # the operand bytes exactly as read


@dataclass(frozen=True)
class DecodeResult:
    ops: tuple[Op, ...]  # kept whatever the stop reason
    stop_reason: StopReason
    error: str | None
    size: int  # len(data): C _pickle reads a FRAME's bytes up front

    @property
    def complete(self) -> bool: ...  # stop_reason is STOP


def decode(data: bytes, *, max_ops: int = 1_000_000) -> DecodeResult: ...


# ---- BUILT: src/loaderlens/containers.py ----
class NotTorchZip(Exception): ...  # profile not applicable (first 4 bytes != PK\x03\x04)


class ContainerError(Exception): ...  # corrupt, rejected by torch, or ambiguous -> UNANALYZABLE


@dataclass(frozen=True)
class PickleStream:
    source: str  # path of the scanned file
    member: str | None  # stored name (ZipInfo.orig_filename); None for a raw stream (ADR 0006)
    data: bytes


@dataclass(frozen=True)
class TorchZip:
    stream: PickleStream
    is_torchscript: bool  # exactly <prefix>/constants.pkl, case-sensitive (observed)
    records: tuple[str, ...]


def open_torch_zip(path: Path, *, max_member_bytes: int = MAX_MEMBER_BYTES) -> TorchZip: ...


# ---- BUILT: src/loaderlens/verdict.py (ADR 0001, amended 2026-12-21) ----
class Effect(StrEnum):
    SINK = ...
    UNKNOWN_CALLABLE = ...
    SAFE_ONLY = ...
    NONE = ...


class Outcome(StrEnum):
    COMPLETES = ...
    RAISES_AFTER_EFFECTS = ...
    BLOCKED_BY_LOADER = ...
    UNANALYZABLE = ...


class Severity(IntEnum):
    CLEAN = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


def severity(effect: Effect, outcome: Outcome) -> Severity: ...  # table in section 4


@dataclass(frozen=True)
class ProfileVerdict:
    key: str  # e.g. "T1@2.15.0[weights_only=True]"
    row: str  # LOADER_MATRIX row id
    version: str
    mode: str
    effect: Effect
    outcome: Outcome
    notes: tuple[str, ...] = ()
    # PLANNED wk3 (PLAN Task 6): findings: tuple[ResolvedCallable, ...]; passes: tuple[PassResult, ...]

    @property
    def severity(self) -> Severity: ...


@dataclass(frozen=True)
class VerdictVector:
    path: str
    verdicts: tuple[ProfileVerdict, ...]
    not_applicable: tuple[str, ...]  # profile keys whose container test did not match

    def worst(self) -> Severity | None: ...  # secondary summary; None when no profile applied


class CallableClass(StrEnum):  # BUILT: src/loaderlens/resolver.py (ADR 0004; PLAN Task 4)
    DIRECT_SINK = "direct_sink"
    KNOWN_GADGET = "known_gadget"
    ALLOWLISTED = "allowlisted"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class WeightsOnly:  # BUILT: src/loaderlens/weights_only.py; one per torch version
    opcodes: frozenset[str]  # the 34 the weights-only Unpickler handles; any other raises
    blocked_modules: frozenset[str]  # sys, os, posix, nt (checked after the name mapping)
    allowed: frozenset[str]  # _get_allowed_globals() keys: 144 (2.15.0), 122 (2.5.1)
    name_mapping: Literal["always", "proto2"]
    newobj_allowlist: bool  # 2.15.0: NEWOBJ of any allowed class; 2.5.1: Parameter only
    build_allowlist: bool
    setitem_check: bool  # 2.15.0 only
    persid_rejects: Literal["not_tuple_or_int", "int"]
    # plus the message knobs (builtins_shown, persid_typename_shown, ...) and sources


@dataclass(frozen=True)
class LoaderProfile:  # BUILT: src/loaderlens/profiles.py (PLAN Task 5); one per row x version x mode
    key: str  # "T1@2.15.0[weights_only=True]"
    row: str
    version: str
    mode: str  # "weights_only=True", "default", ...
    container: Literal["torch_zip", "raw"]  # more with weeks 5-7
    machine: Literal["weights_only", "pickle"]
    persistent_load: Literal["torch_storage", "none"]
    sources: dict[str, str]  # field -> citation (URL at a tag #L, or paper table)
    torchscript: Literal["raise", "jit_load"] | None = None
    passes: tuple[str, ...] = ()  # VM flavours in order: P1 ("c_pickle", "py_unpickler")
    retry_on: tuple[str, ...] = ()  # P1: AttributeError, ImportError, ModuleNotFoundError, ...
    remap: dict[tuple[str, str], tuple[str, str]] | None = None  # P1 pass 2: _class_locations_map
    weights_only: WeightsOnly | None = None


@dataclass(frozen=True)
class CallEffect:  # BUILT: src/loaderlens/vm.py (PLAN Task 3)
    module: str  # as named in the stream, never imported; or "<dynamic>",
    # "ext:<code>", "persistent_load", "<result of #n>"
    name: str
    via: Literal[
        "REDUCE",
        "NEWOBJ",
        "NEWOBJ_EX",
        "BUILD",
        "INST",
        "OBJ",
        "EXT",
        "PERSID",
        "BINPERSID",
        "APPEND",
        "APPENDS",
        "SETITEM",
        "SETITEMS",
        "ADDITEMS",
        "HASH",
        "EQ",
        "PROTOCOL",
    ]  # HASH/EQ: an object as a dict key or set item;
    # PROTOCOL: py runs its __iter__/__len__/keys/__bool__/items (*args, BUILD state)
    pos: int  # offset of the invoking opcode
    global_pos: int | None  # offset of the GLOBAL/STACK_GLOBAL/EXT that produced the callee
    stream: int  # index in the profile's stream schedule
    pass_no: int  # 1, or 2 for a retry pass (P1)
    # REDUCE and INST/OBJ with args: the positional args when each is a str/int/bytes
    # constant (bool excluded) or an object reference (GlobalRef, CallResult); else None.
    # The resolver folds getattr(M, "x") / __import__("m") chains with it.
    const_args: tuple[object, ...] | None = None


@dataclass(frozen=True)
class ResolvedCallable:  # BUILT: src/loaderlens/resolver.py (PLAN Task 4)
    effect: CallEffect
    module: str  # after alias normalisation (posix/nt -> os); for a folded call, the callee
    name: str  # the constant getattr/__import__ chain reaches. Profile remap: PLANNED Task 5
    cls: CallableClass
    source: str | None  # citation of the seed entry; None for UNKNOWN
    # PLANNED wk8 (PLAN Task 14): reach_path: tuple[str, ...], secondary, only for UNKNOWN


@dataclass(frozen=True)
class PassResult:  # PLAN Tasks 6 and 7
    pass_no: int
    findings: tuple[ResolvedCallable, ...]  # only effects before raise_pos / the stop
    raise_pos: int | None  # where the modelled loader raises
    raise_type: str | None  # e.g. "UnpicklingError", "ImportError"
    stop_reason: StopReason  # STOP, or where the analyzer had to stop
    effect: Effect
    outcome: Outcome
```

| Type | Module | Status |
|---|---|---|
| `Op`, `DecodeResult`, `StopReason`, `decode` | `decoder.py` | BUILT (week 1; `raw`, `stop_reason`, `size` week 2). `LIMIT_EXCEEDED` and `UNMODELLED_OPCODE` are set only by the VM |
| `PickleStream`, `TorchZip`, `NotTorchZip`, `ContainerError` | `containers.py` | BUILT. A `chain` field for nested containers is PLANNED (week 9) |
| `Effect`, `Outcome`, `Severity`, `severity`, `ProfileVerdict`, `VerdictVector` | `verdict.py` | BUILT (week 2) |
| `CallEffect`, `VMResult(effects, stop, stop_pos, globals, error)`, `Limits`, `run_streams` | `vm.py` | BUILT (week 2, Task 3) |
| `CallableClass`, `ResolvedCallable`, `normalize`, `classify_name`, `resolve`, `classify`, `load_seed_entries` | `resolver.py` | BUILT (week 2, Task 4); `reach_path` PLANNED (Task 14) |
| `LoaderProfile`, `WeightsOnly` | `profiles.py`, `weights_only.py` | BUILT (week 3, Task 5) |
| `PassResult` | `scan.py` | PLANNED (Tasks 6, 7) |

## 7. Trust boundaries & the tool's own threat model

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Inter, Segoe UI, Arial, sans-serif", "fontSize": "14px", "lineColor": "#5F5E5A", "primaryTextColor": "#2C2C2A"}}}%%
flowchart LR
    subgraph untrusted["Untrusted: attacker-controlled"]
        mf["Model file bytes<br/>zip, tar, compressed, raw"]:::risk
    end
    subgraph proc["LoaderLens process"]
        cont["containers<br/>size cap, stored names, refuse ambiguity · BUILT"]:::secure
        dec["decoder<br/>op budget, stop reasons · BUILT"]:::secure
        vmn["vm<br/>stack, memo and nesting caps · BUILT"]:::secure
        res["resolver<br/>names stay strings, never imported · BUILT"]:::secure
        ver["verdict<br/>effect x outcome, fail-closed · BUILT"]:::secure
        nonet["No network access<br/>package and default tests"]:::secure
    end
    subgraph static["Trusted static data, versioned in the repo"]
        seeds[("Sinks and allowlists<br/>cited TOML · BUILT")]:::secure
        snap[("Wheel snapshot index<br/>AST-derived JSON, never imported")]:::planned
    end
    subgraph iso["Isolated: test time only"]
        orc["Oracle venvs<br/>real loaders on test-built canaries in tmp_path"]:::external
        bn["Benchmark venv<br/>other scanners as subprocesses"]:::external
    end
    llm["Optional explainer<br/>outside the detection path"]:::planned
    mf -->|"bytes"| cont
    cont -->|"member bytes"| dec
    dec -->|"ops"| vmn
    vmn -->|"module and name strings"| res
    res -->|"lookup"| seeds
    res -->|"AST read"| snap
    res -->|"classes"| ver
    ver -.->|"finished verdict only"| llm
    orc -.->|"agreement checked in tests, never feeds a verdict"| ver
    bn -.->|"comparison table only"| ver
    classDef client fill:#E6F1FB,stroke:#185FA5,color:#0C447C,stroke-width:1.5px
    classDef secure fill:#EAF3DE,stroke:#3B6D11,color:#27500A,stroke-width:1.5px
    classDef process fill:#FAEEDA,stroke:#854F0B,color:#633806,stroke-width:1.5px
    classDef risk fill:#FCEBEB,stroke:#A32D2D,color:#791F1F,stroke-width:1.5px
    classDef external fill:#F1EFE8,stroke:#5F5E5A,color:#2C2C2A,stroke-width:1.5px
    classDef planned fill:#FFFFFF,stroke:#854F0B,color:#633806,stroke-width:1.5px,stroke-dasharray:5 4
    style untrusted fill:#FDF5F5,stroke:#E24B4A,stroke-dasharray:4 3
    style proc fill:#F4F8FD,stroke:#85B7EB,stroke-dasharray:4 3
    style static fill:#F5F9EF,stroke:#97C459,stroke-dasharray:4 3
    style iso fill:#F7F6F2,stroke:#B4B2A9,stroke-dasharray:4 3
    linkStyle default stroke:#5F5E5A,stroke-width:1.5px
```

**The model file is the only untrusted input.** The LoaderLens process reads its bytes and executes nothing from it. Everything the file influences is handled as data: bytes, opcode arguments, and module and name strings. Nothing from the file is executed, imported or opened as a path.

**Two places run real code, both test-time only.** Oracle venvs run real loaders, and the benchmark venv runs other scanners. Both work only on files generated by the test or harness, never on user input.

| Threat | Mitigation | Where enforced | Test that proves it |
|---|---|---|---|
| Zip decompression bomb | Declared `file_size` checked against `MAX_MEMBER_BYTES` (512 MiB) before `z.read` | `containers.open_torch_zip` | `test_oversized_data_pkl_is_refused` |
| Corrupt, encrypted or unsupported-codec member crashes the scan | `BadZipFile`, `zlib.error`, `RuntimeError`, `NotImplementedError`, `EOFError`, `OSError` wrapped as `ContainerError` → UNANALYZABLE | `containers._ZIP_ERRORS`; mapping in `verdict` | `test_corrupt_member_raises_container_error`; mapping TODO week 3 |
| Ambiguous archive makes us scan a record the loader would not pick | More than one `<prefix>/data.pkl` (case-insensitive) → refuse; torch's own pick moves with the layout (observed) | `containers._torch_layout` | `test_case_variant_data_pkl_is_ambiguous`, `test_open_torch_zip_matches_observed_torch` |
| Member-name normalisation differs by OS (`\` → `/` only on Windows; NUL truncation everywhere) | Match on stored `ZipInfo.orig_filename` and read by `ZipInfo` ([ADR 0006](adr/0006-raw-member-names-refuse-ambiguity.md)) | `containers` | `test_backslash_names_same_on_windows_and_linux` (simulates both OSes) |
| Op-count exhaustion | `max_ops` budget (default 1,000,000) → `StopReason.OP_BUDGET` | `decoder.decode` | `test_decode_respects_max_ops`, `test_op_budget_stop_reason` |
| A small file with hundreds of thousands of findings, or very long names, fills the disk or memory with its report | At most 1,000 findings per profile, sinks first, 500,000 characters of names and 1,000,000 of opcode detail, as escaped; verdicts, exit code and counts come from the full list | `report._listed` | `test_reports_of_a_file_with_200_000_lookups_are_small_with_true_counts`, `test_reports_stay_small_when_every_name_is_long`, `test_reports_stay_small_whatever_the_escapes` |
| Quadratic, cubic or exponential work from a small file (deep getattr chains, shared nested tuples, one wide tuple used by many calls) | Linear algorithms where the loader allows it (only the two ends of a long name are looked up; names are cut to 1,000 characters), and the work budget for the rest → `BUDGET`, never clean | `budget`; `resolver`; `vm`; `profiles` | `tests/test_budget.py` |
| Small compressed tar that claims gigabytes in its first header | One 512-byte header, from the first 256 KiB of the file; torch itself opens only uncompressed tars (matrix T4) | `scan._is_tar` | `test_a_compressed_tar_is_recognised_without_reading_what_it_claims`, `test_a_file_of_empty_compressed_streams_is_not_walked` |
| The scan itself crashes (memory, a bug) | Exit 2 with "treat as UNANALYZABLE", not a traceback with exit 1 | `cli.main` | `test_a_scan_that_crashes_exits_2` |
| Truncated, malformed or empty stream | `StopReason` `TRUNCATED` / `MALFORMED` / `INVALID_OPCODE`, ops kept → `UNANALYZABLE` (a sink that ran first still makes it `CRITICAL`) | `decoder.decode`; mapping in `scan` | `test_stop_reasons`, `test_decode_truncated_is_incomplete`, `test_decode_empty_is_incomplete`; mapping TODO week 3 |
| Huge single argument (e.g. BINBYTES8) exhausting memory | Zip: the member cap bounds it. Raw files: an input-size cap | `containers`; `scan` | Zip: `test_oversized_data_pkl_is_refused`; raw: `test_raw_file_over_the_cap_is_unanalyzable` (`scan.MAX_RAW_BYTES`, 512 MiB; at most cap + 1 bytes are read) |
| Deep nesting: stack/memo growth, containers inside containers | VM stack, memo and nesting caps → `LIMIT_EXCEEDED`; container depth cap | `vm`; `containers` | VM: `test_caps_stop_with_limit_exceeded`; containers: TODO week 9 |
| Protocol > 5 or `NEXT_BUFFER`/`READONLY_BUFFER` read as complete | Stop reasons `UNSUPPORTED_PROTOCOL` / `BUFFER_OPCODE`; never `complete` | `decoder.decode` | `test_stop_reasons` |
| Parser differential: decoder vs C `_pickle` vs `pickle._Unpickler` on GLOBAL/INST arguments and memo indices | Raw-byte operand parsing ([ADR 0003](adr/0003-raw-byte-argument-parsing.md)); differential oracle against both unpicklers, with their known disagreements listed in `C_DIFFERS` | `decoder` | `test_find_class_arguments_match`, `test_memo_indices_predict_real_lookup` (oracle) |
| Parser differential: torch C++ zip reader vs `zipfile` (prefix, case, stored names, data before the first record, a central directory that is not where the end record says) | Follow the rules observed against real torch 2.15.0 and 2.5.1; refuse where torch's pick is not reproducible | `containers._torch_layout` + oracle | `test_real_torch_load_behaviour`, `test_open_torch_zip_agrees_with_real_torch`, `test_real_torch_save_layout_is_found` (oracle, in `.venv-oracle-215` and `.venv-oracle-251`) |
| Resolver imports a module named in the pickle | Names stay strings; classification by seed table and AST of a pinned snapshot; no `importlib` in `resolver` ([ADR 0004](adr/0004-classify-callable-first-never-import.md)) | `resolver` | `test_classifying_names_imports_prints_and_opens_nothing` |
| Detection code calls a real loader | Hard rule in CLAUDE.md; review | `src/` | `test_no_source_file_imports_evaluates_or_loads` |
| Oracle payload escapes `tmp_path` or reaches the network | Benign canaries only, built in-test, marker in `tmp_path`; `oracle` marker deselected by `addopts`; separate venvs ([ADR 0005](adr/0005-real-loaders-oracle-only.md)) | `tests/`, `pyproject.toml` | `test_canary_fires_under_stdlib_pickle` (marker appears in `tmp_path`) |
| Network use by the tool | No network code; runtime `dependencies = []` | `pyproject.toml`, `src/` | `test_no_source_file_imports_evaluates_or_loads` (bans `socket` and `subprocess`); TODO week 10 (socket-blocking fixture) |
| LLM output changes a verdict | No LLM dependency; any explainer reads a finished `VerdictVector` only ([ADR 0002](adr/0002-llm-out-of-detection-path.md)) | architecture | TODO when an explainer is scheduled |

## 8. Extension points

**Add a loader profile.** Every step names its matrix row.

1. The behaviour has a row in [LOADER_MATRIX.md](LOADER_MATRIX.md) Part A with a `file#Lnn` citation at a pinned tag. A PARTIAL row (H5, S1) may only ship if each unread hop maps to UNANALYZABLE.
2. Declare one `LoaderProfile` per (row × version × mode) in `profiles.py`, filling in:
   - container test, stream schedule and unpickler flavour;
   - the `find_class` rule (allowlist, blocked modules, unsupported opcodes, remap);
   - the fallback rule (retry exception types, retry unpickler, TorchScript dispatch).

   Each field carries a `# matrix: <row>` comment. Version differences are data, not branches (e.g. T8 vs T1).
3. If the container is new, add a function to `containers.py` that keeps raw member names and refuses ambiguity ([ADR 0006](adr/0006-raw-member-names-refuse-ambiguity.md)).
4. Add a benign canary layout to `tests/canaries.py`. Its only effect is a marker in `tmp_path`.
5. Add a default test asserting the expected `ProfileVerdict` for that canary, and one `@pytest.mark.oracle` test that runs the real loader from the matching oracle venv ([ADR 0005](adr/0005-real-loaders-oracle-only.md)).
6. Add the canary's expected vector entry to the benchmark (`bench/`), and the row → profile → tests line to `docs/COVERAGE.md` (PLANNED, week 10).

**Add a sink or gadget entry.**

1. Add `{module, name, class, source}` to `src/loaderlens/data/sinks.toml` (PLANNED, week 2). `source` is required and checked by `test_every_seed_entry_has_source` (PLAN Task 4).
2. A `known_gadget` cites a document showing it reaches a sink (e.g. the Hide-and-Seek paper's Table VI, per PLAN Task 4). A `direct_sink` cites the library source at a tag.
3. If the platform exposes the callable under an alias, add the alias to `normalize()` (e.g. `posix`/`nt` → `os`, `__builtin__` → `builtins`).
4. Verify by reading the source at a tag. Never import the module to check that the name exists ([ADR 0004](adr/0004-classify-callable-first-never-import.md)).
5. Add a `classify` test for the entry and each alias.

## 9. Benchmark & oracle architecture

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Inter, Segoe UI, Arial, sans-serif", "fontSize": "14px", "lineColor": "#5F5E5A", "primaryTextColor": "#2C2C2A"}}}%%
flowchart LR
    gen["tests/canaries.py<br/>benign builders · BUILT wk1"]:::secure
    corpus[("Generated corpus<br/>temp dir, never committed")]:::process
    exp["Expected vector<br/>per sample"]:::planned
    subgraph runners["bench/run_bench.py · PLANNED wk3"]
        llon["LoaderLens<br/>loader emulation on"]:::planned
        lloff["LoaderLens ablation<br/>loader emulation off"]:::planned
        ps["PickleScan<br/>subprocess"]:::external
        ma["modelaudit-picklescan<br/>subprocess"]:::external
        later["ModelScan, fickling<br/>later, not scheduled"]:::planned
    end
    table["Comparison table<br/>format_table"]:::planned
    gen --> corpus
    gen --> exp
    corpus --> llon & lloff & ps & ma
    corpus -.-> later
    llon & lloff & ps & ma --> table
    exp --> table
    classDef client fill:#E6F1FB,stroke:#185FA5,color:#0C447C,stroke-width:1.5px
    classDef secure fill:#EAF3DE,stroke:#3B6D11,color:#27500A,stroke-width:1.5px
    classDef process fill:#FAEEDA,stroke:#854F0B,color:#633806,stroke-width:1.5px
    classDef risk fill:#FCEBEB,stroke:#A32D2D,color:#791F1F,stroke-width:1.5px
    classDef external fill:#F1EFE8,stroke:#5F5E5A,color:#2C2C2A,stroke-width:1.5px
    classDef planned fill:#FFFFFF,stroke:#854F0B,color:#633806,stroke-width:1.5px,stroke-dasharray:5 4
    style runners fill:#F4F8FD,stroke:#85B7EB,stroke-dasharray:4 3
    linkStyle default stroke:#5F5E5A,stroke-width:1.5px
```

**Benchmark** (BUILT: `bench/run_bench.py`, results in [bench/RESULTS.md](../bench/RESULTS.md)).
- **Corpus:** generated by `bench/corpus.py` into a temporary directory, never committed (`corpus/README.md`). `bench/truth.py` decides malicious or benign by loading each sample with the real loader.
- **Runs:** every tool is a local subprocess. PickleScan, ModelScan, modelaudit-picklescan and fickling live in a separate `bench/.venv` (versions in [bench/VERSIONS.md](../bench/VERSIONS.md)).
- **Output:** `bench/RESULTS.md` and `bench/results.json`. `tests/test_published_numbers.py` checks every place that quotes them.
- **Ablation:** a second LoaderLens run (`--ablation`) with loader emulation turned off: one generic unrestricted profile with no fallback passes and no per-loader raise points. The difference between the two runs measures what loader faithfulness adds.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Inter, Segoe UI, Arial, sans-serif", "fontSize": "14px", "lineColor": "#5F5E5A", "primaryTextColor": "#2C2C2A"}}}%%
flowchart LR
    ot(["pytest -m oracle"]):::client
    build["Build canary bytes<br/>inside tmp_path"]:::secure
    subgraph envs["One venv per pinned version"]
        base["Main .venv<br/>stdlib pickle only · BUILT"]:::secure
        e215[".venv-oracle-215<br/>torch 2.15.0, numpy 2.5.5, joblib 1.6.0, pandas 3.1.2 · BUILT wk2"]:::secure
        e251[".venv-oracle-251<br/>torch 2.5.1, same numpy/joblib/pandas · BUILT wk2"]:::secure
    end
    real["Real loader call<br/>on those bytes only"]:::risk
    obs["Observed outcome<br/>marker file, exception type"]:::process
    llv["LoaderLens ProfileVerdict<br/>for the same bytes"]:::planned
    agree{"Do they agree?"}
    fixit["Test fails<br/>fix the profile or the matrix row"]:::risk
    ok["Profile confirmed"]:::secure
    ot --> build
    build --> real
    base & e215 & e251 -.->|"provides the loader"| real
    real --> obs
    obs --> agree
    build --> llv
    llv --> agree
    agree -->|"no"| fixit
    agree -->|"yes"| ok
    classDef client fill:#E6F1FB,stroke:#185FA5,color:#0C447C,stroke-width:1.5px
    classDef secure fill:#EAF3DE,stroke:#3B6D11,color:#27500A,stroke-width:1.5px
    classDef process fill:#FAEEDA,stroke:#854F0B,color:#633806,stroke-width:1.5px
    classDef risk fill:#FCEBEB,stroke:#A32D2D,color:#791F1F,stroke-width:1.5px
    classDef external fill:#F1EFE8,stroke:#5F5E5A,color:#2C2C2A,stroke-width:1.5px
    classDef planned fill:#FFFFFF,stroke:#854F0B,color:#633806,stroke-width:1.5px,stroke-dasharray:5 4
    style envs fill:#F7F6F2,stroke:#B4B2A9,stroke-dasharray:4 3
    linkStyle default stroke:#5F5E5A,stroke-width:1.5px
```

**Oracle** ([ADR 0005](adr/0005-real-loaders-oracle-only.md)).
- **What it is for:** oracle tests are the only place a real loader runs. Each one builds benign canary bytes in `tmp_path`, loads them with the real library, records the observable outcome (marker file present, exception type), and asserts that LoaderLens's verdict for the same bytes agrees.
- **Selection:** they are marked `@pytest.mark.oracle`. `pyproject.toml` sets `addopts = "-m 'not oracle'"`, so `pytest -q` never runs them.
- **Built today:** stdlib oracles run in every venv: `test_canary_fires_under_stdlib_pickle` and the decoder differential `tests/test_decoder_oracle.py` (both `pickle._Unpickler` and C `_pickle`). Torch oracles (`tests/test_containers_oracle.py`, `test_real_torch_save_layout_is_found`) run in the torch venvs and skip elsewhere via `pytest.importorskip("torch")`.
- **Venvs (BUILT 2026-12-21, CPU wheels):** `.venv-oracle-215` with the `oracle-215` extra (torch 2.15.0, numpy 2.5.5, joblib 1.6.0, pandas 3.1.2) and `.venv-oracle-251` with the `oracle-251` extra (torch 2.5.1, same numpy/joblib/pandas; torch 2.5.1 declares no numpy requirement). Both are git-ignored; the install commands are commented in `pyproject.toml`.

## 10. Open risks

Each risk names the PLAN week it must be resolved in. Resolved on 2026-12-21 (week 2): the verdict-model drift across SCOPE/PLAN/CLAUDE (ADR 0001 amended, docs synced), loader-faithful decoder operands and stop reasons (ADR 0003), stored member names and the NotTorchZip/ContainerError split in `containers`, the two oracle venvs, and the missing SARIF, ablation and snapshot tasks in PLAN.

- **Oracle coverage gaps (week 2, Task 5; week 9, Task 15).**
  - Weights-only verdicts assume a process that has only imported torch (D1, LOADER_MATRIX observation 8). A process that registered more safe globals (e.g. imported `torch.distributed.tensor`) can load files reported BLOCKED_BY_LOADER; it never runs more than reported.
  - Torch's zip record resolution is now observed (LOADER_MATRIX "Observed" section), but the C++ reader was not read, so the rules are only as general as the 23 crafted layouts. Layouts where torch's pick moves (duplicates, case variants) are refused rather than modelled.
  - The decoder differential ran on one CPython (3.12.10, Windows). C vs Python disagreements found so far are pinned in `C_DIFFERS`; other CPython versions are untested.
- **Profiles must consume the new decoder and container signals (week 2–3, Tasks 3, 5, 6).** C `_pickle` rejects two inputs that `pickle._Unpickler` resolves (an empty module line; a last line with no newline). A profile using C `_pickle` (T2, T8, P1 pass 1) must treat those as a raise, not as a resolved global. STRING-family operands keep `pickletools`' decoding; profiles that need another encoding re-decode `Op.raw`.
- **The resolver snapshot is planned but not built (week 2, Task 4b; week 8, Task 14).** `scripts/build_snapshot.py` will be the only code with network access, and it must never install or import what it downloads. The P1 stage-1 "does G resolve?" decision depends on it; until then both branches are evaluated.
- **Resource limits.** VM stack, memo and nesting caps, a raw-file size cap (512 MiB) and the scan work budget are built. Memory is bounded only through them: a file near the size cap still needs about that much memory per copy held.
- **Fallback modelling is per row and easy to get subtly wrong (weeks 3–6).** P1's five retry exception types, N3's wrap-everything behaviour, T3's "first stream runs before the magic check" and J1's nested inner unpickler sharing the outer `find_class` each need their own oracle test. A profile without one should be reported with a note that it is unconfirmed.
