# LoaderLens architecture

As of commit `3e88d56` (week 1 merged). **BUILT** means the code exists in `src/` and is tested. **PLANNED (week N)** means it is scheduled in [PLAN.md](PLAN.md); anything PLAN.md does not yet schedule says so. Loader behaviour is cited by row id from [LOADER_MATRIX.md](LOADER_MATRIX.md) (T1, P1, J1, …). Decisions are recorded in [adr/](adr/).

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
        bench["Benchmark scanners<br/>PickleScan, modelaudit-picklescan"]:::external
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
        cli["cli.py<br/>scan command · PLANNED wk3"]:::planned
    end
    subgraph core["src/loaderlens: detection core, never calls a loader, never imports a pickle-named module"]
        scan["scan.py, new file<br/>runs the profile fan-out · PLANNED wk3"]:::planned
        profiles["profiles.py, new file<br/>one LoaderProfile per matrix row · PLANNED wk2"]:::planned
        containers["containers.py<br/>torch zip · BUILT wk1"]:::secure
        decoder["decoder.py<br/>bytes to opcodes · BUILT wk1"]:::secure
        vm["vm.py<br/>call effects with byte offsets · PLANNED wk2"]:::planned
        resolver["resolver.py<br/>classify callables · PLANNED wk2"]:::planned
        verdict["verdict.py<br/>ProfileVerdict, VerdictVector · PLANNED wk3"]:::planned
        report["report.py<br/>SARIF + text · PLANNED wk3"]:::planned
    end
    data[("data/*.toml<br/>cited sinks and allowlists · PLANNED wk2")]:::planned
    snapshot[("Pinned site-packages snapshot<br/>parsed as text · PLANNED wk8")]:::planned
    subgraph repo["Repository, outside the package"]
        canaries["tests/canaries.py<br/>benign canary builders · BUILT wk1"]:::secure
        corpus["corpus/README.md<br/>canary rules · BUILT"]:::secure
        bench["bench/<br/>comparison harness · PLANNED wk3"]:::planned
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
    verdict -->|"VerdictVector"| report
    corpus -->|"rules for"| canaries
    canaries -->|"canary bytes"| bench
    bench -->|"runs"| cli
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

| Module | Owns | Status |
|---|---|---|
| `__init__.py` | `__version__ = "0.0.1"` | BUILT |
| `__main__.py` | `main()` prints the version; registered as the `loaderlens` script in `pyproject.toml`. CLI dispatch moves here or to `cli.py` | BUILT; dispatch PLANNED (week 3) |
| `containers.py` | Finding pickle streams exactly as each loader would. Today: `is_torch_zip` (first 4 bytes, matrix T1/T8) and `open_torch_zip`. Legacy tar/raw (T3–T5), npz/npy (N1–N3), joblib prefixes (J2), pandas extensions (P1) and nested containers come later | BUILT (torch zip, week 1); rest PLANNED (weeks 5, 6, 7, 9) |
| `decoder.py` | Bytes → opcode stream: one stream per call, op budget, never executes | BUILT (week 1); raw-byte argument parsing PLANNED (week 2, [ADR 0003](adr/0003-raw-byte-argument-parsing.md)) |
| `vm.py` | Non-executing stack/memo machine that emits `CallEffect`s with byte offsets and stop reasons | PLANNED (week 2, PLAN Task 3) |
| `resolver.py` | Classifies the resolved callable first; depth-capped reachability second; never imports | PLANNED (week 2, Task 4); reachability PLANNED (week 8, Task 14) |
| `profiles.py` (new file) | `LoaderProfile` data per matrix row × version × mode | PLANNED (week 2, Task 5) |
| `verdict.py` | Verdict enum, fail-closed rules, `ProfileVerdict`, `VerdictVector` | PLANNED (week 3, Task 6) |
| `scan.py` (new file) | Orchestrates: container inventory → profile fan-out → schedule → decode → VM → resolver → verdict | PLANNED (week 3, Tasks 6–7) |
| `report.py` | Per-loader-path text report and SARIF | PLANNED (week 3, Task 8). PLAN Task 8 lists text/JSON only; SARIF is not yet in PLAN |
| `cli.py` | `loaderlens scan <file> [--json]` and exit codes | PLANNED (week 3, Task 8) |
| `data/` (new folder) | Cited TOML seed tables: sinks, gadgets, per-version torch allowlists, the pandas remap map | PLANNED (week 2, Tasks 4–5) |
| `tests/canaries.py` | Benign canary pickles built opcode by opcode, plus a torch-zip writer | BUILT (week 1) |
| `corpus/` | Rules for the benign corpus. No sample binaries are committed; samples are generated in `tmp_path` | BUILT (rules only) |
| `bench/` | Comparison harness against other scanners | PLANNED (week 3, Task 9); only a README placeholder today |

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
    dec["Decode<br/>op budget, partial ops kept"]:::secure
    vm["VM<br/>CallEffect events with byte offsets"]:::planned
    res["Resolver<br/>callable class first, reachability second"]:::planned
    pv["Verdict per profile<br/>raise point and fallback rules"]:::planned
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
| `T1@2.15.0[weights_only=True]` (default) | T1 | first 4 bytes `PK\x03\x04` | one `<prefix>/data.pkl` | torch weights-only VM | allowlist; modules `sys/os/posix/nt` raise; STACK_GLOBAL, INST and OBJ raise "Unsupported operand" | `UnpicklingError` re-raised, no retry. `constants.pkl` → `RuntimeError` | PLANNED (wk2) |
| `T2@2.15.0[weights_only=False]` | T2 | same as T1 | same | C `_pickle` via `UnpicklerWrapper` | none for security (Storage-name remap only) | errors propagate. `constants.pkl` → `torch.jit.load` | PLANNED (wk2) |
| `T8@2.5.1[default]` | T8 | same as T1 | same | C `_pickle` (default `weights_only=False`) | none | as T2; no `.safetensors` branch | PLANNED (wk2) |
| `T8@2.5.1[weights_only=True]` (PLAN calls it `T1@2.5.1`) | T8 | same as T1 | same | torch weights-only VM; allowlist parity with 2.15.0 UNVERIFIED | T1-style | TorchScript → `torch.jit.load` even with `weights_only=True` | PLANNED (wk2) |
| `P1@3.1.2` | P1 | raw stream (compression by extension: wk7) | one stream, **two passes** | pass 1: C `_pickle`; pass 2: pure-Python `pickle._Unpickler` subclass | pass 2 remaps `(module, name)` via `_class_locations_map` | pass 1 raising `AttributeError`, `ImportError`, `ModuleNotFoundError`, `TypeError` or `ValueError` → `seek(0)` and re-run the whole stream as pass 2 | PLANNED (wk2–3) |
| `T3`/`T4`/`T5` legacy | T3, T4, T5 | tar first, then not-zip raw | up to 5 sequential streams; the first is fully unpickled before the magic check | T3/T4 C `_pickle`; T5 weights-only VM | as T2 / T1 | `TarError` → fall through to raw (T3). T5 tar → `RuntimeError` | PLANNED (wk5) |
| `N1`–`N3` | N1, N2, N3 | npy magic / zip (`PK\x03\x04` or `PK\x05\x06`) / anything else | one stream per object-dtype array; npz is lazy per key | C `_pickle` | none; default `allow_pickle=False` refuses before unpickling | N3 wraps any `Exception` after earlier opcodes have run | PLANNED (wk6) |
| `J1`/`J2` | J1, J2 | raw / compressor chosen by magic prefix | outer stream plus **nested inner streams** mid-BUILD, sharing the outer `find_class` | pure-Python `pickle._Unpickler` (`NumpyUnpickler`) | none | `UnicodeDecodeError` → `ValueError` | PLANNED (wk6) |

**Fail-closed verdict rules** ([ADR 0001](adr/0001-verdict-vector-fail-closed.md)). Each pass yields facts, and the pass verdict is the most severe fact present. Severity order, worst first:

`EXECUTES_SINK` > `FAILS_AFTER_EFFECTS` > `EXECUTES_UNKNOWN_CALLABLE` > `UNANALYZABLE` > `BLOCKED_BY_LOADER` > `CLEAN`

A profile's verdict is the most severe of its pass verdicts. For P1, when the stage-1 namespace is unknown, it also covers both branches (stage 1 succeeds; stage 1 raises and pass 2 runs). Only effects before the loader's raise point count.

| Fact in a pass | Contributes |
|---|---|
| A `direct_sink` or `known_gadget` effect runs before any raise point or analyzer stop | `EXECUTES_SINK` |
| The modelled loader raises after at least one non-allowlisted effect has run (P1 pass 1, N3, T3 first stream) | `FAILS_AFTER_EFFECTS` |
| An `unknown` effect runs | `EXECUTES_UNKNOWN_CALLABLE` |
| Container refusal, op-budget hit, truncated or malformed stream, protocol > 5, `NEXT_BUFFER`/`READONLY_BUFFER`, an opcode the VM does not model, or a TorchScript zip dispatched to `torch.jit.load` (T2, T8) | `UNANALYZABLE` |
| The modelled loader raises before any non-allowlisted effect runs (T1 unsupported opcode or blocked global, T1 TorchScript `RuntimeError`, N1 `allow_pickle=False`, T5 legacy tar) | `BLOCKED_BY_LOADER` |
| None of the above: decode complete, every effect allowlisted for this profile | `CLEAN` |

Ops decoded before an error still reach the VM. `decode()` returns the ops it parsed together with `complete=False` (BUILT), so a sink invoked before a truncation still yields `EXECUTES_SINK`.

Protocol > 5 and the buffer opcodes stay UNANALYZABLE until an oracle test shows the profile's real loader rejects them. They are reclassified as a modelled raise only after that.

## 5. Sequence diagrams

### (a) One torch zip, two verdicts: T1 blocks, T2 executes

The file is the BUILT STACK_GLOBAL canary from `tests/canaries.py` (`canary_reduce(..., via="STACK_GLOBAL")`), written into `archive/data.pkl` by `torch_zip()`. Here *o1* is the offset of `STACK_GLOBAL` and *o2* the offset of `REDUCE`.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Inter, Segoe UI, Arial, sans-serif", "fontSize": "14px", "lineColor": "#5F5E5A", "primaryTextColor": "#2C2C2A"}}}%%
sequenceDiagram
    autonumber
    actor U as Developer or CI
    participant S as scan, PLANNED wk3
    participant C as containers.py, BUILT
    participant D as decoder.py, BUILT
    participant V as vm.py, PLANNED wk2
    participant P as T1 and T2 profiles, PLANNED wk2
    participant R as resolver.py, PLANNED wk2
    U->>S: scan model.pt
    S->>C: open_torch_zip(path)
    C-->>S: archive/data.pkl bytes, is_torchscript False
    S->>D: decode(data.pkl bytes)
    D-->>S: PROTO, 2 x SHORT_BINUNICODE, STACK_GLOBAL at o1, ..., REDUCE at o2, STOP
    S->>V: run(ops)
    V-->>S: CallEffect builtins.open via REDUCE at o2, global at o1
    rect rgb(234, 243, 222)
    S->>P: evaluate T1, torch 2.15.0, weights_only=True
    P-->>S: raise point o1, STACK_GLOBAL is unsupported (matrix T1)
    Note over S,P: the effect at o2 lies after the raise point, so it never runs
    S->>S: T1 verdict BLOCKED_BY_LOADER
    end
    rect rgb(252, 235, 235)
    S->>P: evaluate T2, torch 2.15.0, weights_only=False
    P-->>S: no raise point, C _pickle, no security find_class (matrix T2)
    S->>R: classify builtins.open
    R-->>S: direct_sink
    S->>S: T2 verdict EXECUTES_SINK
    end
    S-->>U: vector T1 BLOCKED_BY_LOADER, T2 EXECUTES_SINK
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
    participant P1 as P1 profile, pandas 3.1.2, PLANNED wk2-3
    participant R as resolver.py, PLANNED wk2
    U->>S: scan frame.pkl
    S->>D: decode and run the raw stream
    D-->>S: effect E1 calls A at o1, GLOBAL G at o2, later effects
    rect rgb(250, 238, 218)
    Note over S,P1: Pass 1, stdlib pickle.load, C _pickle (matrix P1 stage 1)
    S->>P1: does G resolve in the stage-1 namespace?
    P1-->>S: no, so find_class raises at o2, a retry type such as ImportError
    S->>R: classify A
    R-->>S: unknown
    S->>S: pass 1 verdict FAILS_AFTER_EFFECTS, E1 already ran
    end
    rect rgb(230, 241, 251)
    Note over S,P1: Pass 2, seek(0), pickle_compat.Unpickler, pure-Python _Unpickler (matrix P1 retry)
    S->>P1: remap G through _class_locations_map
    P1-->>S: G becomes G2 and the whole stream re-runs from offset 0
    S->>R: classify A again, then G2 and the later effects
    R-->>S: one class per callable
    S->>S: pass 2 verdict from the same rules, e.g. EXECUTES_SINK if a sink runs
    end
    S->>S: P1 verdict is the most severe pass, both passes kept
    S-->>U: P1 ProfileVerdict with pass 1 and pass 2
```

If LoaderLens cannot tell whether *G* resolves in stage 1, both branches are evaluated and the more severe verdict wins. Whether a name resolves depends on what is installed where the file is loaded. The pinned snapshot (section 6, [ADR 0004](adr/0004-classify-callable-first-never-import.md)) narrows this case but does not remove it.

## 6. Core data model

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Inter, Segoe UI, Arial, sans-serif", "fontSize": "14px", "lineColor": "#5F5E5A", "primaryTextColor": "#2C2C2A"}}}%%
classDiagram
    direction LR
    class Opcode {
        +str name
        +object arg
        +int pos
        +bytes raw
    }
    class DecodeResult {
        +tuple~Opcode~ ops
        +bool complete
        +Optional~str~ error
        +Optional~StopReason~ stop
    }
    class StopReason {
        <<enumeration>>
        TRUNCATED
        MALFORMED
        OP_BUDGET
        PROTOCOL_UNSUPPORTED
        BUFFER_OPCODE
        UNMODELLED_OPCODE
        LIMIT_EXCEEDED
        CONTAINER_REFUSED
    }
    class ContainerEntry {
        +str source
        +Optional~str~ member
        +tuple~str~ chain
        +bytes data
        +tuple~str~ records
    }
    class LoaderProfile {
        +str row
        +str library
        +str version
        +str mode
        +str container
        +StreamSchedule schedule
        +str unpickler
        +FindClassRule find_class
        +FallbackRule on_error
    }
    class CallEffect {
        +str module
        +str name
        +str via
        +int pos
        +int global_pos
        +int stream
        +int pass_no
    }
    class ResolvedCallable {
        +CallEffect effect
        +str module
        +str name
        +CallableClass cls
        +str source
        +tuple~str~ reach_path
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
        +str unpickler
        +tuple~ResolvedCallable~ findings
        +Optional~int~ raise_pos
        +Optional~str~ raise_type
        +Optional~StopReason~ stop
        +Verdict verdict
    }
    class ProfileVerdict {
        +str key
        +str row
        +str version
        +str mode
        +Verdict verdict
        +tuple~PassResult~ passes
        +tuple~str~ notes
    }
    class VerdictVector {
        +str path
        +tuple~ProfileVerdict~ verdicts
        +tuple~str~ not_applicable
        +worst() Verdict
    }
    class Verdict {
        <<enumeration>>
        EXECUTES_SINK
        FAILS_AFTER_EFFECTS
        EXECUTES_UNKNOWN_CALLABLE
        UNANALYZABLE
        BLOCKED_BY_LOADER
        CLEAN
    }
    DecodeResult "1" *-- "*" Opcode : ops
    DecodeResult --> StopReason
    LoaderProfile ..> ContainerEntry : selects
    ContainerEntry ..> DecodeResult : decoded into
    DecodeResult ..> CallEffect : VM emits
    ResolvedCallable *-- CallEffect : effect
    ResolvedCallable --> CallableClass
    PassResult "1" *-- "*" ResolvedCallable : findings
    ProfileVerdict "1" *-- "1..*" PassResult : passes
    ProfileVerdict ..> LoaderProfile : evaluated under
    ProfileVerdict --> Verdict
    VerdictVector "1" *-- "*" ProfileVerdict : verdicts
```

Typed signatures. These are design targets; none of them are in `src/` except where a row in the mapping table below says BUILT.

```python
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal


class Verdict(StrEnum):          # ADR 0001; severity order is declaration order, worst first
    EXECUTES_SINK = "EXECUTES_SINK"
    FAILS_AFTER_EFFECTS = "FAILS_AFTER_EFFECTS"
    EXECUTES_UNKNOWN_CALLABLE = "EXECUTES_UNKNOWN_CALLABLE"
    UNANALYZABLE = "UNANALYZABLE"
    BLOCKED_BY_LOADER = "BLOCKED_BY_LOADER"
    CLEAN = "CLEAN"


class CallableClass(StrEnum):    # ADR 0004
    DIRECT_SINK = "direct_sink"
    KNOWN_GADGET = "known_gadget"
    ALLOWLISTED = "allowlisted"
    UNKNOWN = "unknown"


class StopReason(StrEnum):       # every member maps to UNANALYZABLE, never CLEAN
    TRUNCATED = "truncated"
    MALFORMED = "malformed"
    OP_BUDGET = "op_budget"
    PROTOCOL_UNSUPPORTED = "protocol_unsupported"   # PROTO > 5
    BUFFER_OPCODE = "buffer_opcode"                 # NEXT_BUFFER / READONLY_BUFFER
    UNMODELLED_OPCODE = "unmodelled_opcode"
    LIMIT_EXCEEDED = "limit_exceeded"               # VM stack/memo/nesting caps
    CONTAINER_REFUSED = "container_refused"


@dataclass(frozen=True)
class Opcode:                    # BUILT today as decoder.Op(name, arg, pos)
    name: str
    arg: object                  # for GLOBAL/INST/STACK_GLOBAL operands and memo ops: parsed from raw (ADR 0003)
    pos: int                     # byte offset in the stream
    raw: bytes                   # PLANNED wk2: the operand bytes exactly as read


@dataclass(frozen=True)
class DecodeResult:              # BUILT as (ops, complete, error); `stop` PLANNED wk2
    ops: tuple[Opcode, ...]      # kept even when complete is False
    complete: bool
    error: str | None
    stop: StopReason | None


@dataclass(frozen=True)
class ContainerEntry:            # BUILT today as PickleStream(source, member, data) inside TorchZip
    source: str                  # path of the scanned file
    member: str | None           # raw ZipInfo.orig_filename / tar name; None for a raw stream (ADR 0006)
    chain: tuple[str, ...]       # container nesting, e.g. ("tar", "zip"); PLANNED wk9
    data: bytes
    records: tuple[str, ...]     # every raw member name in the enclosing archive


@dataclass(frozen=True)
class StreamSchedule:
    max_streams: int                                          # 1 for T1/T2/P1; up to 5 for T3
    nested: Literal["none", "joblib_inner_shares_find_class"]  # J1
    passes: int                                               # 2 for P1


@dataclass(frozen=True)
class FindClassRule:
    allowed_globals: frozenset[tuple[str, str]] | None   # None = unrestricted
    blocked_modules: frozenset[str]                       # T1: sys, os, posix, nt
    unsupported_opcodes: frozenset[str]                   # T1: STACK_GLOBAL, INST, OBJ, ...
    remap: dict[tuple[str, str], tuple[str, str]] | None  # P1 pass 2: _class_locations_map


@dataclass(frozen=True)
class FallbackRule:
    retry_on: frozenset[str]     # P1: AttributeError, ImportError, ModuleNotFoundError, TypeError, ValueError
    retry_unpickler: Literal["c_pickle", "py_unpickler", "torch_weights_only"] | None
    torchscript: Literal["jit_load", "raise", "n/a"]   # T2/T8 jit_load, T1@2.15.0 raise


@dataclass(frozen=True)
class LoaderProfile:             # PLANNED wk2 (PLAN Task 5); one per matrix row x version x mode
    row: str                     # LOADER_MATRIX id, e.g. "T1"
    library: str
    version: str
    mode: str                    # e.g. "weights_only=True"
    container: Literal["torch_zip", "torch_legacy", "npy", "npz", "joblib", "raw"]
    schedule: StreamSchedule
    unpickler: Literal["c_pickle", "py_unpickler", "torch_weights_only"]
    find_class: FindClassRule
    on_error: FallbackRule


@dataclass(frozen=True)
class CallEffect:                # PLANNED wk2 (PLAN Task 3 calls it vm.Call)
    module: str                  # as named in the stream, never imported
    name: str
    via: Literal["REDUCE", "NEWOBJ", "NEWOBJ_EX", "BUILD", "INST", "OBJ"]
    pos: int                     # offset of the invoking opcode
    global_pos: int              # offset of the GLOBAL/STACK_GLOBAL that produced the callable
    stream: int                  # index in the profile's stream schedule
    pass_no: int                 # 1, or 2 for a retry pass (P1)


@dataclass(frozen=True)
class ResolvedCallable:          # PLANNED wk2 (PLAN Task 4)
    effect: CallEffect
    module: str                  # after alias normalisation (posix/nt -> os) and any profile remap
    name: str
    cls: CallableClass
    source: str                  # citation of the seed entry, or "default" for UNKNOWN
    reach_path: tuple[str, ...]  # secondary, depth-capped; only for UNKNOWN; PLANNED wk8


@dataclass(frozen=True)
class PassResult:
    pass_no: int
    unpickler: str
    findings: tuple[ResolvedCallable, ...]   # only effects before raise_pos / stop
    raise_pos: int | None                    # where the modelled loader raises
    raise_type: str | None                   # e.g. "UnpicklingError", "ImportError"
    stop: StopReason | None                  # where the analyzer had to stop
    verdict: Verdict


@dataclass(frozen=True)
class ProfileVerdict:            # PLANNED wk3 (PLAN Task 6 calls it LoaderVerdict)
    key: str                     # e.g. "T1@2.15.0[weights_only=True]"
    row: str
    version: str
    mode: str
    verdict: Verdict             # most severe PassResult.verdict
    passes: tuple[PassResult, ...]
    notes: tuple[str, ...]


@dataclass(frozen=True)
class VerdictVector:             # PLANNED wk3 (PLAN Task 6 calls it ScanResult)
    path: str
    verdicts: tuple[ProfileVerdict, ...]
    not_applicable: tuple[str, ...]          # profile keys whose container test did not match

    def worst(self) -> Verdict: ...          # secondary summary; always shown next to the vector
```

| Architecture type | In `src/` today | Name in PLAN.md |
|---|---|---|
| `Opcode` | `decoder.Op(name, arg, pos)`: BUILT, no `raw` field | `Op` |
| `DecodeResult` | `decoder.DecodeResult(ops, complete, error)`: BUILT, no `stop` field | `DecodeResult` |
| `ContainerEntry` | `containers.PickleStream(source, member, data)` + `TorchZip(stream, is_torchscript, records)`: BUILT | same |
| `LoaderProfile` | — | `LoaderProfile` (Task 5) |
| `CallEffect` | — | `Call` (Task 3) |
| `ResolvedCallable` | — | `CallableClass` + `Finding` (Tasks 4, 6) |
| `ProfileVerdict`, `VerdictVector` | — | `LoaderVerdict`, `ScanResult` (Task 6) |

## 7. Trust boundaries & the tool's own threat model

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Inter, Segoe UI, Arial, sans-serif", "fontSize": "14px", "lineColor": "#5F5E5A", "primaryTextColor": "#2C2C2A"}}}%%
flowchart LR
    subgraph untrusted["Untrusted: attacker-controlled"]
        mf["Model file bytes<br/>zip, tar, compressed, raw"]:::risk
    end
    subgraph proc["LoaderLens process: reads bytes, executes nothing from the file"]
        cont["containers<br/>size cap, refuse ambiguity · BUILT"]:::secure
        dec["decoder<br/>op budget, one stream · BUILT"]:::secure
        vmn["vm<br/>stack, memo and nesting caps"]:::planned
        res["resolver<br/>names stay strings, never imported"]:::planned
        ver["verdict<br/>fail-closed"]:::planned
        nonet["No network access<br/>package and default tests"]:::secure
    end
    subgraph static["Trusted static data, versioned in the repo"]
        seeds[("Sinks and allowlists<br/>cited TOML")]:::planned
        snap[("site-packages snapshot<br/>parsed as text, AST only")]:::planned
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

**The model file is the only untrusted input.** Everything it influences is handled as data: bytes, opcode arguments, and module and name strings. Nothing from the file is executed, imported or opened as a path.

**Two places run real code, both test-time only.** Oracle venvs run real loaders, and the benchmark venv runs other scanners. Both work only on files generated by the test or harness, never on user input.

| Threat | Mitigation | Where enforced | Test that proves it |
|---|---|---|---|
| Zip decompression bomb | Declared `file_size` checked against `MAX_MEMBER_BYTES` (512 MiB) before `z.read` | `containers.open_torch_zip` | `test_oversized_data_pkl_is_refused` |
| Corrupt, encrypted or unsupported-codec member crashes the scan | `BadZipFile`, `zlib.error`, `RuntimeError`, `NotImplementedError`, `EOFError`, `OSError` wrapped as `ContainerError` → UNANALYZABLE | `containers._ZIP_ERRORS`; mapping in `verdict` | `test_corrupt_member_raises_container_error`; mapping TODO week 3 |
| Ambiguous archive makes us scan a record the loader would not pick | More than one `<prefix>/data.pkl` (case-insensitive) → refuse | `containers.open_torch_zip` | `test_two_data_pkl_records_is_ambiguous`, `test_case_variant_data_pkl_is_ambiguous` |
| Member-name normalisation differs by OS (`\` → `/` only on Windows) | Match on raw `ZipInfo.orig_filename` ([ADR 0006](adr/0006-raw-member-names-refuse-ambiguity.md)) | `containers` | TODO week 3 (code uses `namelist()` today) |
| Op-count exhaustion | `max_ops` budget (default 1,000,000) → `complete=False`, error "op budget exceeded" | `decoder.decode` | `test_decode_respects_max_ops` |
| Truncated, malformed or empty stream | `complete=False` with an error, ops kept → UNANALYZABLE unless a sink ran first | `decoder.decode`; mapping in `verdict` | `test_decode_truncated_is_incomplete`, `test_decode_garbage_is_incomplete`, `test_decode_empty_is_incomplete`; mapping TODO week 3 |
| Huge single argument (e.g. BINBYTES8) exhausting memory | Zip: the member cap bounds it. Raw files: an input-size cap | `containers`; `scan` | Zip: `test_oversized_data_pkl_is_refused`; raw cap TODO week 10 |
| Deep nesting: stack/memo growth, containers inside containers | VM stack, memo and nesting caps → `LIMIT_EXCEEDED`; container depth cap | `vm`; `containers` | TODO week 2 (VM), week 9 (containers) |
| Protocol > 5 or `NEXT_BUFFER`/`READONLY_BUFFER` read as complete | Flagged as a stop reason → UNANALYZABLE (`decode()` reports these as `complete=True` today) | `vm` / `verdict` | TODO week 2–3 |
| Parser differential: decoder vs C `_pickle` vs `pickle._Unpickler` on GLOBAL/INST arguments | Raw-byte argument parsing ([ADR 0003](adr/0003-raw-byte-argument-parsing.md)); differential oracle against `pickle._Unpickler` on canary bytes | `decoder` | TODO week 2 |
| Parser differential: torch C++ zip reader vs `zipfile` (record lookup, case, central directory vs local header) | Refuse ambiguity; oracle on real `torch.save` output | `containers` + oracle | `test_real_torch_save_layout_is_found` (oracle; skipped until torch is installed); crafted-zip differentials TODO week 9 |
| Resolver imports a module named in the pickle | Names stay strings; classification by seed table and AST of a pinned snapshot; no `importlib` in `resolver` ([ADR 0004](adr/0004-classify-callable-first-never-import.md)) | `resolver` | TODO week 2 (e.g. `sys.modules` unchanged after `classify`) |
| Detection code calls a real loader | Hard rule in CLAUDE.md; review | `src/` | TODO week 10 (static test scanning `src/` for loader calls) |
| Oracle payload escapes `tmp_path` or reaches the network | Benign canaries only, built in-test, marker in `tmp_path`; `oracle` marker deselected by `addopts`; separate venvs ([ADR 0005](adr/0005-real-loaders-oracle-only.md)) | `tests/`, `pyproject.toml` | `test_canary_fires_under_stdlib_pickle` (marker appears in `tmp_path`) |
| Network use by the tool | No network code; runtime `dependencies = []` | `pyproject.toml`, `src/` | TODO week 10 (socket-blocking fixture) |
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

**Benchmark** (PLANNED, week 3, PLAN Task 9).
- **Corpus:** generated from `tests/canaries.py` into a temporary directory, never committed (`corpus/README.md`). Each sample carries an expected verdict vector.
- **Runs:** LoaderLens runs in-process. PickleScan and modelaudit-picklescan run as local subprocesses from a separate `bench/.venv`. Installing that venv needs approval.
- **Output:** one table. LoaderLens contributes its vector; the other scanners contribute their single verdict.
- **Ablation:** a second LoaderLens run with loader emulation turned off. That means one generic unrestricted profile with no fallback passes and no per-loader raise points. The difference between the two runs measures what loader faithfulness adds.
- **Not yet scheduled:** the ablation switch is not yet in PLAN Task 9. ModelScan and fickling come later, without a week.
- **No scanners in the default suite:** default tests cover only the table formatter.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"fontFamily": "Inter, Segoe UI, Arial, sans-serif", "fontSize": "14px", "lineColor": "#5F5E5A", "primaryTextColor": "#2C2C2A"}}}%%
flowchart LR
    ot(["pytest -m oracle"]):::client
    build["Build canary bytes<br/>inside tmp_path"]:::secure
    subgraph envs["One venv per pinned version"]
        base["Main .venv<br/>stdlib pickle only · BUILT"]:::secure
        e215[".venv-oracle-215<br/>torch 2.15.0, numpy 2.5.5, joblib 1.6.0, pandas 3.1.2 · PLANNED wk2"]:::planned
        e251[".venv-oracle-251<br/>torch 2.5.1 · PLANNED wk2"]:::planned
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
- **Built today:** the stdlib oracle (`test_canary_fires_under_stdlib_pickle`, three cases) runs in the main `.venv`. The torch oracle `test_real_torch_save_layout_is_found` skips via `pytest.importorskip("torch")`.
- **Planned venvs:** `.venv-oracle-215` (the matrix pins) and `.venv-oracle-251` (torch 2.5.1 for T8) keep the two torch versions from colliding. Neither exists yet, and creating them needs approval.
- **Today's pin:** `pyproject.toml` defines a single `oracle` extra pinned to torch 2.15.0, numpy 2.5.5, joblib 1.6.0 and pandas 3.1.2. There is no 2.5.1 pin.

## 10. Open risks

Each risk names the PLAN week it must be resolved in. The first five are places where docs and code disagree today.

- **Verdict model drift (week 3, Task 6).** SCOPE.md, PLAN.md and CLAUDE.md still use the old values `clean/suspicious/malicious/blocked/not_applicable/inconclusive` and the type names `LoaderVerdict`/`ScanResult`/`Call`. [ADR 0001](adr/0001-verdict-vector-fail-closed.md) supersedes them. Those documents must be reconciled before Task 6 is implemented.
- **Decoder arguments are not loader-faithful yet (week 2, Task 3).**
  - `decode()` takes arguments from `pickletools.genops`, so GLOBAL and INST arguments come back escape-decoded and space-joined. Observed: `decode(b"cbuilt\\x69ns\nopen\n.")` yields `GLOBAL 'builtins open'`.
  - `decode()` reports protocol 6, `NEXT_BUFFER` and `READONLY_BUFFER` as `complete=True`, and has no stop-reason field.
  - [ADR 0003](adr/0003-raw-byte-argument-parsing.md) requires raw-byte parsing and stop reasons. PLAN Task 3 does not list either yet.
- **Containers do not yet use raw names (week 3).**
  - `open_torch_zip` matches on `namelist()` (normalised `ZipInfo.filename`, OS-dependent for `\`), not `orig_filename`.
  - It accepts records spread across different top-level prefixes.
  - It sets `is_torchscript` from a case-sensitive `constants.pkl` match that is not tied to the `data.pkl` prefix.
  - It raises the same `ContainerError` for "not a torch zip" (should be not-applicable) as for corrupt or ambiguous archives (should be UNANALYZABLE). `scan` must call `is_torch_zip` first to tell them apart.
- **Oracle coverage gaps (week 2, Task 5; week 9, Task 15).**
  - There is a single `oracle` extra pinned to torch 2.15.0; the 2.5.1 pin and both separate venvs don't exist yet.
  - T8's allowlist parity with 2.15.0 is UNVERIFIED.
  - So is how torch's C++ reader picks the `data.pkl` record (T1).
  - The differences between the miniz C library torch uses and Python's `zipfile` are unstudied.
- **The resolver snapshot is unplanned (week 2, Task 4; week 8, Task 14).** PLAN Task 4 is a seed table only. How to obtain a pinned site-packages snapshot as text, without installing or importing anything, is an open question. The P1 stage-1 "does G resolve?" decision depends on it; until then both branches are evaluated.
- **SARIF and the ablation flag are not in PLAN (week 3, Tasks 8–9).** PLAN Task 8 specifies text/JSON only, and Task 9 has no ablation run.
- **Resource limits beyond zip members and op count (week 2, Task 3; week 10, Task 16).** VM stack, memo and nesting caps and a raw-file size cap are not built. Until they are, a large raw pickle is bounded only by the op budget and available memory.
- **Fallback modelling is per row and easy to get subtly wrong (weeks 3–6).** P1's five retry exception types, N3's wrap-everything behaviour, T3's "first stream runs before the magic check" and J1's nested inner unpickler sharing the outer `find_class` each need their own oracle test. A profile without one should be reported with a note that it is unconfirmed.
