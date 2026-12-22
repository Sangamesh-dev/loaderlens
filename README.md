# LoaderLens

LoaderLens is an early-stage (v0.0.1), local-first static analyzer for pickle-based ML model files.
Status: it scans a torch zip or a raw pickle for five loader profiles: torch 2.15.0 and 2.5.1 `torch.load` in their `weights_only` modes, and pandas 3.1.2 `read_pickle`. Each profile is checked against the real loader in oracle tests. Other loaders (numpy, joblib, legacy torch, …) are not modelled yet.
It aims to model how real loaders (torch.load, numpy.load, joblib.load, pandas.read_pickle, …) actually reach `pickle`: which containers they unpack, which unpickler class they use, and what they do when a stream fails to parse.
Each resolved callable is classified as a direct sink, known gadget, allowlisted constructor or unknown, rather than matched against a denylist.
It never executes the file, makes no network calls, and needs no LLM to give a verdict.
See [docs/SCOPE.md](docs/SCOPE.md) for what is in and out of scope, and [docs/COMPETITORS.md](docs/COMPETITORS.md) for how it relates to existing tools.
The design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), with decisions recorded in [docs/adr/](docs/adr/).

## Quickstart

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e .
.venv\Scripts\loaderlens scan model.pt                 # text: one row per loader profile
.venv\Scripts\loaderlens scan model.pt --json          # the full verdict vector
.venv\Scripts\loaderlens scan model.pt --sarif out.sarif --profiles T1,T8
.venv\Scripts\loaderlens scan model.pt --budget 50000000  # more analysis steps for a huge model
```

The output is one verdict per loader profile, not one per file. Below is the real output for `canary.pt`, a benign test canary built by `tests/canaries.py`. It is a torch zip whose `data.pkl` reaches `builtins.open` through STACK_GLOBAL, to append to a marker file. Scanning it ran nothing, and the marker was never created.

```text
$ loaderlens scan canary.pt
canary.pt
T1@2.15.0[weights_only=True]   NONE              BLOCKED_BY_LOADER     UnpicklingError: Unsupported operand 140
T2@2.15.0[weights_only=False]  SINK              COMPLETES             builtins.open (direct_sink, REDUCE) at archive/data.pkl@48
T8@2.5.1[default]              SINK              COMPLETES             builtins.open (direct_sink, REDUCE) at archive/data.pkl@48
T8@2.5.1[weights_only=True]    NONE              BLOCKED_BY_LOADER     UnpicklingError: Unsupported operand 140
not applicable: P1@3.1.2
worst: CRITICAL (T2@2.15.0[weights_only=False], T8@2.5.1[default])
(exit 1)
```

The same file is blocked by torch's weights-only unpickler, but it reaches a sink under `weights_only=False` and under torch 2.5.1's default mode. P1 does not apply: `pickle.load` would raise on the zip's first bytes before running anything.

The next example is a full `nn.Linear(4, 3)` saved with `torch.save` (real output):

```text
$ loaderlens scan linear_full.pt
linear_full.pt
T1@2.15.0[weights_only=True]   NONE              BLOCKED_BY_LOADER     UnpicklingError: Unsupported global: GLOBAL torch.nn.modules.linear.Linear was not an allowed global
T2@2.15.0[weights_only=False]  SAFE_ONLY         COMPLETES             -
T8@2.5.1[default]              SAFE_ONLY         COMPLETES             -
T8@2.5.1[weights_only=True]    NONE              BLOCKED_BY_LOADER     UnpicklingError: Unsupported global: GLOBAL torch.nn.modules.linear.Linear was not an allowed global
P1@3.1.2                       NONE              BLOCKED_BY_LOADER     UnpicklingError: A load persistent id instruction was encountered, but no persistent_load function w
not applicable: -
worst: LOW (T1@2.15.0[weights_only=True], T8@2.5.1[weights_only=True], P1@3.1.2)
(exit 0)
```

Exit codes, checked in this order:

| Code | Meaning |
|---|---|
| 3 | No profile applies |
| 1 | A profile reaches a sink or an unknown callable |
| 2 | A profile is unanalyzable, or the file cannot be read |
| 0 | Every profile is clean or blocked by the loader |

Licensed under Apache-2.0.
