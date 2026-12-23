<div align="center">

# LoaderLens

**Find hidden code in AI model files. A static security scanner that predicts how real loaders behave, without executing untrusted code.**

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-3A404B)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3A404B)](pyproject.toml)
[![CI](https://github.com/sangamesh-dev/loaderlens/actions/workflows/ci.yml/badge.svg)](https://github.com/sangamesh-dev/loaderlens/actions/workflows/ci.yml)
[![Pages](https://github.com/sangamesh-dev/loaderlens/actions/workflows/pages.yml/badge.svg)](https://github.com/sangamesh-dev/loaderlens/actions/workflows/pages.yml)

[Live demo][live] ·
[How it works](#how-it-works) ·
[Benchmark](#results) ·
[Install](#quickstart) ·
[Security](#security)

</div>

LoaderLens scans PyTorch and pandas pickle files on your own machine. It gives you one verdict per loader version and mode, with the opcodes behind it.

## Demo

[![Scanning the sample canary in the browser: progress, verdict per loader, then the evidence for one call](docs/assets/demo.gif)][live]

[Try it in your browser →][live] The file you drop is scanned on your machine and is never uploaded.

https://github.com/user-attachments/assets/ebbbeeed-f77c-4d2c-8ac8-38acfc8fdc3f

## The problem

A pickle file can call any Python function while it loads, and many model files are pickles. Scanners look for known bad names, but each loader opens the file in its own way, and that gap can be used to hide a payload. The [Hide-and-Seek paper](https://arxiv.org/abs/2508.19774) found 22 ways that five ML frameworks reach pickle, 19 of them missed by every scanner it tested. [CVE-2025-1944](https://github.com/advisories/GHSA-7q5r-7gvp-wc82) is a small example: one changed file name inside the zip made PickleScan crash, while PyTorch still loaded the model.

## What's different

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/verdict-vector-dark.svg">
  <img alt="canary.pt in four loaders. torch 2.15.0 with weights_only=True: blocked. torch 2.15.0 with weights_only=False: runs builtins.open. torch 2.5.1 default: runs builtins.open. torch 2.5.1 with weights_only=True: blocked." src="docs/assets/verdict-vector-light.svg" width="100%">
</picture>

*Same bytes, different loaders, different outcomes. The four scanners we benchmarked give one answer per file; LoaderLens gives one per loader.*

Each loader version and mode gets its own result, so you can see which one is exposed. When a stream is malformed, LoaderLens follows what the real loader does next; pandas, for example, [retries with a second unpickler](https://github.com/pandas-dev/pandas/blob/v3.1.2/pandas/io/pickle.py#L228-L254).

Every callable is classified as a direct sink, a known gadget, an allowed constructor or unknown. An unknown one is reported and never passes as safe. Nothing in the file is executed: names stay strings, and LoaderLens never imports them or calls a loader.

## Results

0 misses, 0 false positives and 0 errors on our 33-sample benchmark (17 malicious, 16 benign) vs 4 other scanners. LoaderLens detected 14 of the 17 malicious samples and flagged the other 3 as unanalyzable, which it never reports as clean; fickling detected all 17, but also flagged 15 of the 16 benign files.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/benchmark-dark.svg">
  <img alt="Malicious samples detected, of 17: LoaderLens 14 plus 3 unanalyzable, PickleScan 10, ModelScan 8, modelaudit-picklescan 16, fickling 17. Benign files flagged, of 16: LoaderLens 0, PickleScan 0, ModelScan 0, modelaudit-picklescan 7, fickling 15." src="docs/assets/benchmark-light.svg" width="100%">
</picture>

| Scanner | Detected | Missed | Unanalyzable | False positives | Errors |
|---|---|---|---|---|---|
| **LoaderLens 0.0.1** | 14/17 | **0/17** | 3/17 | **0/16** | **0/34** |
| PickleScan 1.0.5 | 10/17 | 0/17 | n/a | 0/16 | 7/34 |
| ModelScan 0.8.8 | 8/17 | 1/17 | n/a | 0/16 | 8/34 |
| modelaudit-picklescan 0.2.1 | 16/17 | 0/17 | n/a | 7/16 | 1/34 |
| fickling 0.1.13 | 17/17 | 0/17 | n/a | 15/16 | 0/34 |

"Missed" means a malicious sample was called clean. Errors are counted over all 34 generated files; one never runs its canary, so it is in neither group. Every cell is in [bench/RESULTS.md](bench/RESULTS.md), and the raw data in [bench/results.json](bench/results.json).

> [!NOTE]
> We wrote every sample ourselves, so the corpus reflects what we thought of. The 3 unanalyzable samples are flagged for review and never reported as clean. The other limits of the benchmark are under [Limitations](#limitations).

<details>
<summary>The Compare tab in the report and the demo site</summary>

The Compare tab in the HTML report and the demo site shows the same results. It also lists LoaderLens with its loader rules switched off (`loaderlens-ablation`) and fickling's command line (`fickling-cli`).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/compare-dark.png">
  <img alt="The Compare tab: missed, false positives, errors, unanalyzable and detection for each tool, with the same numbers as the table above" src="docs/assets/compare-light.png" width="100%">
</picture>

</details>

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/pipeline-dark.svg">
  <img alt="Model file, unpack, decode, VM, resolver, profiles, verdict vector. For canary.pt: archive/data.pkl, 9 opcodes, builtins.open via REDUCE at byte 57, direct sink, T2 runs it and T1 blocks it." src="docs/assets/pipeline-light.svg" width="100%">
</picture>

The orange line follows one real file, the sample on the [demo site][live]. T1 is torch 2.15.0 with `weights_only=True`; T2 is the same version with `weights_only=False`. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) has the full design, and [docs/LOADER_MATRIX.md](docs/LOADER_MATRIX.md) cites the loader source for each rule.

## Example finding

`canary.pt` is a harmless test file. If it were loaded, it would open a marker file for writing and do nothing else.

```text
$ loaderlens scan canary.pt
canary.pt
T1@2.15.0[weights_only=True]   NONE              BLOCKED_BY_LOADER     UnpicklingError: Unsupported operand 140
T2@2.15.0[weights_only=False]  SINK              COMPLETES             builtins.open (direct_sink, REDUCE) at archive/data.pkl@57
T8@2.5.1[default]              SINK              COMPLETES             builtins.open (direct_sink, REDUCE) at archive/data.pkl@57
T8@2.5.1[weights_only=True]    NONE              BLOCKED_BY_LOADER     UnpicklingError: Unsupported operand 140
not applicable: P1@3.1.2
worst: CRITICAL (T2@2.15.0[weights_only=False], T8@2.5.1[default])
```

## Quickstart

LoaderLens is not on PyPI yet. Install it from source with Python 3.12 or newer. It has no runtime dependencies.

```bash
git clone https://github.com/sangamesh-dev/loaderlens
cd loaderlens
python -m pip install .
loaderlens scan model.pt
```

| Option | What it does |
|---|---|
| `--json` | Print the full verdict vector as JSON |
| `--sarif out.sarif` | Also write SARIF 2.1.0 |
| `--html report.html` | Also write a single-file HTML report that works offline |
| `--profiles T1,T8` | Check only these loaders |
| `--budget 50000000` | Allow more analysis steps for a very large file (default 10,000,000) |

Exit codes, checked in this order:

| Code | Meaning |
|---|---|
| 3 | No loader profile applies to this file |
| 1 | A loader would reach a dangerous or unknown callable |
| 2 | A loader's result could not be determined, or the file could not be read |
| 0 | No loader reaches anything dangerous or unknown, or the loader blocks the file |

The `canary.pt` scan above exits with 1.

## Features

- A verdict per loader, in the terminal, the HTML report and the browser
- An evidence view for each finding: opcodes, how the name was resolved, and the result in each loader
- File details, and recommendations that cite their source
- JSON, SARIF 2.1.0 and an offline HTML report, which you can also save as a PDF
- A browser demo with a page on what it does with your file
- A work budget, so a hostile file ends as unanalyzable and not as a hang

<details>
<summary>The evidence view for one finding</summary>

This is the evidence view for the `canary.pt` finding above, as the HTML report and the demo site show it: the opcode that names the callable, the one that invokes it, and what each loader does.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/drawer-dark.png">
  <img alt="Evidence drawer for builtins.open: why it is critical, how it was resolved, the opcodes from byte 18 to byte 57, and the result in each loader" src="docs/assets/drawer-light.png" width="100%">
</picture>

</details>

## Limitations

> [!IMPORTANT]
> A clean verdict covers only the loader versions that were checked, out of torch 2.15.0, torch 2.5.1 and pandas 3.1.2 `read_pickle`. It says nothing about any other loader or version.

- LoaderLens looks at what runs during loading. It does not judge weights, or code you run afterwards.
- It does not model the legacy torch format, tar files or compressed pandas pickles yet, and reports them as unanalyzable.
- Reports list at most 1,000 findings per loader. Counts and verdicts always cover all of them.
- The benchmark is small. With 33 samples, one sample moves a rate by about six points. Three of them rebuild publicly disclosed bypasses.
- In the benchmark, LoaderLens could not analyse 1 of the 16 benign files, and says so.
- Two samples are left out of the benchmark until the affected vendors have been told. LoaderLens called neither of them clean.

The model file is the only untrusted input; LoaderLens reads its bytes and nothing else from it. The [threat model](docs/ARCHITECTURE.md#7-trust-boundaries--the-tools-own-threat-model) lists each threat with its test, or a TODO where there is none yet.

## Security

If you find a way past the scanner, please report it privately, as described in [SECURITY.md](SECURITY.md). That page also covers this project's own dependencies.

> [!WARNING]
> Never attach or commit a real malicious file. Describe it, or rebuild it as a benign canary that only writes a marker file.

<details>
<summary>Security methodology</summary>

- Oracle tests load files the test has just made with the real torch and pandas, and compare what happened with the prediction.
- [tests/test_golden.py](tests/test_golden.py) compares each recorded verdict field by field, so none can change unnoticed.
- No malicious file is created, downloaded or committed. A canary can only write a marker file. The rules are in [corpus/README.md](corpus/README.md).
- Each merge gets a fresh review, and the question is always the same: is there an input where LoaderLens reports less than the real loader runs?

</details>

<details>
<summary>Privacy</summary>

The command-line tool makes no network calls. The demo site runs the same Python code in your browser through Pyodide, which it downloads from `cdn.jsdelivr.net`. The file you drop stays in the browser tab, and a [browser test](tests/e2e/test_site.py) checks that none of it is sent anywhere.

</details>

## Roadmap

None of this exists yet:

- More loaders: numpy, joblib and the legacy torch format
- `loaderlens demo` and a PyPI release
- A GitHub Action
- A page to compare loaders side by side
- Reachability analysis for unknown callables

## Citation

If you use LoaderLens in your work, please cite the repository and the commit you used, because there is no release yet. GitHub's "Cite this repository" button reads [CITATION.cff](CITATION.cff).

```bibtex
@software{dandin2026loaderlens,
  author = {Dandin, Sangamesh Girish},
  title  = {{LoaderLens}: loader-faithful static analysis of pickle-based ML model files},
  year   = {2026},
  url    = {https://github.com/Sangamesh-dev/loaderlens}
}
```

## More

<details>
<summary>Supported formats</summary>

| File | Loaders checked |
|---|---|
| PyTorch zip (`torch.save`) | torch 2.15.0 and 2.5.1, each with `weights_only` on and off |
| Raw pickle | pandas 3.1.2 `read_pickle` |

PyTorch files are recognised by content. For pandas, a compression extension such as `.gz` counts too, because `read_pickle` goes by it.

`torch.load` also reads a raw pickle through its legacy path, which LoaderLens does not model yet, so a clean raw pickle exits with 2. If you only load it with pandas, use `--profiles P1`.

</details>

<details>
<summary>Development setup</summary>

You need Python 3.12 and Node 22.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]" build hatchling
(cd ui && npm ci)
python scripts/build_ui.py         # the HTML report
python scripts/build_site.py       # the demo site, in site/dist
```

Rebuild both before you run the tests: some of them read the built files.

</details>

<details>
<summary>Testing</summary>

| Command | Last run |
|---|---|
| `python -m pytest -q` | 716 passed, 1 skipped |
| `python -m pytest -q -m oracle` with torch 2.15.0 | 597 passed, 1 skipped |
| `python -m pytest -q -m oracle` with torch 2.5.1 | 597 passed, 1 skipped |
| `python -m pytest -q -m e2e` (needs Playwright) | 25 passed |
| `npm test` in `ui/` | 144 passed |

Counts are from Windows with Python 3.12, 2026-12-23. The oracle runs need their own environments; [pyproject.toml](pyproject.toml) has the commands. Without torch, `-m oracle` runs the standard-library part and skips the rest.

</details>

<details>
<summary>Contributing</summary>

Issues and pull requests are welcome. Start a bug fix with a test that fails. The warning under [Security](#security) applies here too. If you found a way past the scanner, please follow [SECURITY.md](SECURITY.md) first.

</details>

<details>
<summary>License</summary>

[Apache-2.0](LICENSE).

</details>

[live]: https://sangamesh-dev.github.io/loaderlens/
