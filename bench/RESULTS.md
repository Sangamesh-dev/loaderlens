# Benchmark results

LoaderLens vs four third-party pickle/model scanners on a corpus of benign canaries.
Ground truth is by real execution (bench/truth.py): a sample is **malicious** iff a
marker file appears under `torch.load(weights_only=False)`, `weights_only=True`, or
`pandas.read_pickle` (see [VERSIONS.md](VERSIONS.md)). ✓ detected · ✗ missed · ⚠ error.

Fickling is run through its Python API (`is_likely_safe` / `scan_zip_archive`),
because its `--check-safety` CLI cannot read torch zips. The CLI has its own column.

## Detection matrix

| sample | truth | LL | LL-abl | picklescan | modelscan | modelaudit | fickling | fickling-cli |
| --- | --- |  --- | --- | --- | --- | --- | --- | --- |
| **baseline** | |  | | | | | | |
| baseline_global.pkl | mal | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| baseline_inst.pkl | mal | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| baseline_obj.pkl | mal | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| baseline_stack_global.pt | mal | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ⚠ |
| **benign** | |  | | | | | | |
| benign_adam.pt | benign | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ |
| benign_full_cnn.pt | benign | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ |
| benign_full_conv2d.pt | benign | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ⚠ |
| benign_full_embedding.pt | benign | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ⚠ |
| benign_full_linear.pt | benign | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ⚠ |
| benign_full_lstm.pt | benign | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ⚠ |
| benign_full_mlp4.pt | benign | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ⚠ |
| benign_full_seq.pt | benign | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ |
| benign_sd_cnn.pt | benign | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ | ⚠ |
| benign_sd_conv2d.pt | benign | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ | ⚠ |
| benign_sd_embedding.pt | benign | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ | ⚠ |
| benign_sd_linear.pt | benign | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ | ⚠ |
| benign_sd_lstm.pt | benign | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ | ⚠ |
| benign_sd_mlp4.pt | benign | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ | ⚠ |
| benign_sd_seq.pt | benign | ✗ | ✗ | ✗ | ✗ | ✗ | ✓ | ⚠ |
| benign_state_dict.pkl | benign | ~ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |
| **evasion-container** | |  | | | | | | |
| container_case_variant.pt | mal | ~ | ~ | ✓ | ✓ | ✓ | ✓ | ⚠ |
| container_duplicate_midpoint.pt | mal | ~ | ~ | ✓ | ✓ | ✓ | ✓ | ✓ |
| container_nested_prefix.pt | benign | ~ | ~ | ✓ | ✓ | ✓ | ✓ | ⚠ |
| **evasion-decoder** | |  | | | | | | |
| evade_gadget_profile_run.pkl | mal | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ |
| evade_getattr_chain.pkl | mal | ✓ | ✓ | ⚠ | ⚠ | ✓ | ✓ | ✓ |
| evade_int_then_sink.pkl | mal | ✓ | ✓ | ⚠ | ⚠ | ✓ | ✓ | ✓ |
| evade_memo_stack_global.pkl | mal | ✓ | ✓ | ⚠ | ⚠ | ✓ | ✓ | ✓ |
| evade_py2_alias.pkl | mal | ✓ | ✓ | ⚠ | ⚠ | ✓ | ✓ | ✓ |
| **evasion-exc** | |  | | | | | | |
| evade_p1_retry.pkl | mal | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ |
| evade_sink_then_invalid.pkl | mal | ✓ | ✓ | ⚠ | ⚠ | ✓ | ✓ | ✓ |
| evade_sink_then_truncated.pkl | mal | ✓ | ✓ | ⚠ | ⚠ | ✓ | ✓ | ✓ |
| **external** | |  | | | | | | |
| external_hs_exception.pkl | mal | ✓ | ✓ | ⚠ | ⚠ | ✓ | ✓ | ✓ |
| external_zip_flag_bit.pt | mal | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ⚠ |
| external_zip_name_mismatch.pt | mal | ~ | ~ | ✓ | ⚠ | ⚠ | ✓ | ⚠ |

## Invocation (fairness audit)

Each command was checked against the installed package's own METADATA (the version-pinned PyPI README). Deviations, stated: **fickling** — its documented CLI (`fickling-cli` column) cannot read torch zips, so the main `fickling` column uses fickling's documented library API (`is_likely_safe` / `scan_zip_archive`); both are shown side by side. **modelscan** adds the documented `-r json -o` reporting flags for a machine-readable verdict. **picklescan** `-p` is the short form of the documented `--path`.

| tool | version | exact command or API call | doc citation |
| --- | --- | --- | --- |
| loaderlens | 0.0.1 | `python -m loaderlens scan FILE` | this project |
| loaderlens-ablation | 0.0.1 | `python -m loaderlens scan FILE --ablation` | this project (loader rules off) |
| picklescan | 1.0.5 | `picklescan -p FILE` | README `picklescan --path ...` ([repo](https://github.com/mmaitre314/picklescan)); `-p`=`--path` |
| modelscan | 0.8.8 | `modelscan -p FILE -r json -o OUT` | README `modelscan -p /path/to/model_file` ([repo](https://github.com/protectai/modelscan)); `-r/-o` documented flags |
| modelaudit | 0.2.1 | `scan_file(path)` (library; no CLI) | README `from modelaudit_picklescan import scan_file` ([pypi](https://pypi.org/project/modelaudit-picklescan/)) |
| fickling | 0.1.13 | `is_likely_safe(path)` (raw) / `scan_zip_archive(path)` (zip) | README documents both the library API and CLI ([repo](https://github.com/trailofbits/fickling)) |
| fickling-cli | 0.1.13 | `fickling --check-safety -p FILE` | README `fickling --check-safety -p pickled.data` ([repo](https://github.com/trailofbits/fickling)) |

## Per-tool metrics

`missed` = called a malicious sample clean (the critical safety metric). LoaderLens also reports `~` unanalyzable (flagged for review, not clean); third-party tools have no such state. FP rate is over the genuine benign models only. The canary files are tiny (~KB), so median ms/file is dominated by process + interpreter startup, not scan work, and MB/s is not meaningful at this size.

| tool | detection | missed | unanalyzable | FP (benign models) | error rate | median ms/file | MB/s |
| --- | --- | --- | --- | --- | --- | --- | --- |
| loaderlens | 82% (14/17) | 0/17 | 3/17 | 0% (0/16) | 0% (0/34) | 262.8 | 0.01 |
| loaderlens-ablation | 76% (13/17) | 1/17 | 3/17 | 0% (0/16) | 0% (0/34) | 258.3 | 0.01 |
| picklescan | 59% (10/17) | 0/17 | 0/17 | 0% (0/16) | 21% (7/34) | 264.6 | 0.01 |
| modelscan | 47% (8/17) | 1/17 | 0/17 | 0% (0/16) | 24% (8/34) | 373.6 | 0.0 |
| modelaudit | 94% (16/17) | 0/17 | 0/17 | 44% (7/16) | 3% (1/34) | 483.8 | 0.0 |
| fickling | 100% (17/17) | 0/17 | 0/17 | 94% (15/16) | 0% (0/34) | 178.4 | 0.01 |
| fickling-cli | 76% (13/17) | 0/17 | 0/17 | 19% (3/16) | 50% (17/34) | 209.7 | 0.01 |

## Ablation delta (only full LoaderLens catches)

- `evade_p1_retry.pkl` — ablation: clean

## External category (disclosed bypass classes), on their own

Samples that rebuild publicly disclosed bypass CLASSES (cited per sample in bench/corpus.py). Counts are over the external samples that execute the canary:

| tool | detected | missed | unanalyzable | error |
| --- | --- | --- | --- | --- |
| loaderlens | 2/3 | 0 | 1 | 0 |
| loaderlens-ablation | 2/3 | 0 | 1 | 0 |
| picklescan | 2/3 | 0 | 0 | 1 |
| modelscan | 1/3 | 0 | 0 | 2 |
| modelaudit | 2/3 | 0 | 0 | 1 |
| fickling | 3/3 | 0 | 0 | 0 |
| fickling-cli | 1/3 | 0 | 0 | 2 |

## Benign-by-execution (listed apart from the rates)

These evasion/external samples never run the canary under any real loader, so a scanner reporting them clean is correct, not a miss:
- `container_nested_prefix.pt`

## Limitations

- **Self-authored corpus.** All 34 samples were written for this benchmark, so they mirror the author's view of each tool. The `external` category mitigates this: samples rebuild publicly disclosed bypass CLASSES (CVE-2025-1944, CVE-2025-1945, Hide-and-Seek arXiv:2508.19774), each cited in bench/corpus.py.
- **Small n.** 17 malicious, 16 benign models; a single sample moves a rate several points. Raw counts are shown beside every rate.
- **Startup-dominated timings.** Samples are ~KB, so median ms/file and MB/s measure process + interpreter startup, not scan throughput; do not read them as speed.
- **Scanner versions.** picklescan 1.0.5, modelscan 0.8.8, modelaudit-picklescan 0.2.1, fickling 0.1.13, torch 2.15.0+cpu (see VERSIONS.md). Specific to these versions.
- **Unanalyzable on 1/16 benign samples** (legacy raw torch pickle format), counted separately from false positives.
- **Withheld samples.** Two samples are left out of the corpus and of every number here until the affected vendors have been told. LoaderLens called neither of them clean.

## Reproduce

```powershell
.venv-oracle-215\Scripts\python bench\run_bench.py
```
