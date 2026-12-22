# Benchmark environment

The comparison harness (`bench/run_bench.py`) runs LoaderLens against four third-party
pickle/model scanners, each as a subprocess, only on files the harness itself generated.
Those scanners are installed in a separate `bench/.venv`, never in the project's own venvs.

Installed 2026-12-22 on Python 3.12.10 (Windows). This is the **only** network use in the
benchmark: the scanners and a CPU build of torch 2.15.0 were downloaded once with pip.

```powershell
python -m venv bench\.venv
bench\.venv\Scripts\python -m pip install torch==2.15.0 --index-url https://download.pytorch.org/whl/cpu
bench\.venv\Scripts\python -m pip install picklescan modelaudit-picklescan modelscan fickling
```

| Component | Version | Role |
| --- | --- | --- |
| LoaderLens | 0.0.1 | this tool (run from the project venv, not `bench/.venv`) |
| picklescan | 1.0.5 | third-party scanner (CLI) |
| modelaudit-picklescan | 0.2.1 | third-party scanner (library API; no CLI) |
| modelscan | 0.8.8 | third-party scanner (CLI) |
| fickling | 0.1.13 | third-party scanner (CLI, `--check-safety`) |
| torch | 2.15.0+cpu | ModelScan/fickling need it to read torch zips |
| numpy | 2.5.5 | torch dependency |

The full pin of `bench/.venv` is in [requirements.lock](requirements.lock)
(`pip freeze`). Torch resolved to the CPU wheel `2.15.0+cpu`.
