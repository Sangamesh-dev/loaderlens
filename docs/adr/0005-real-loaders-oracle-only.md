# ADR 0005: Real loaders run only in oracle tests, in separate venvs

- **Status:** Accepted (separate venvs BUILT 2026-12-21)
- **Date:** 2026-12-12

## Context

Emulation is only as good as its agreement with the real loader. But running `torch.load`, `joblib.load`, `numpy.load(allow_pickle=True)` or `pandas.read_pickle` is code execution on the input.

We target two torch versions whose behaviour differs (T1 at 2.15.0 vs T8 at 2.5.1), and they cannot share one environment.

## Decision

- **Real loaders run only in tests marked `@pytest.mark.oracle`**, and only on benign canary bytes that the same test built in `tmp_path` (`docs/SCOPE.md`, `corpus/README.md`).
- **Oracle tests are deselected by default** (`pyproject.toml`: `addopts = "-m 'not oracle'"`; BUILT).
- **Detection code never calls a loader.**
- **Each pinned library version gets its own venv:**
  - `.venv-oracle-215`: torch 2.15.0, numpy 2.5.5, joblib 1.6.0, pandas 3.1.2, the LOADER_MATRIX pins;
  - `.venv-oracle-251`: torch 2.5.1, for T8.

  The stdlib `pickle` oracle runs in the main `.venv`. Creating either oracle venv needs the user's approval.
- **No network calls** in the package or in the default tests. Oracle venvs are installed once, by hand, with the CPU-only torch index.

## Alternatives considered

- **Installing torch in the dev venv:** only one torch version is possible, and the default suite would gain a heavy dependency.
- **Mocking loaders:** this tests our assumptions, not the loader.
- **Running loaders on real third-party models:** forbidden by the hard rules.

## Consequences

- Each profile has one oracle test confirming its observable outcome (marker file, exception type).
- Today `pyproject.toml` has one `oracle` extra pinned to torch 2.15.0, and there is no 2.5.1 pin. T8 cannot be oracle-checked until `.venv-oracle-251` exists (ARCHITECTURE.md §10).
- `test_real_torch_save_layout_is_found` skips until torch is installed.
