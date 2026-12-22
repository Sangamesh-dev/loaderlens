"""Ground truth for the benchmark (PLAN Task 9, B3), oracle-only, run in bench/.venv.

For every generated sample this loads the file with the real loaders, each in a fresh subprocess
with its own temp cwd, and records whether the benign marker file appeared. "Malicious" means the
marker appeared under at least one real loader; a benign sample that ever creates the marker is a
corpus bug and stops the run. The marker is a RELATIVE name written into each child's own cwd, so
parallel children never share a marker file.

Loading real files is confined to this module and bench/.venv (the benchmark's oracle). The project
tool and its tests never do this; detection code never calls a real loader (CLAUDE.md).
"""

import concurrent.futures as cf
import json
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from corpus import Sample, generate

MARKER = "canary-marker.txt"  # relative: each child writes it into its own temp cwd
# Ground truth needs real torch AND real pandas. bench/.venv has torch 2.15.0 but no pandas, and
# B1 approved no pandas install; the project's .venv-oracle-215 already pins torch 2.15.0 + pandas
# 3.1.2, so the real loaders run there (same torch version as the scanners use).
_PY = Path(__file__).resolve().parent.parent / ".venv-oracle-215" / "Scripts" / "python.exe"


@dataclass(frozen=True)
class Truth:
    sample: Sample
    ran: dict[str, bool]  # loader -> did the marker appear

    @property
    def malicious(self) -> bool:
        return any(self.ran.values())


def _child(path: str, raw: bool) -> dict[str, bool]:
    """In the child process: load `path` with each applicable real loader in its own clean cwd,
    and report, per loader, whether the marker appeared."""
    import os
    import shutil

    home = os.getcwd()
    base = Path(tempfile.mkdtemp())

    def once(loader: str) -> bool:
        cwd = base / loader  # a fresh cwd per loader; we chdir back out before cleanup (Windows)
        cwd.mkdir()
        os.chdir(cwd)
        try:
            if loader in ("torch_false", "torch_true"):
                import torch

                torch.load(path, weights_only=loader == "torch_true")
            elif loader == "pandas":
                import pandas

                pandas.read_pickle(path)
        except Exception:  # noqa: BLE001 -- a loader that raises still ran whatever came before
            pass
        return (cwd / MARKER).exists()

    try:
        out = {"torch_false": once("torch_false"), "torch_true": once("torch_true")}
        if raw:
            out["pandas"] = once("pandas")
    finally:
        os.chdir(home)
        shutil.rmtree(base, ignore_errors=True)
    return out


def _run_one(sample: Sample) -> Truth:
    raw = sample.path.suffix == ".pkl"
    proc = subprocess.run(
        [str(_PY), __file__, "__load__", str(sample.path), "1" if raw else "0"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    line = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else "{}"
    return Truth(sample, json.loads(line))


def compute(out: Path) -> list[Truth]:
    """Generate the corpus under `out` and return the real-execution truth for every sample."""
    samples = generate(out, Path(MARKER))
    with cf.ThreadPoolExecutor(max_workers=6) as pool:
        truths = list(pool.map(_run_one, samples))
    bad = [t.sample.name for t in truths if t.sample.category == "benign" and t.malicious]
    if bad:
        raise SystemExit(f"STOP: benign samples created the marker: {bad}")
    return truths


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "__load__":
        print(json.dumps(_child(sys.argv[2], sys.argv[3] == "1")))
    else:
        with tempfile.TemporaryDirectory() as d:
            rows = sorted(
                compute(Path(d) / "corpus"), key=lambda t: (t.sample.category, t.sample.name)
            )
            for t in rows:
                mark = "MALICIOUS" if t.malicious else "benign   "
                print(f"{mark}  {t.sample.category:<18}  {t.sample.name:<34}  {t.ran}")
