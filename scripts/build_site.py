#!/usr/bin/env python3
"""Dev/CI build for the Pyodide demo site (PLAN Task 11). Builds the loaderlens wheel and the ui/
live bundle, generates the sample files, and assembles everything under site/dist/ (served
same-origin). Never called at runtime; the runtime package stays stdlib-only."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "ui"
SITE = ROOT / "site"
DIST = SITE / "dist"
PYODIDE_VERSION = "314.0.8"


def run(cmd: list[str], cwd: Path | None = None) -> None:
    subprocess.run(cmd, cwd=cwd, check=True)


def main() -> int:
    npm = shutil.which("npm")
    if npm is None:
        print("npm not found; install Node to build the site", file=sys.stderr)
        return 1

    if DIST.exists():
        shutil.rmtree(DIST)
    DIST.mkdir(parents=True)

    # 1. Build the pure-Python wheel (micropip installs it in the browser).
    wdir = SITE / "_wheel"
    if wdir.exists():
        shutil.rmtree(wdir)
    build_cmd = [sys.executable, "-m", "build", "--wheel", "--no-isolation", "--outdir", str(wdir)]
    run(build_cmd, cwd=ROOT)
    wheel = sorted(wdir.glob("loaderlens-*.whl"))[-1]
    shutil.copy(wheel, DIST / wheel.name)

    # 2. Build the ui/ live bundle and lay it out at the site root (live.html -> index.html).
    run([npm, "run", "build:live"], cwd=UI)
    live = UI / "dist-live"
    for item in live.iterdir():
        dst = DIST / item.name
        if item.is_dir():
            shutil.copytree(item, dst)
        else:
            shutil.copy(item, dst)
    (DIST / "live.html").rename(DIST / "index.html")

    # 3. Sample files (benign canaries only) and the benchmark the Compare tab reads.
    run([sys.executable, str(ROOT / "scripts" / "gen_samples.py"), str(DIST / "samples")])
    (DIST / "bench").mkdir()
    shutil.copy(ROOT / "bench" / "results.json", DIST / "bench" / "results.json")

    # 4. Manifest: the wheel filename the worker installs, and the pinned Pyodide version.
    (DIST / "manifest.json").write_text(
        json.dumps({"wheel": wheel.name, "pyodide": PYODIDE_VERSION}), encoding="utf-8"
    )

    total = sum(f.stat().st_size for f in DIST.rglob("*") if f.is_file())
    print(f"site built in {DIST} ({total / 1e6:.2f} MB total, wheel {wheel.name})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
