"""Golden verdict vectors: what the engine said at master e98702e, before week 5 added
descriptive fields. tests/test_golden.py compares only the fields that existed then, so new
fields may appear but no verdict, effect, outcome, severity, note, finding or exit code may move.

Re-record (only for a deliberate verdict change): python tests/golden.py
Run it in .venv, .venv-oracle-215 and .venv-oracle-251; each writes its own section."""

import json
import os
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "bench")]

from corpus import generate  # noqa: E402  (path set above)

from loaderlens.cli import exit_code  # noqa: E402
from loaderlens.report import to_json  # noqa: E402
from loaderlens.scan import scan_path  # noqa: E402

GOLDEN = HERE / "data" / "golden_vectors.json"
VERDICT = ("key", "row", "version", "mode", "effect", "outcome", "severity", "notes")
FINDING = ("module", "name", "cls", "via", "pos", "member", "pass_no", "source")


def project(path: Path, *, ablation: bool = False) -> dict[str, Any]:
    """The vector's pre-week-5 fields, with the file's own path removed from every string."""
    v = scan_path(path, ablation=ablation)
    doc = json.loads(to_json(v))
    out = {
        "exit_code": exit_code(v),
        "worst": doc["worst"],
        "not_applicable": doc["not_applicable"],
        "verdicts": [
            {k: p[k] for k in VERDICT}
            | {"findings": [{k: f[k] for k in FINDING} for f in p["findings"]]}
            for p in doc["verdicts"]
        ],
    }
    text = json.dumps(out).replace(json.dumps(str(path))[1:-1], path.name)
    result: dict[str, Any] = json.loads(text)
    return result


def section() -> str:
    try:
        import torch  # noqa: PLC0415
    except ImportError:
        return "no-torch"
    return "torch-" + str(torch.__version__).partition("+")[0]


def files() -> Iterator[Path]:
    """Every bench corpus sample, plus (with torch) every model of test_benign_models. Relative
    paths and marker, so the bytes do not depend on the temp dir. Generated, never loaded."""
    with_torch = section() != "no-torch"
    if with_torch:
        import torch  # noqa: PLC0415

        torch.manual_seed(0)
    yield from (s.path for s in generate(Path("corpus"), Path("canary-marker.txt")))
    if with_torch:
        from test_benign_models import benign_objects  # noqa: PLC0415

        for name, obj in benign_objects().items():
            path = Path(f"a4_{name}.pt")
            torch.save(obj, path)
            yield path


def vectors() -> dict[str, Any]:
    """Run in an empty cwd: it writes the generated files there."""
    out = {}
    for path in files():
        out[path.name] = project(path)
        out[f"{path.name} [ablation]"] = project(path, ablation=True)
    return out


if __name__ == "__main__":
    doc = json.loads(GOLDEN.read_text(encoding="utf-8")) if GOLDEN.exists() else {}
    home = os.getcwd()
    with tempfile.TemporaryDirectory() as d:
        os.chdir(d)
        doc[section()] = vectors()
        os.chdir(home)
    GOLDEN.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(section(), len(doc[section()]) // 2, "files")
