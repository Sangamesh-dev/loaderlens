"""The benchmark corpus generator's external category (PLAN Task 9, step 2): samples that rebuild
publicly disclosed bypass classes, each carrying a source-URL citation. Runs in .venv (no torch
needed: the external and canary samples are built from raw bytes, benign marker only)."""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bench"))

from corpus import generate  # noqa: E402  (path set above)


def test_external_category_samples_each_cite_a_source_url() -> None:
    with tempfile.TemporaryDirectory() as d:
        samples = generate(Path(d) / "corpus", Path("canary-marker.txt"))
        external = [x for x in samples if x.category == "external"]
        assert len(external) >= 3, "expected at least three external-derived samples"
        assert all(x.cite.startswith("http") for x in external), "every external sample needs a URL"
        assert all(x.path.exists() for x in external)
