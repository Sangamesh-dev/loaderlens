#!/usr/bin/env python3
"""Generate the two demo sample files served by the site. BENIGN canaries only (see
corpus/README.md): the malicious sample's only effect, if ever loaded, is builtins.open on a marker
file in the cwd; the benign sample is a plain state_dict dict. Nothing destructive, no network, no
exec. Dev/CI build only; never runs at scan time."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

from canaries import canary_reduce, clean_state_dict, torch_zip  # noqa: E402


def main(outdir: Path) -> int:
    outdir.mkdir(parents=True, exist_ok=True)
    # Malicious: a torch-format zip whose data.pkl reaches builtins.open via STACK_GLOBAL.
    pkl = canary_reduce(Path("loaderlens-demo-marker.txt"), via="STACK_GLOBAL")
    canary = torch_zip(outdir, pkl, name="canary.pt")
    # Benign: a plain state_dict dict (only list/dict construction, no callables).
    benign = torch_zip(outdir, clean_state_dict(), name="benign.pt")
    print(f"wrote {canary.name} ({canary.stat().st_size} B) and {benign.name} in {outdir}")
    return 0


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "site" / "dist" / "samples"
    raise SystemExit(main(out))
