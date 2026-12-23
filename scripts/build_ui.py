#!/usr/bin/env python3
"""Dev-time only: build the Preact UI (ui/) and copy the single self-contained HTML file into the
package as the report template (src/loaderlens/data/report_template.html). This is NEVER called at
runtime; the runtime package stays stdlib-only. Requires Node/npm. Run from anywhere."""

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "ui"
DEST = ROOT / "src" / "loaderlens" / "data" / "report_template.html"
PLACEHOLDER = "__LOADERLENS_DATA__"


def main() -> int:
    npm = shutil.which("npm")
    if npm is None:
        print("npm not found; install Node to build the report UI", file=sys.stderr)
        return 1
    subprocess.run([npm, "run", "build"], cwd=UI, check=True)
    built = UI / "dist" / "index.html"
    html = built.read_text(encoding="utf-8")
    if PLACEHOLDER not in html:
        print(f"built HTML is missing the {PLACEHOLDER} placeholder", file=sys.stderr)
        return 1
    DEST.write_text(html, encoding="utf-8", newline="\n")
    print(f"copied {built} -> {DEST} ({DEST.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
