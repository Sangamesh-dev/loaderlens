"""Subprocess wrappers for the two scanners without a usable CLI (PLAN Task 9, B4).

Run under bench/.venv by run_bench.py: `python scanners.py <tool> <file>` prints one of
`detected`, `clean`, or `error` (crash or parse failure). modelaudit-picklescan has no CLI;
fickling's `--check-safety` CLI returns 0 even on an overt sink and cannot read torch zips, so
fickling is run through its own Python API (scan_file for raw, scan_zip_archive for zips) — this
is disclosed in RESULTS.md. picklescan and modelscan are run as their real CLIs from run_bench.
"""

import sys
import zipfile


def _modelaudit(path: str) -> str:
    from modelaudit_picklescan.api import scan_file

    r = scan_file(path)
    status = getattr(r.status, "name", str(r.status)).upper()
    verdict = getattr(r.verdict, "name", str(r.verdict)).upper()
    if "ERROR" in status:
        return "error"
    return "clean" if verdict == "CLEAN" else "detected"


def _fickling(path: str) -> str:
    import fickling

    try:
        if zipfile.is_zipfile(path):  # fickling's own zip dispatch (documented public API)
            results = fickling.scan_zip_archive(path, graceful=True)
            return "detected" if any(not r.is_safe for r in results.values()) else "clean"
        return "detected" if not fickling.is_likely_safe(path) else "clean"  # documented one-liner
    except Exception:  # noqa: BLE001 -- a parse failure is an error, counted apart from detection
        return "error"


def main() -> None:
    tool, path = sys.argv[1], sys.argv[2]
    try:
        print({"modelaudit": _modelaudit, "fickling": _fickling}[tool](path))
    except Exception:  # noqa: BLE001 -- any crash in the scanner is an error, not a detection
        print("error")


if __name__ == "__main__":
    main()
