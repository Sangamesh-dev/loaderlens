"""Command-line interface (argument parsing and dispatch).

loaderlens scan <file> [--json] [--sarif out.sarif] [--profiles T1,T2,...] [--budget STEPS]

Exit codes (PLAN Task 8), checked in this order: 3 no profile applies; 1 any SINK or
UNKNOWN_CALLABLE effect; 2 any UNANALYZABLE outcome, or the file cannot be read or the scan failed;
else 0."""

import argparse
import json
import sys
from pathlib import Path

from loaderlens import __version__
from loaderlens.budget import DEFAULT_BUDGET
from loaderlens.report import to_html, to_json, to_sarif, to_text
from loaderlens.scan import scan_path, select
from loaderlens.verdict import Effect, Outcome, VerdictVector


def exit_code(v: VerdictVector) -> int:
    if not v.verdicts:
        return 3
    if any(p.effect in (Effect.SINK, Effect.UNKNOWN_CALLABLE) for p in v.verdicts):
        return 1
    if any(p.outcome is Outcome.UNANALYZABLE for p in v.verdicts):
        return 2
    return 0


def _steps(text: str) -> int:
    if (n := int(text)) < 1:
        raise ValueError
    return n


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="loaderlens", description="Static scan of pickle models.")
    sub = parser.add_subparsers(dest="command")
    scan = sub.add_parser("scan", help="scan one model file; nothing in it is executed")
    scan.add_argument("file", type=Path)
    scan.add_argument("--json", action="store_true", help="print the full verdict vector as JSON")
    scan.add_argument("--sarif", type=Path, metavar="OUT", help="also write SARIF 2.1.0 here")
    scan.add_argument(
        "--html", type=Path, metavar="PATH", help="also write a single-file HTML report"
    )
    scan.add_argument(
        "--bench-json", type=Path, metavar="PATH", help="benchmark JSON to embed in the HTML report"
    )
    scan.add_argument("--profiles", help="comma-separated profile keys or row ids (e.g. T1,T8)")
    scan.add_argument(
        "--budget",
        type=_steps,
        default=DEFAULT_BUDGET,
        metavar="STEPS",
        help="analysis steps before a loader is reported UNANALYZABLE (default: %(default)s)",
    )
    scan.add_argument(
        "--ablation",
        action="store_true",
        help="one generic c_pickle profile, no fallback/per-loader raises (Task 9 baseline)",
    )
    args = parser.parse_args(argv)
    if args.command is None:
        print(__version__)
        return 0
    keys = None if args.ablation else (args.profiles.split(",") if args.profiles else None)
    if keys is not None:
        try:
            select(keys)
        except ValueError as e:
            parser.error(str(e))  # exits 2
    try:
        v = scan_path(args.file, keys=keys, ablation=args.ablation, budget=args.budget)
    except OSError as e:
        print(f"loaderlens: cannot read {args.file}: {e.strerror or e}", file=sys.stderr)
        return 2
    except Exception as e:  # noqa: BLE001 -- e.g. MemoryError: exit 1 would read as "sink found"
        print(f"loaderlens: scan failed, treat as UNANALYZABLE: {e!r}", file=sys.stderr)
        return 2
    try:
        if args.sarif:  # the machine output CI uploads: write it before printing text can fail
            args.sarif.write_text(to_sarif(v), encoding="utf-8")
        if args.html:  # a self-contained offline report; attacker strings are escaped by to_html
            bench = (
                json.loads(args.bench_json.read_text(encoding="utf-8")) if args.bench_json else None
            )
            sarif_text = to_sarif(v) if args.sarif else None
            args.html.write_text(to_html(v, bench=bench, sarif=sarif_text), encoding="utf-8")
        out = to_json(v) if args.json else to_text(v)
        if hasattr(sys.stdout, "reconfigure"):  # a member name may hold any character
            sys.stdout.reconfigure(errors="backslashreplace")
        print(out)
    except Exception as e:  # noqa: BLE001 -- a render/write crash must read as error (2), not a sink
        print(f"loaderlens: reporting failed: {e}", file=sys.stderr)
        return 2
    return exit_code(v)
