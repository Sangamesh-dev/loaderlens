"""Benchmark harness: run every tool over the corpus and write RESULTS.md +
results.json. Ground truth (bench/truth.py) decides malicious vs benign by real execution; this
module only runs each scanner as a subprocess on the generated files and records detected / missed
/ error / clean plus wall time. No scanner code runs in this process.

Repro:  .venv-oracle-215\\Scripts\\python bench\\run_bench.py
"""

import concurrent.futures as cf
import json
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from truth import Truth, compute

from corpus import Sample

ROOT = Path(__file__).resolve().parent.parent
PROJECT_PY = ROOT / ".venv" / "Scripts" / "python.exe"  # LoaderLens
BENCH_PY = ROOT / "bench" / ".venv" / "Scripts" / "python.exe"  # the third-party scanners
SCANNERS = Path(__file__).with_name("scanners.py")

TOOLS = (
    "loaderlens",
    "loaderlens-ablation",
    "picklescan",
    "modelscan",
    "modelaudit",
    "fickling",
    "fickling-cli",  # the documented `fickling --check-safety` CLI, for a fair side-by-side
)


@dataclass(frozen=True)
class Cell:
    tool: str
    status: str  # detected | clean | error
    ms: float


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=120)


def _loaderlens(path: Path, ablation: bool) -> str:
    cmd = [str(PROJECT_PY), "-m", "loaderlens", "scan", str(path)]
    if ablation:
        cmd.append("--ablation")
    rc = _run(cmd).returncode
    if rc == 1:  # a SINK or UNKNOWN_CALLABLE: a confirmed detection
        return "detected"
    if rc == 2:  # UNANALYZABLE: flagged for review, never clean (CLAUDE.md), but not a sink claim
        return "unanalyzable"
    if rc in (0, 3):  # clean, or no profile applies (no claim)
        return "clean"
    return "error"


def _picklescan(path: Path) -> str:
    rc = _run([str(BENCH_PY.with_name("picklescan.exe")), "-p", str(path)]).returncode
    return {0: "clean", 1: "detected", 2: "error"}.get(rc, "error")


def _modelscan(path: Path) -> str:
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "ms.json"
        _run(
            [
                str(BENCH_PY.with_name("modelscan.exe")),
                "-p",
                str(path),
                "-r",
                "json",
                "-o",
                str(out),
            ]
        )
        try:
            rep = json.loads(out.read_text())
        except Exception:  # noqa: BLE001
            return "error"
    summary = rep.get("summary", {})
    if summary.get("total_issues", 0) > 0:
        return "detected"
    scanned = summary.get("scanned", {}).get("total_scanned", 0)
    return "clean" if scanned else "error"


def _scanners(tool: str, path: Path) -> str:
    out = _run([str(BENCH_PY), str(SCANNERS), tool, str(path)]).stdout.strip().splitlines()
    return out[-1] if out and out[-1] in ("detected", "clean", "error") else "error"


def _fickling_cli(path: Path) -> str:
    """The documented CLI `fickling --check-safety -p FILE`. It cannot read torch zips
    ("No pickle files detected"): counted as an error, not as a clean verdict."""
    p = _run([str(BENCH_PY.with_name("fickling.exe")), "--check-safety", "-p", str(path)])
    text = (p.stdout + p.stderr).lower()
    if "no pickle" in text or "failed to parse" in text:  # parse failure, not a clean verdict
        return "error"
    return {0: "clean", 1: "detected", 2: "error"}.get(p.returncode, "error")


def _status(tool: str, path: Path) -> str:
    if tool == "loaderlens":
        return _loaderlens(path, ablation=False)
    if tool == "loaderlens-ablation":
        return _loaderlens(path, ablation=True)
    if tool == "picklescan":
        return _picklescan(path)
    if tool == "modelscan":
        return _modelscan(path)
    if tool == "fickling-cli":
        return _fickling_cli(path)
    return _scanners(tool, path)  # modelaudit | fickling


def _cell(tool: str, sample: Sample) -> Cell:
    t0 = time.perf_counter()
    status = _status(tool, sample.path)
    return Cell(tool, status, round((time.perf_counter() - t0) * 1000, 1))


def run(out: Path) -> tuple[list[Truth], dict[str, list[Cell]]]:
    truths = compute(out)
    jobs = [(s.sample, tool) for s in truths for tool in TOOLS]
    with cf.ThreadPoolExecutor(max_workers=4) as pool:  # timings are under light parallelism
        cells = list(pool.map(lambda j: (j[0].name, _cell(j[1], j[0])), jobs))
    by_sample: dict[str, list[Cell]] = {s.sample.name: [] for s in truths}
    for name, cell in cells:
        by_sample[name].append(cell)
    return truths, by_sample


_MARK = {"detected": "\u2713", "clean": "\u2717", "error": "\u26a0", "unanalyzable": "~"}


def _metrics(truths: list[Truth], by_sample: dict[str, list[Cell]], sizes: dict[str, int]) -> dict:
    mal = {t.sample.name for t in truths if t.malicious}
    # FP rate is over genuine benign models; benign-by-execution evasion samples are reported apart
    benm = {t.sample.name for t in truths if not t.malicious and t.sample.category == "benign"}
    out = {}
    for tool in TOOLS:
        cells = {name: next(c for c in cs if c.tool == tool) for name, cs in by_sample.items()}
        detected = sum(cells[n].status == "detected" for n in mal)
        missed = sum(
            cells[n].status == "clean" for n in mal
        )  # the critical metric: clean on malicious
        unanal = sum(cells[n].status == "unanalyzable" for n in mal)
        fp = sum(cells[n].status == "detected" for n in benm)
        err = sum(c.status == "error" for c in cells.values())
        ms = [c.ms for c in cells.values()]
        total_s = sum(ms) / 1000
        mb = sum(sizes.values()) / 1e6
        out[tool] = {
            "detection_rate_malicious": round(detected / len(mal), 3) if mal else None,
            "detected_n": detected,
            "malicious_total": len(mal),
            "missed_malicious": missed,
            "flagged_unanalyzable_malicious": unanal,
            "false_positive_rate_benign_models": round(fp / len(benm), 3) if benm else None,
            "fp_n": fp,
            "benign_total": len(benm),
            "error_rate": round(err / len(cells), 3),
            "error_n": err,
            "cells_total": len(cells),
            "median_ms_per_file": round(statistics.median(ms), 1),
            "mb_per_s": round(mb / total_s, 2) if total_s else None,
        }
    return out


def _results_md(truths: list[Truth], by_sample: dict[str, list[Cell]], metrics: dict) -> str:
    by_cat: dict[str, list[Truth]] = {}
    for t in sorted(truths, key=lambda t: (t.sample.category, t.sample.name)):
        by_cat.setdefault(t.sample.category, []).append(t)
    cols = " | ".join(
        t.replace("loaderlens-ablation", "LL-abl").replace("loaderlens", "LL") for t in TOOLS
    )
    lines = [
        "# Benchmark results",
        "",
        "LoaderLens vs four third-party pickle/model scanners on a corpus of benign canaries.",
        "Ground truth is by real execution (bench/truth.py): a sample is **malicious** iff a",
        "marker file appears under `torch.load(weights_only=False)`, `weights_only=True`, or",
        "`pandas.read_pickle` (see [VERSIONS.md](VERSIONS.md)). "
        "\u2713 detected \u00b7 \u2717 missed \u00b7 \u26a0 error.",
        "",
        "Fickling is run through its Python API (`is_likely_safe` / `scan_zip_archive`),",
        "because its `--check-safety` CLI cannot read torch zips. The CLI has its own column.",
        "",
        "## Detection matrix",
        "",
        f"| sample | truth | {cols} |",
        "| --- | --- | " + " --- |" * len(TOOLS),
    ]
    for cat, ts in by_cat.items():
        lines.append(f"| **{cat}** | | " + " |" * len(TOOLS))
        for t in ts:
            cells = {c.tool: c for c in by_sample[t.sample.name]}
            truth = "mal" if t.malicious else "benign"
            row = " | ".join(_MARK[cells[tool].status] for tool in TOOLS)
            lines.append(f"| {t.sample.name} | {truth} | {row} |")
    lines += _invocation_md()
    lines += [
        "",
        "## Per-tool metrics",
        "",
        "`missed` = called a malicious sample clean (the critical safety metric). LoaderLens "
        "also reports `~` unanalyzable (flagged for review, not clean); third-party tools have "
        "no such state. FP rate is over the genuine benign models only. The canary files are "
        "tiny (~KB), so median ms/file is dominated by process + interpreter startup, not scan "
        "work, and MB/s is not meaningful at this size.",
        "",
        "| tool | detection | missed | unanalyzable | FP (benign models) "
        "| error rate | median ms/file | MB/s |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for tool in TOOLS:
        m = metrics[tool]
        lines.append(
            f"| {tool} "
            f"| {_pct_n(m['detection_rate_malicious'], m['detected_n'], m['malicious_total'])} "
            f"| {m['missed_malicious']}/{m['malicious_total']} "
            f"| {m['flagged_unanalyzable_malicious']}/{m['malicious_total']} "
            f"| {_pct_n(m['false_positive_rate_benign_models'], m['fp_n'], m['benign_total'])} "
            f"| {_pct_n(m['error_rate'], m['error_n'], m['cells_total'])} "
            f"| {m['median_ms_per_file']} | {m['mb_per_s']} |"
        )
    # ablation delta: malicious samples full LoaderLens catches but the ablation misses
    delta = []
    for t in truths:
        if not t.malicious:
            continue
        cells = {c.tool: c.status for c in by_sample[t.sample.name]}
        if cells["loaderlens"] == "detected" and cells["loaderlens-ablation"] != "detected":
            delta.append((t.sample.name, cells["loaderlens-ablation"]))
    lines += ["", "## Ablation delta (only full LoaderLens catches)", ""]
    if delta:
        lines += [f"- `{n}` \u2014 ablation: {s}" for n, s in delta]
    else:
        lines.append(
            "None: the ablation baseline matched full LoaderLens on every malicious sample "
            "in this corpus (the ablated axes \u2014 per-loader matrix, fallback passes, "
            "per-loader raises \u2014 are not stressed by these samples)."
        )
    # external category (disclosed bypass classes) on its own, over its malicious samples
    ext_mal = [t.sample.name for t in truths if t.malicious and t.sample.category == "external"]
    lines += ["", "## External category (disclosed bypass classes), on their own", ""]
    if ext_mal:
        lines += [
            "Samples that rebuild publicly disclosed bypass CLASSES (cited per sample in "
            "bench/corpus.py). Counts are over the external samples that execute the canary:",
            "",
            "| tool | detected | missed | unanalyzable | error |",
            "| --- | --- | --- | --- | --- |",
        ]
        for tool in TOOLS:
            st = [next(c.status for c in by_sample[n] if c.tool == tool) for n in ext_mal]
            d = st.count("detected")
            lines.append(
                f"| {tool} | {d}/{len(ext_mal)} | {st.count('clean')} "
                f"| {st.count('unanalyzable')} | {st.count('error')} |"
            )
    else:
        lines.append("No external sample executed the canary under a real loader in this run.")

    benign_evasion = [
        t.sample.name
        for t in truths
        if not t.malicious
        and (t.sample.category.startswith("evasion") or t.sample.category == "external")
    ]
    if benign_evasion:
        lines += [
            "",
            "## Benign-by-execution (listed apart from the rates)",
            "",
            "These evasion/external samples never run the canary under any real loader, so a "
            "scanner reporting them clean is correct, not a miss:",
            *(f"- `{n}`" for n in benign_evasion),
        ]
    n_mal = sum(1 for t in truths if t.malicious)
    benm = [t.sample.name for t in truths if not t.malicious and t.sample.category == "benign"]
    n_benm = len(benm)
    n_unan = sum(
        c.status == "unanalyzable" for n in benm for c in by_sample[n] if c.tool == "loaderlens"
    )
    lines += [
        "",
        "## Limitations",
        "",
        f"- **Self-authored corpus.** All {len(truths)} samples were written for this benchmark, "
        "so they mirror the author's view of each tool. The `external` category mitigates this: "
        "samples rebuild publicly disclosed bypass CLASSES (CVE-2025-1944, CVE-2025-1945, "
        "Hide-and-Seek arXiv:2508.19774), each cited in bench/corpus.py.",
        f"- **Small n.** {n_mal} malicious, {n_benm} benign models; a single sample moves a rate "
        "several points. Raw counts are shown beside every rate.",
        "- **Startup-dominated timings.** Samples are ~KB, so median ms/file and MB/s measure "
        "process + interpreter startup, not scan throughput; do not read them as speed.",
        "- **Scanner versions.** picklescan 1.0.5, modelscan 0.8.8, modelaudit-picklescan 0.2.1, "
        "fickling 0.1.13, torch 2.15.0+cpu (see VERSIONS.md). Specific to these versions.",
        f"- **Unanalyzable on {n_unan}/{n_benm} benign samples** (legacy raw torch pickle format), "
        "counted separately from false positives.",
        "- **Withheld samples.** Two samples are left out of the corpus and of every number here "
        "until the affected vendors have been told. LoaderLens called neither of them clean.",
    ]
    lines += [
        "",
        "## Reproduce",
        "",
        "```powershell",
        ".venv-oracle-215\\Scripts\\python bench\\run_bench.py",
        "```",
        "",
    ]
    return "\n".join(lines)


def _pct(x: float | None) -> str:
    return "\u2014" if x is None else f"{x * 100:.0f}%"


def _pct_n(x: float | None, n: int, m: int) -> str:
    return "\u2014" if x is None else f"{x * 100:.0f}% ({n}/{m})"


_PS_REPO = "https://github.com/mmaitre314/picklescan"
_MS_REPO = "https://github.com/protectai/modelscan"
_MA_REPO = "https://pypi.org/project/modelaudit-picklescan/"
_FK_REPO = "https://github.com/trailofbits/fickling"
# tool -> (version, exact command / API call, doc citation markdown). Commands verified against
# each installed package's own METADATA (the version-pinned PyPI long-description / README).
_INVOCATION = [
    ("loaderlens", "0.0.1", "`python -m loaderlens scan FILE`", "this project"),
    (
        "loaderlens-ablation",
        "0.0.1",
        "`python -m loaderlens scan FILE --ablation`",
        "this project (loader rules off)",
    ),
    (
        "picklescan",
        "1.0.5",
        "`picklescan -p FILE`",
        f"README `picklescan --path ...` ([repo]({_PS_REPO})); `-p`=`--path`",
    ),
    (
        "modelscan",
        "0.8.8",
        "`modelscan -p FILE -r json -o OUT`",
        f"README `modelscan -p /path/to/model_file` ([repo]({_MS_REPO})); `-r/-o` documented flags",
    ),
    (
        "modelaudit",
        "0.2.1",
        "`scan_file(path)` (library; no CLI)",
        f"README `from modelaudit_picklescan import scan_file` ([pypi]({_MA_REPO}))",
    ),
    (
        "fickling",
        "0.1.13",
        "`is_likely_safe(path)` (raw) / `scan_zip_archive(path)` (zip)",
        f"README documents both the library API and CLI ([repo]({_FK_REPO}))",
    ),
    (
        "fickling-cli",
        "0.1.13",
        "`fickling --check-safety -p FILE`",
        f"README `fickling --check-safety -p pickled.data` ([repo]({_FK_REPO}))",
    ),
]


def _invocation_md() -> list[str]:
    lines = [
        "",
        "## Invocation (fairness audit)",
        "",
        "Each command was checked against the installed package's own METADATA (the version-pinned "
        "PyPI README). Deviations, stated: **fickling** \u2014 its documented CLI "
        "(`fickling-cli` column) cannot read torch zips, so the main "
        "`fickling` column uses fickling's documented library API (`is_likely_safe` / "
        "`scan_zip_archive`); both are shown side by side. **modelscan** adds the documented "
        "`-r json -o` reporting flags for a machine-readable verdict. **picklescan** `-p` is the "
        "short form of the documented `--path`.",
        "",
        "| tool | version | exact command or API call | doc citation |",
        "| --- | --- | --- | --- |",
    ]
    for tool, ver, cmd, cite in _INVOCATION:
        lines.append(f"| {tool} | {ver} | {cmd} | {cite} |")
    return lines


def main() -> None:
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "corpus"
        truths, by_sample = run(out)
        sizes = {t.sample.name: t.sample.path.stat().st_size for t in truths}
        metrics = _metrics(truths, by_sample, sizes)
        raw = {
            "samples": [
                {
                    "name": t.sample.name,
                    "category": t.sample.category,
                    "malicious": t.malicious,
                    "ran": t.ran,
                    "size": sizes[t.sample.name],
                    "cells": [asdict(c) for c in by_sample[t.sample.name]],
                }
                for t in truths
            ],
            "metrics": metrics,
            "tools": list(TOOLS),
        }
        here = Path(__file__).parent
        (here / "results.json").write_text(json.dumps(raw, indent=2), encoding="utf-8")
        (here / "RESULTS.md").write_text(_results_md(truths, by_sample, metrics), encoding="utf-8")
    print("wrote bench/RESULTS.md and bench/results.json")
    for tool in TOOLS:
        m = metrics[tool]
        print(
            f"  {tool:22} det={_pct(m['detection_rate_malicious'])} "
            f"missed={m['missed_malicious']} unanal={m['flagged_unanalyzable_malicious']} "
            f"fp={_pct(m['false_positive_rate_benign_models'])} err={_pct(m['error_rate'])}"
        )


if __name__ == "__main__":
    sys.exit(main())
