"""Report rendering (text/JSON/SARIF 2.1.0) for scan results. Reads a finished VerdictVector."""

import json
from dataclasses import asdict, replace
from datetime import UTC, datetime
from pathlib import Path

from loaderlens import __version__
from loaderlens.recommend import recommendations, why, why_finding
from loaderlens.verdict import Finding, Outcome, ProfileVerdict, Severity, VerdictVector

SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
_SINKS = ("direct_sink", "known_gadget")
_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.CLEAN: "none",
}
_RULES = {
    "direct_sink": "A callable that executes code or touches the OS/IO directly",
    "known_gadget": "A library function documented to reach a sink",
    "unknown": "A callable outside the loader's allowlist and the seed table",
    "unanalyzable": "A loader path LoaderLens could not fully analyze",
}


MAX_LISTED = 1000  # findings a JSON/SARIF/HTML report lists for each profile
_MAX_NAMES = 500_000  # and the characters of their names, as escaped: a file can make all long
_MAX_DETAIL = 1_000_000  # and of their opcode windows and chains


def _size(value: object) -> int:
    """Characters in the largest report, where to_html writes "<", ">" and "&" as six."""
    text = json.dumps(value)
    return len(text) + 5 * sum(map(text.count, "<>&"))


def _listed(p: ProfileVerdict) -> tuple[Finding, ...]:
    """The findings a report lists: all of them, or sinks first up to the caps. Details are left
    out before any finding is. Everything else in a report (verdict, counts, advice) is made from
    the full tuple."""
    names = detail = 0
    listed: dict[int, Finding] = {}
    for i in sorted(range(len(p.findings)), key=lambda i: p.findings[i].cls not in _SINKS):
        f = p.findings[i]
        names += _size([f.module, f.name, f.member])
        if listed and (len(listed) == MAX_LISTED or names > _MAX_NAMES):
            return tuple(listed.values())
        detail += _size([f.ops_window, f.resolution_chain])
        listed[i] = f if detail <= _MAX_DETAIL else replace(f, ops_window=(), resolution_chain=())
    return tuple(listed[i] for i in sorted(listed))


def _more(p: ProfileVerdict, listed: int) -> str | None:
    n = len(p.findings) - listed
    return f"{n:,} more finding{'s' if n != 1 else ''} not shown" if n else None


def _where(f: Finding) -> str:
    return f"{f.member or '<file>'}@{f.pos}"


def _first(p: ProfileVerdict) -> str:
    """The first sink this loader reaches, else the first unknown, else the loader's own note."""
    f = next((f for f in p.findings if f.cls in _SINKS), p.findings[0] if p.findings else None)
    if f:
        return f"{f.module}.{f.name} ({f.cls}, {f.via}) at {_where(f)}"
    return p.notes[0][:100] if p.notes else "-"


def to_text(v: VerdictVector) -> str:
    width = max((len(p.key) for p in v.verdicts), default=0)
    lines = [str(v.path)]
    lines += [
        f"{p.key:<{width}}  {p.effect.value:<16}  {p.outcome.value:<20}  {_first(p)}"
        for p in v.verdicts
    ]
    lines.append(f"not applicable: {', '.join(v.not_applicable) or '-'}")
    worst = v.worst()
    if worst is None:
        lines.append("worst: none (no profile applies)")
    else:
        keys = [p.key for p in v.verdicts if p.severity is worst]
        lines.append(f"worst: {worst.name} ({', '.join(keys)})")
    return "\n".join(lines)


def _vector(v: VerdictVector) -> dict[str, object]:
    worst = v.worst()
    listed = [_listed(p) for p in v.verdicts]
    return {
        "path": v.path,
        "verdicts": [
            {
                "key": p.key,
                "row": p.row,
                "version": p.version,
                "mode": p.mode,
                "effect": p.effect.value,
                "outcome": p.outcome.value,
                "severity": p.severity.name,
                "findings": [asdict(f) | {"why": why_finding(f)} for f in fs],
                "finding_count": len(p.findings),
                "more": _more(p, len(fs)),
                "notes": list(p.notes),
                "end_pos": p.end_pos,
                "why": why(p, v.path),
            }
            for p, fs in zip(v.verdicts, listed, strict=True)
        ],
        "not_applicable": list(v.not_applicable),
        "worst": worst.name if worst is not None else None,
        "file_info": asdict(v.file_info) if v.file_info else None,
        "recommendations": recommendations(v),
    }


def to_json(v: VerdictVector) -> str:
    return json.dumps(_vector(v), indent=2)


_TEMPLATE = Path(__file__).with_name("data") / "report_template.html"
_PLACEHOLDER = "__LOADERLENS_DATA__"


def to_html(
    v: VerdictVector,
    bench: object | None = None,
    sarif: str | None = None,
    template: str | None = None,
) -> str:
    """Fill the built report template with the verdict (and optional bench/SARIF) as JSON embedded
    in a <script type="application/json"> block. Every "<", ">" and "&" in the serialized JSON is
    escaped to \\uXXXX, so no attacker-controlled string can emit markup or push the HTML tokenizer
    into a script-data state (e.g. "<!--<script>", which would otherwise swallow the closing tag).
    JSON.parse restores the characters; the UI renders the data only as text nodes. Stdlib only;
    never runs the model. `template` overrides the packaged file."""
    tpl = template if template is not None else _TEMPLATE.read_text(encoding="utf-8")
    data = {
        "vector": _vector(v),
        "bench": bench,
        "sarif": sarif,
        "version": __version__,
        "scanned_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    payload = (
        json.dumps(data, ensure_ascii=True)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )
    return tpl.replace(_PLACEHOLDER, payload)


def _result(p: ProfileVerdict, f: Finding, where: dict[str, object]) -> dict[str, object]:
    text = f"{p.key}: {f.module}.{f.name} reached via {f.via} ({p.effect.value}, {p.outcome.value})"
    return {
        "ruleId": f.cls,
        "ruleIndex": list(_RULES).index(f.cls),
        "level": _LEVEL[p.severity],
        "message": {"text": text},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": where,
                    "region": {"byteOffset": f.pos, "byteLength": 1},
                },
                "logicalLocations": [{"fullyQualifiedName": f"{f.module}.{f.name}"}],
            }
        ],
        "properties": {
            "profile": p.key,
            "effect": p.effect.value,
            "outcome": p.outcome.value,
            "severity": p.severity.name,
            "pass": f.pass_no,
            "source": f.source,
        },
    }


def _note_result(p: ProfileVerdict, where: dict[str, object]) -> dict[str, object]:
    """An UNANALYZABLE profile with no finding still gets an alert, or code-scanning reads the
    file as clean wherever the CLI exits 2 (a refused container, a raw-file cap, a legacy path)."""
    text = f"{p.key}: {p.notes[0] if p.notes else p.outcome.value}"
    return {
        "ruleId": "unanalyzable",
        "ruleIndex": list(_RULES).index("unanalyzable"),
        "level": _LEVEL[p.severity],
        "message": {"text": text},
        "locations": [{"physicalLocation": {"artifactLocation": where}}],
        "properties": {
            "profile": p.key,
            "effect": p.effect.value,
            "outcome": p.outcome.value,
            "severity": p.severity.name,
        },
    }


def to_sarif(v: VerdictVector) -> str:
    """One result per (profile, finding): ruleId is the callable class, level the profile's
    severity, and the location the zip member (a child artifact of the file) and byte offset.
    An UNANALYZABLE profile with no finding gets one ruleId "unanalyzable" result on the file.
    A profile with more findings than _listed gives says so in a tool notification."""
    path = Path(v.path).as_posix()
    artifacts: list[dict[str, object]] = [{"location": {"uri": path}}]
    if v.file_info:
        artifacts[0]["hashes"] = {"sha-256": v.file_info.sha256}
    members: dict[str, int] = {}
    results = []
    cut: list[dict[str, object]] = []
    for p in v.verdicts:
        listed = _listed(p)
        if more := _more(p, len(listed)):
            count = {"profile": p.key, "finding_count": len(p.findings)}
            note: dict[str, object] = {
                "level": "note",
                "message": {"text": f"{p.key}: {more}"},
                "properties": count,
            }
            cut.append(note)
        for f in listed:
            if f.member is None:
                where: dict[str, object] = {"uri": path, "index": 0}
            else:
                if f.member not in members:
                    members[f.member] = len(artifacts)
                    artifacts.append({"location": {"uri": f.member}, "parentIndex": 0})
                where = {"uri": f.member, "index": members[f.member]}
            results.append(_result(p, f, where))
        if not p.findings and p.outcome is Outcome.UNANALYZABLE:
            results.append(_note_result(p, {"uri": path, "index": 0}))
    rules = [{"id": r, "shortDescription": {"text": t}} for r, t in _RULES.items()]
    driver = {"name": "LoaderLens", "version": __version__, "rules": rules}
    run: dict[str, object] = {"tool": {"driver": driver}, "artifacts": artifacts}
    if cut:
        run["invocations"] = [{"executionSuccessful": True, "toolExecutionNotifications": cut}]
    run["results"] = results
    return json.dumps({"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}, indent=2)
