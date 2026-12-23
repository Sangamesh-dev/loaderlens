#!/usr/bin/env python3
"""Draw the README's SVGs into docs/assets/: banner, pipeline, verdict vector, benchmark chart, each
light and dark.

GitHub blocks fonts inside SVGs, so all text becomes outlines. That needs fonttools and brotli,
which are not project dependencies: run this from a throwaway venv that has them, with the fonts
from `npm ci` in ui/. Values come from a scan of the site's canary sample; a label that no longer
matches the scan stops the build. The chart is drawn from bench/results.json.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from loaderlens.scan import scan_path  # noqa: E402
from loaderlens.verdict import VerdictVector  # noqa: E402

OUT = ROOT / "docs" / "assets"
W = 880  # the README column: 1 unit is about 1 px, so no text below 12.5
FONTS = {
    "sans": "geist/files/geist-latin-400-normal.woff2",
    "bold": "geist/files/geist-latin-600-normal.woff2",
    "mono": "geist-mono/files/geist-mono-latin-400-normal.woff2",
    "monob": "geist-mono/files/geist-mono-latin-600-normal.woff2",
}
THEMES = {
    "light": {
        "bg": "#FFFFFF",
        "panel": "#F6F7F9",
        "line": "#C9CED6",
        "text": "#14161A",
        "muted": "#5A616B",
        "hot": "#FF4F00",
        "hot_text": "#C23E00",
        "ok": "#0C7A4A",
    },
    "dark": {
        "bg": "#0F1115",
        "panel": "#171A21",
        "line": "#3A404B",
        "text": "#F3F5F8",
        "muted": "#A0A6B0",
        "hot": "#FF4F00",
        "hot_text": "#FF6A26",
        "ok": "#27C08A",
    },
}
_fonts: dict[str, TTFont] = {}


def font(name: str) -> TTFont:
    if name not in _fonts:
        _fonts[name] = TTFont(ROOT / "ui/node_modules/@fontsource" / FONTS[name])
    return _fonts[name]


class Svg:
    def __init__(self, theme: str, height: int, title: str, desc: str) -> None:
        self.c = THEMES[theme]
        self.h = height
        self.parts = [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {height}" width="{W}" '
            f'height="{height}" role="img" aria-labelledby="t d">'
            f'<title id="t">{title}</title><desc id="d">{desc}</desc>',
            f'<rect x=".5" y=".5" width="{W - 1}" height="{height - 1}" rx="12" '
            f'fill="{self.c["bg"]}" stroke="{self.c["line"]}"/>',
        ]

    def width(self, s: str, size: float, face: str) -> float:
        f = font(face)
        cmap, hmtx = f.getBestCmap(), f["hmtx"]
        return sum(hmtx[cmap[ord(ch)]][0] for ch in s) * size / f["head"].unitsPerEm

    def text(
        self,
        s: str,
        x: float,
        y: float,
        size: float,
        color: str,
        face: str = "sans",
        anchor: str = "start",
        fit: float | None = None,
    ) -> float:
        f = font(face)
        cmap, hmtx, glyphs = f.getBestCmap(), f["hmtx"], f.getGlyphSet()
        w = self.width(s, size, face)
        if fit is not None and w > fit:
            raise SystemExit(f"{s!r} is {w:.0f} wide, room for {fit:.0f}")
        x -= {"start": 0, "middle": w / 2, "end": w}[anchor]
        k = size / f["head"].unitsPerEm
        pen = SVGPathPen(glyphs, ntos=lambda v: f"{v:.2f}".rstrip("0").rstrip("."))
        for ch in s:
            g = cmap[ord(ch)]
            glyphs[g].draw(TransformPen(pen, (k, 0, 0, -k, x, y)))
            x += hmtx[g][0] * k
        self.parts.append(f'<path fill="{self.c[color]}" d="{pen.getCommands()}"/>')
        return x

    def box(self, x: float, y: float, w: float, h: float, stroke: str = "line") -> None:
        self.parts.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{self.c["panel"]}" '
            f'stroke="{self.c[stroke]}"/>'
        )

    def line(self, d: str, color: str = "muted", width: float = 1.5, extra: str = "") -> None:
        self.parts.append(
            f'<path d="{d}" fill="none" stroke="{self.c[color]}" stroke-width="{width}" '
            f'stroke-linecap="round" stroke-linejoin="round" {extra}/>'
        )

    def arrow(self, x1: float, x2: float, y: float, color: str = "muted") -> None:
        self.line(f"M{x1} {y}H{x2}M{x2 - 4} {y - 4}L{x2} {y}L{x2 - 4} {y + 4}", color)

    def dot(self, x: float, y: float, color: str) -> None:
        self.parts.append(f'<circle cx="{x}" cy="{y}" r="3.5" fill="{self.c[color]}"/>')

    def save(self, name: str) -> None:
        (OUT / name).write_text("".join([*self.parts, "</svg>\n"]), encoding="utf-8", newline="\n")


# 20 x 20 line icons
ICONS = {
    "file": "M5 2h7l4 4v12H5zM12 2v4h4",
    "unpack": "M3 8v9h14V8M10 2v10M6.5 8.5L10 12l3.5-3.5",
    "decode": "M7 5L2 10l5 5M13 5l5 5-5 5",
    "vm": "M3 3h14v4H3zM3 8.5h14v4H3zM3 14h14v4H3z",
    "resolver": "M8.5 3a5.5 5.5 0 1 0 0 11a5.5 5.5 0 1 0 0-11M12.5 12.5L17.5 17.5",
    "profiles": "M3 5h14M3 10h14M3 15h14M7 3v4M13 8v4M6 13v4",
    "verdict": "M3 10h4M7 10L11 4h6M7 10h10M7 10l4 6h6",
}


def scan_canary() -> VerdictVector:
    with tempfile.TemporaryDirectory() as d:
        cmd = [sys.executable, str(ROOT / "scripts/gen_samples.py"), d]
        subprocess.run(cmd, check=True, capture_output=True)
        path = Path(d) / "canary.pt"
        return scan_path(path)


def banner(theme: str) -> None:
    s = Svg(
        theme, 200, "LoaderLens", "See what a model file does in each loader, without running it."
    )
    x = s.text("Loader", 48, 104, 58, "hot", "bold")
    s.text("Lens", x, 104, 58, "text", "bold")
    s.text("See what a model file does in each loader,", 50, 138, 16, "muted")
    s.text("without running it.", 50, 160, 16, "muted")
    # the product's own picture: one file, four loaders, two outcomes
    s.box(566, 82, 44, 36)
    s.line("M580 91h11l5 5v13h-16zM591 91v5h5", "text")
    for i, color in enumerate(("ok", "hot", "hot", "ok")):
        y = 46 + 36 * i
        s.line(f"M640 100V{y}H700", color)
        s.box(700, y - 13, 132, 26, color)
        s.dot(716, y, color)
        s.line(f"M728 {y}H{790 if color == 'hot' else 768}", color)
    s.line("M610 100H640")
    s.save(f"banner-{theme}.svg")


def pipeline(
    theme: str, sink: str, via: str, pos: int, member: str, ops: int, profiles: int
) -> None:
    s = Svg(
        theme,
        330,
        "How LoaderLens analyses a file",
        "Model file, unpack, decode, VM, resolver, profiles, verdict vector. Example: "
        f"{member}, {ops} opcodes, {sink} via {via} at byte {pos}, direct sink, T2 runs it, "
        "T1 blocks it.",
    )
    bw, gap, x0, top = 104, 18, 16, 92
    stages = [
        ("file", "Model file", ("torch zip or", "raw pickle")),
        ("unpack", "Unpack", ("opens the zip", "like the loader")),
        ("decode", "Decode", ("lists opcodes,", "runs nothing")),
        ("vm", "VM", ("simulates the", "pickle stack")),
        ("resolver", "Resolver", ("classifies each", "callable")),
        ("profiles", "Profiles", ("applies each", "loader's rules")),
        ("verdict", "Verdict vector", ("one result", "per loader")),
    ]
    flows = [
        (),
        ("pickle", "stream"),
        ("opcodes",),
        ("call", "effects"),
        ("classified", "callables"),
        ("per-loader", "results"),
    ]
    xs = [x0 + i * (bw + gap) + (0 if i == 0 else 4) for i in range(7)]
    left, right = xs[1] - 9, xs[6] + bw + 9  # the boundary: everything after the file
    s.line(f"M{left} 40H{right}V216H{left}Z", "muted", 1, 'stroke-dasharray="4 4"')
    label = "Static analysis: no import, no load, no execution"
    s.text(label, (left + right) / 2, 28, 13, "text", "sans", "middle")
    for i, (icon, name, desc) in enumerate(stages):
        x = xs[i]
        s.box(x, top, bw, 108)
        s.parts.append(f'<g transform="translate({x + 10} {top + 12})">')
        s.line(ICONS[icon], "text")
        s.parts.append("</g>")
        s.text(name, x + 10, top + 54, 13, "text", "bold", fit=bw - 12)
        for j, row in enumerate(desc):
            s.text(row, x + 10, top + 75 + 17 * j, 12.5, "muted", fit=bw - 11)
        if i:
            s.arrow(xs[i - 1] + bw + 2, x - 2, top + 54)
            mid = (xs[i - 1] + bw + x) / 2
            for j, row in enumerate(flows[i - 1]):
                y = top - 12 - 15 * (len(flows[i - 1]) - 1 - j)
                s.text(row, mid, y, 12.5, "muted", "sans", "middle")
    # the traced example, one step under each stage
    trace = [
        (0, ("canary.pt",)),
        (1, tuple(member.replace("/", "/ ").split())),
        (2, (f"{ops} opcodes",)),
        (3, (sink, f"via {via}", f"@ byte {pos}")),
        (4, ("direct sink",)),
        (5, (f"{profiles} loader", "profiles")),
        (6, ("T2 runs it,", "T1 blocks it")),
    ]
    y = 246
    s.line(f"M{xs[0] + 14} {y}H{xs[6] + 14}", "hot")
    for i, rows in trace:
        s.dot(xs[i] + 14, y, "hot")
        for j, row in enumerate(rows):
            s.text(row, xs[i] + 10, y + 24 + 17 * j, 12.5, "hot_text", "mono", fit=bw + 14)
    s.save(f"pipeline-{theme}.svg")


def verdict_vector(theme: str, size: int, lanes: list[tuple[str, str, str, bool]]) -> None:
    s = Svg(
        theme,
        300,
        "One file, four loaders",
        "; ".join(f"torch {v} {m}: {r}" for v, m, r, _ in lanes),
    )
    s.box(32, 112, 150, 76)
    s.line("M46 134h9l5 5v13h-14zM55 134v5h5", "text")
    s.text("canary.pt", 72, 147, 14, "text", "monob")
    s.text(f"{size} bytes", 72, 166, 12.5, "muted", "mono")
    for i, (version, mode, result, bad) in enumerate(lanes):
        y = 48 + 68 * i
        color = "hot" if bad else "ok"
        s.line(f"M232 150V{y}H278", color)
        s.line(f"M274 {y - 4}L278 {y}L274 {y + 4}", color)
        s.box(282, y - 25, 292, 50)
        s.text(f"torch {version}", 298, y - 4, 14, "text", "bold")
        s.text(mode, 298, y + 14, 12.5, "muted", "mono")
        s.arrow(574, 624, y, color)
        s.box(628, y - 18, 220, 36, color)
        if bad:
            s.line(f"M643 {y - 6}L649 {y + 5}H637ZM643 {y - 2}v3", color, 1.3)
        else:
            s.line(f"M637 {y}a6 6 0 1 0 12 0a6 6 0 1 0-12 0M639 {y + 4}L647 {y - 4}", color, 1.3)
        s.text(result, 660, y + 5, 13.5, "hot_text" if bad else "ok", "bold", fit=180)
    s.line("M182 150H232")
    s.save(f"verdict-vector-{theme}.svg")


TOOLS = {  # README table order
    "loaderlens": "LoaderLens",
    "picklescan": "PickleScan",
    "modelscan": "ModelScan",
    "modelaudit": "modelaudit-picklescan",
    "fickling": "fickling",
}


def benchmark(theme: str, metrics: dict[str, dict[str, int]]) -> None:
    rows = [(name, metrics[tool]) for tool, name in TOOLS.items()]
    mal, ben = rows[0][1]["malicious_total"], rows[0][1]["benign_total"]
    s = Svg(
        theme,
        292,
        "Benchmark: detections and false positives",
        "; ".join(
            f"{name}: {m['detected_n']}/{mal} malicious samples detected"
            + (f", {n} more unanalyzable" if (n := m["flagged_unanalyzable_malicious"]) else "")
            + f", {m['fp_n']}/{ben} benign files flagged"
            for name, m in rows
        ),
    )
    full, xa, xb = 200, 212, 580  # both bars run from 0 to 100% of their group over `full`
    s.text("Malicious samples detected", xa, 38, 14, "text", "bold")
    s.text(f"of {mal}, more is better", xa, 57, 12.5, "muted")
    s.text("Benign files flagged", xb, 38, 14, "text", "bold")
    s.text(f"of {ben}, fewer is better", xb, 57, 12.5, "muted")

    def bar(x: float, y: float, share: float, color: str) -> float:
        w = full * share
        if w:  # square at the baseline, rounded at the data end
            d = f"M{x} {y - 7}h{w - 4:.1f}q4 0 4 4v6q0 4-4 4h-{w - 4:.1f}z"
            s.parts.append(f'<path fill="{s.c[color]}" d="{d}"/>')
        return x + w

    for i, (name, m) in enumerate(rows):
        y = 88 + 36 * i
        s.text(name, 32, y + 4.5, 13, "text", "bold" if i == 0 else "sans", fit=170)
        end = bar(xa, y, m["detected_n"] / mal, "ok")
        label = f"{m['detected_n']}/{mal}"
        if n := m["flagged_unanalyzable_malicious"]:  # an outline, not a detection
            w = full * n / mal
            s.line(f"M{end + 2:.1f} {y - 6.5}h{w - 2.5:.1f}v13h-{w - 2.5:.1f}z", "muted", 1)
            end += w
            label += f" + {n} unanalyzable"
        s.text(label, end + 8, y + 4.5, 12.5, "text", fit=xb - 12 - end - 8)
        end = bar(xb, y, m["fp_n"] / ben, "hot")
        s.text(f"{m['fp_n']}/{ben}", end + 8, y + 4.5, 12.5, "text")
    for x in (xa, xb):
        s.line(f"M{x} 72V248", "line", 1)
    note = "We wrote every sample. Unanalyzable means flagged for review, never reported as clean."
    s.text(note, 32, 274, 12.5, "muted", fit=W - 64)
    s.save(f"benchmark-{theme}.svg")


def main() -> None:
    vector = scan_canary()
    size, by_key = vector.file_info.size, {p.key: p for p in vector.verdicts}
    sinks = {k: p.findings[0] for k, p in by_key.items() if p.findings}
    f = sinks["T2@2.15.0[weights_only=False]"]
    lanes = []
    for key, mode in [
        ("T1@2.15.0[weights_only=True]", "weights_only=True"),
        ("T2@2.15.0[weights_only=False]", "weights_only=False"),
        ("T8@2.5.1[default]", "default (weights_only=False)"),
        ("T8@2.5.1[weights_only=True]", "weights_only=True"),
    ]:
        p = by_key[key]
        bad = p.effect.name == "SINK"
        if not bad and p.outcome.name != "BLOCKED_BY_LOADER":
            raise SystemExit(f"{key}: neither a sink nor blocked")
        g = p.findings[0] if bad else None
        lanes.append((p.version, mode, f"Runs {g.module}.{g.name}" if g else "Blocked", bad))
    if [bad for *_, bad in lanes] != [False, True, True, False] or f.cls != "direct_sink":
        raise SystemExit("the canary's verdicts changed: redraw the diagrams")
    ops = vector.file_info.opcode_count
    metrics = json.loads((ROOT / "bench/results.json").read_text(encoding="utf-8"))["metrics"]
    OUT.mkdir(parents=True, exist_ok=True)
    for theme in THEMES:
        banner(theme)
        pipeline(theme, f"{f.module}.{f.name}", f.via, f.pos, f.member, ops, len(by_key))
        verdict_vector(theme, size, lanes)
        benchmark(theme, metrics)
    print(f"{size} bytes, {ops} opcodes, {f.module}.{f.name} via {f.via} at byte {f.pos}")


if __name__ == "__main__":
    main()
