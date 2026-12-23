"""The single-file HTML report: report.to_html embeds the
verdict (and optional bench) JSON into the built template, escaping "<", ">" and "&" so attacker
strings cannot break out of the <script> block or confuse the HTML tokenizer. The report loads
nothing from the network."""

import json
import re
from datetime import UTC, datetime
from pathlib import Path

from canaries import clean_state_dict, torch_zip

from loaderlens import __version__
from loaderlens.report import to_html, to_json
from loaderlens.scan import scan_path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "src" / "loaderlens" / "data" / "report_template.html"

# Minimal template so the escaping/XSS tests do not depend on the built asset.
MINI = (
    '<!doctype html><script type="application/json" '
    'id="loaderlens-data">__LOADERLENS_DATA__</script>'
)


def _raw_global_call(module: str, name: str, path: Path) -> Path:
    # protocol-0 GLOBAL <module>\n<name>\n, EMPTY_TUPLE, REDUCE, STOP: calls module.name()
    path.write_bytes(b"c" + module.encode() + b"\n" + name.encode() + b"\n)R.")
    return path


def test_html_embeds_the_vector_json(tmp_path: Path) -> None:
    p = _raw_global_call("os", "system", tmp_path / "x.pkl")
    v = scan_path(p)
    html = to_html(v, template=MINI)
    block = re.search(r'id="loaderlens-data">(.*?)</script>', html, re.S)
    assert block, "data block present"
    data = json.loads(block.group(1))
    assert data["vector"] == json.loads(to_json(v))
    assert data["bench"] is None and data["sarif"] is None


def test_real_template_report_has_no_network_references(tmp_path: Path) -> None:
    p = _raw_global_call("os", "system", tmp_path / "x.pkl")
    html = to_html(scan_path(p))  # default = the built template
    for pat in (r'src\s*=\s*["\']https?:', r'href\s*=\s*["\']https?:', r'url\(\s*["\']?https?:'):
        assert not re.search(pat, html, re.I), f"network reference matched {pat}"


def test_xss_module_name_is_only_escaped(tmp_path: Path) -> None:
    payload = "</script><img src=x onerror=alert(1)>"
    p = _raw_global_call(payload, "x", tmp_path / "x.pkl")
    v = scan_path(p)
    reached = any(f.module == payload for pv in v.verdicts for f in pv.findings)
    assert reached, "payload reached a finding"
    html = to_html(v, template=MINI)
    assert payload not in html  # never verbatim: a raw "<" would feed the HTML tokenizer
    # present only as \\uXXXX-escaped JSON, never verbatim
    assert "\\u003c/script\\u003e\\u003cimg src=x onerror=alert(1)\\u003e" in html


def test_xss_payload_in_the_window_and_the_chain_is_only_escaped(tmp_path: Path) -> None:
    payload = "</script><img src=x onerror=alert(1)>"
    v = scan_path(_raw_global_call(payload, "x", tmp_path / "x.pkl"))
    (f, *_) = next(p for p in v.verdicts if p.findings).findings
    assert payload in str(f.ops_window) and payload in str(f.resolution_chain)
    block = _block(to_html(v, template=MINI))
    assert "<" not in block and ">" not in block
    doc = json.loads(block)["vector"]["verdicts"]
    assert payload in next(p for p in doc if p["findings"])["findings"][0]["why"]


def test_template_is_under_400kb() -> None:
    assert TEMPLATE.exists(), "run scripts/build_ui.py"
    assert TEMPLATE.stat().st_size < 400 * 1024, TEMPLATE.stat().st_size


def test_bench_json_is_embedded_when_provided(tmp_path: Path) -> None:
    p = _raw_global_call("os", "system", tmp_path / "x.pkl")
    v = scan_path(p)
    bench = {"samples": [], "metrics": {}, "tools": []}
    html = to_html(v, bench=bench, template=MINI)
    block = re.search(r'id="loaderlens-data">(.*?)</script>', html, re.S)
    assert block
    data = json.loads(block.group(1))
    assert data["bench"] == bench


def _block(html: str) -> str:
    m = re.search(r'id="loaderlens-data">(.*?)</script>', html, re.S)
    assert m, "data block present"
    return m.group(1)


def test_double_escaped_script_state_cannot_swallow_closing_tag(tmp_path: Path) -> None:
    # "<!--<script>" flips the HTML tokenizer into script-data-double-escaped state, in which a
    # plain </script> no longer ends the block, so the template's own </script> gets swallowed.
    # Escaping only "</" does not stop it: the invariant is that the embedded JSON carries no raw
    # "<" or ">" at all, so no tokenizer state can ever be entered.
    for payload in ("<!--<script>", "<!--</script><script>"):
        p = _raw_global_call(payload, "x", tmp_path / "x.pkl")
        v = scan_path(p)
        reached = any(f.module == payload for pv in v.verdicts for f in pv.findings)
        assert reached, f"payload {payload!r} reached a finding"
        block = _block(to_html(v, template=MINI))  # block ends at the template's own </script>
        assert "<" not in block and ">" not in block, payload
        data = json.loads(block)  # round-trips through json.loads of the extracted block
        mods = [f["module"] for pv in data["vector"]["verdicts"] for f in pv["findings"]]
        assert payload in mods, payload


def test_double_escaped_payload_leaves_app_structure_intact(tmp_path: Path) -> None:
    p = _raw_global_call("<!--<script>", "x", tmp_path / "x.pkl")
    html = to_html(scan_path(p))  # the real built template
    block = _block(html)
    assert "<" not in block and ">" not in block
    assert '<div id="app">' in html  # the app root survives after the data block
    for label in ("Verdict", "Evidence", "Compare", "How it works", "Export"):
        assert label in html, label  # all 5 tab labels (compiled into the bundle) survive


def test_html_says_which_version_scanned_and_when(tmp_path: Path) -> None:
    # the printed report's header needs both
    v = scan_path(torch_zip(tmp_path, clean_state_dict()))
    data = json.loads(_block(to_html(v, template=MINI)))
    assert data["version"] == __version__
    age = datetime.now(UTC) - datetime.fromisoformat(data["scanned_at"])
    assert 0 <= age.total_seconds() < 60
