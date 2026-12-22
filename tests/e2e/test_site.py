"""End-to-end tests for the Pyodide demo site (PLAN Task 11, Step 3).

Deselected by default (marker ``e2e``); run with ``pytest -m e2e`` after building the site:

    python scripts/build_site.py
    .venv/Scripts/python -m pytest -q -m e2e

These drive a real Chromium (Playwright) against ``site/dist`` served locally. The scan runs in
Pyodide, which loads from cdn.jsdelivr.net, so these tests DO use the network (unlike the rest of
the suite). The privacy test asserts the dropped file's bytes never leave the browser's origin.
"""

from __future__ import annotations

import functools
import http.server
import re
import sys
import threading
import urllib.parse
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DIST = ROOT / "site" / "dist"
sys.path.insert(0, str(ROOT / "tests"))

pytestmark = pytest.mark.e2e

SCAN_TIMEOUT = 90_000  # ms; first scan boots Pyodide (~10 MB) and installs the wheel


def _canary(tmp_path: Path, marker: str) -> Path:
    """A torch-zip whose data.pkl reaches builtins.open via STACK_GLOBAL (benign canary)."""
    from canaries import canary_reduce, torch_zip

    return torch_zip(tmp_path, canary_reduce(Path(marker), via="STACK_GLOBAL"), name="drop.pt")


@pytest.fixture(scope="session")
def base_url():
    if not (DIST / "index.html").exists():
        pytest.skip("site/dist not built; run python scripts/build_site.py first")
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(DIST))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()


@pytest.fixture(scope="session")
def browser():
    pw = pytest.importorskip("playwright.sync_api")
    with pw.sync_playwright() as p:
        b = p.chromium.launch()
        try:
            yield b
        finally:
            b.close()


@pytest.fixture
def page(browser):
    ctx = browser.new_context()
    pg = ctx.new_page()
    try:
        yield pg
    finally:
        ctx.close()


def test_sample_canary_critical(page, base_url):
    page.goto(base_url)
    page.get_by_role("button", name="Malicious canary (STACK_GLOBAL)").click()
    page.get_by_text("CRITICAL").wait_for(timeout=SCAN_TIMEOUT)
    body = page.inner_text("body")
    assert "CRITICAL" in body
    assert "exit code 1" in body
    assert "T2 weights_only=False" in body
    assert "SINK" in body  # T2/T8 execute the builtins.open sink
    assert "SAMPLE FILE" in body


def test_sample_benign_clean(page, base_url):
    page.goto(base_url)
    page.get_by_role("button", name="Benign model (state_dict)").click()
    page.get_by_text("CLEAN").wait_for(timeout=SCAN_TIMEOUT)
    body = page.inner_text("body")
    assert "CLEAN" in body
    assert "exit code 0" in body


def test_drop_canary_via_file_input(page, base_url, tmp_path):
    canary = _canary(tmp_path, "drop-marker.txt")
    page.goto(base_url)
    page.locator("#file-input").set_input_files(str(canary))
    page.get_by_text("CRITICAL").wait_for(timeout=SCAN_TIMEOUT)
    assert "SINK" in page.inner_text("body")


def test_privacy_file_never_leaves_origin(page, base_url, tmp_path):
    # Unique marker baked into the file's bytes; if any request smuggled the file out, it appears.
    marker = "PRIVACYCANARY7F3A9B2E"
    canary = _canary(tmp_path, marker + ".txt")
    assert marker.encode() in canary.read_bytes()

    requests: list = []
    page.on("request", lambda r: requests.append((r.url, r.method, r.post_data)))

    page.goto(base_url)
    page.locator("#file-input").set_input_files(str(canary))
    page.get_by_text("CRITICAL").wait_for(timeout=SCAN_TIMEOUT)

    allowed = {urllib.parse.urlparse(base_url).netloc, "cdn.jsdelivr.net"}
    saw_cdn = False
    for url, _method, post_data in requests:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme in ("blob", "data"):
            # In-browser only (verified Pyodide loader runs from a blob); never hits the network.
            continue
        host = parsed.netloc
        assert host in allowed, f"request left the origin: {url}"
        saw_cdn = saw_cdn or host == "cdn.jsdelivr.net"
        assert marker not in url, f"file marker leaked in a URL: {url}"
        if post_data is not None:
            assert marker not in post_data, "file marker leaked in a request body"
    assert saw_cdn, "Pyodide never loaded from cdn.jsdelivr.net (did the scan run?)"


def test_html_report_corrupt_shows_error_not_sample(page, tmp_path):
    canary = _canary(tmp_path, "report-marker.txt")
    out = tmp_path / "report.html"
    from loaderlens.cli import main as cli_main

    try:
        cli_main(["scan", str(canary), "--html", str(out)])
    except SystemExit:
        pass
    assert out.exists()

    html = out.read_text(encoding="utf-8")
    corrupt = re.sub(
        r'(<script[^>]*id="loaderlens-data"[^>]*>).*?(</script>)',
        r"\1{ not valid json \2",
        html,
        count=1,
        flags=re.S,
    )
    assert corrupt != html, "could not find the embedded data script to corrupt"
    bad = tmp_path / "corrupt.html"
    bad.write_text(corrupt, encoding="utf-8")

    page.goto(bad.as_uri())
    page.get_by_text("Report data is missing or corrupt").wait_for(timeout=10_000)
    body = page.inner_text("body")
    assert "Report data is missing or corrupt" in body
    assert "SAMPLE FILE" not in body  # the sample must never appear in place of corrupt data


def test_dropzone_keyboard_focus_visible(page, base_url):
    page.goto(base_url)
    page.keyboard.press("Tab")  # colour-theme button (first control)
    page.keyboard.press("Tab")  # drop zone
    label = page.evaluate(
        "() => document.activeElement && document.activeElement.getAttribute('aria-label')"
    )
    assert label == "Drop a model file to scan, or press Enter to choose one"
    outline = page.evaluate("() => getComputedStyle(document.activeElement).outlineStyle")
    assert outline != "none"  # :focus-visible draws a ring
