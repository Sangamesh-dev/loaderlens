"""End-to-end tests for the Pyodide demo site.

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


class _PagesHandler(http.server.SimpleHTTPRequestHandler):
    """Like GitHub project Pages: the site lives under /loaderlens/ and nothing else exists."""

    def send_head(self):
        if not self.path.startswith("/loaderlens/"):
            self.send_error(404)
            return None
        self.path = self.path.removeprefix("/loaderlens")
        return super().send_head()


@pytest.fixture(scope="session")
def base_url():
    if not (DIST / "index.html").exists():
        pytest.skip("site/dist not built; run python scripts/build_site.py first")
    handler = functools.partial(_PagesHandler, directory=str(DIST))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}/loaderlens/"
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
    assert "weights_only=False" in body
    assert "Runs builtins.open" in body  # the SINK lane names the callee
    assert "SINK" in body  # raw effect shown under the pill; T2/T8 execute the builtins.open sink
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
    target = "Drop a model file to scan, or press Enter to choose one"
    for _ in range(12):  # tab past the topbar and landing-hero links to reach the drop zone
        page.keyboard.press("Tab")
        label = page.evaluate(
            "() => document.activeElement && document.activeElement.getAttribute('aria-label')"
        )
        if label == target:
            break
    assert label == target
    outline = page.evaluate("() => getComputedStyle(document.activeElement).outlineStyle")
    assert outline != "none"  # :focus-visible draws a ring


def test_sample_worker_scan_ran(page, base_url):
    # Item 1: the sample is a REAL scan. The verdict-vector diagram only renders from a real
    # VerdictVector the worker produced in-browser, so its lanes prove the scan actually ran.
    page.goto(base_url)
    page.get_by_role("button", name="Benign model (state_dict)").click()
    page.get_by_text("CLEAN").wait_for(timeout=SCAN_TIMEOUT)
    assert "Sample file: a real scan of a bundled harmless test file." in page.inner_text("body")
    page.locator(".vdiagram").wait_for(timeout=5_000)
    assert page.locator(".vd-lane").count() >= 1  # one real lane per loader path


def test_no_horizontal_scroll_at_375(page, base_url):
    # Item 2: the page must never scroll horizontally at 375px, even with the widest tab (Compare).
    page.set_viewport_size({"width": 375, "height": 812})
    page.goto(base_url)
    page.get_by_role("button", name="Malicious canary (STACK_GLOBAL)").click()
    page.get_by_text("CRITICAL").wait_for(timeout=SCAN_TIMEOUT)
    page.get_by_role("tab", name="Compare").click()
    page.get_by_text("Per-tool metrics").wait_for(timeout=5_000)
    scroll_w = page.evaluate("() => document.scrollingElement.scrollWidth")
    assert scroll_w <= 375, f"page scrolls horizontally at 375px (scrollWidth={scroll_w})"


def test_report_renders_basename_only(page, tmp_path):
    # Item 4: the rendered file name is the basename, never a path with separators.
    nested = tmp_path / "deep" / "nested" / "dir"
    nested.mkdir(parents=True)
    canary = _canary(nested, "basename-marker.txt")
    out = tmp_path / "report.html"
    from loaderlens.cli import main as cli_main

    try:
        cli_main(["scan", str(canary), "--html", str(out)])
    except SystemExit:
        pass
    page.goto(out.as_uri())
    page.locator(".path").wait_for(timeout=10_000)
    shown = page.inner_text(".path")
    assert shown == "drop.pt"
    assert "/" not in shown and "\\" not in shown


def test_export_sarif_download(page, base_url):
    # Item 9: Export tab offers a SARIF generated in the worker (no network), valid 2.1.0.
    page.goto(base_url)
    page.get_by_role("button", name="Malicious canary (STACK_GLOBAL)").click()
    page.get_by_text("CRITICAL").wait_for(timeout=SCAN_TIMEOUT)
    page.get_by_role("tab", name="Export").click()
    with page.expect_download() as dl_info:
        page.get_by_role("button", name="Download SARIF").click()
    assert dl_info.value.suggested_filename == "canary.pt.loaderlens.sarif.json"
    import json as _json

    data = _json.loads(Path(dl_info.value.path()).read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["tool"]["driver"]["name"] == "LoaderLens"
    assert data["runs"][0]["results"], "SARIF has no results for the canary"


def test_export_pdf(page, base_url):
    # headless Chromium shows no print dialog: record the button's call, then print with page.pdf()
    page.goto(base_url)
    page.get_by_role("button", name="Malicious canary (STACK_GLOBAL)").click()
    page.get_by_text("CRITICAL").wait_for(timeout=SCAN_TIMEOUT)
    page.get_by_role("tab", name="Export").click()
    before, requests = page.title(), []
    page.on("request", lambda r: requests.append(r.url))
    page.evaluate(
        """() => { window.print = () => {
          const root = document.querySelector('.print-root');
          window.printed = [document.title, root.textContent];
          dispatchEvent(new Event('afterprint'));
        }; }"""
    )
    page.get_by_role("button", name="Export PDF").click()
    title, text = page.evaluate("window.printed")
    assert title == "canary.pt \u2014 LoaderLens report"
    assert all(s in text for s in ("canary.pt", "UTC", "SINK / COMPLETES", "How the callable was"))
    assert re.search(r"SHA-256[0-9a-f]{64}Scanned20\d\d-", text) and "not recorded" not in text
    assert page.pdf().startswith(b"%PDF")
    assert page.title() == before and page.locator(".print-root").count() == 0
    assert not requests


def test_browser_matches_cli_verdict(page, base_url, tmp_path):
    # Parity: the in-browser scan reaches the same exit code the CLI does on the same bytes.
    canary = _canary(tmp_path, "parity-marker.txt")
    from loaderlens.cli import main as cli_main

    cli_exit = cli_main(["scan", str(canary)])  # main() returns the exit code
    assert cli_exit == 1  # canary executes a sink -> exit 1

    page.goto(base_url)
    page.locator("#file-input").set_input_files(str(canary))
    page.get_by_text("CRITICAL").wait_for(timeout=SCAN_TIMEOUT)
    assert f"exit code {cli_exit}" in page.inner_text("body")


def test_sample_scan_shows_real_filename(page, base_url):
    # Item 1: worker scans a file named with the original basename, so the header and the
    # diagram file node both show "canary.pt", not a fixed placeholder.
    page.goto(base_url)
    page.get_by_role("button", name="Malicious canary (STACK_GLOBAL)").click()
    page.get_by_text("CRITICAL").wait_for(timeout=SCAN_TIMEOUT)
    assert page.inner_text(".path") == "canary.pt"
    assert "canary.pt" in page.inner_text(".vd-fname")


def test_dropped_filename_with_spaces(page, base_url, tmp_path):
    # A dropped file keeps its exact name (spaces included) through to the header and diagram node.
    renamed = tmp_path / "x y.pkl"
    renamed.write_bytes(_canary(tmp_path, "space-marker.txt").read_bytes())
    page.goto(base_url)
    page.locator("#file-input").set_input_files(str(renamed))
    page.get_by_text("CRITICAL").wait_for(timeout=SCAN_TIMEOUT)
    assert page.inner_text(".path") == "x y.pkl"
    assert "x y.pkl" in page.inner_text(".vd-fname")


def _scan(page, path) -> None:
    page.locator("#file-input").set_input_files(str(path))
    page.get_by_text("CRITICAL").first.wait_for(timeout=SCAN_TIMEOUT)


def test_browser_json_equals_cli_json(page, base_url, tmp_path):
    # Parity of the whole document: file_info, recommendations, windows and chains included.
    import json

    from loaderlens.report import to_json
    from loaderlens.scan import scan_path

    canary = _canary(tmp_path, "json-parity.txt")
    page.goto(base_url)
    _scan(page, canary)
    page.get_by_role("tab", name="Export").click()
    with page.expect_download() as dl:
        page.get_by_role("button", name="Download JSON").click()
    assert dl.value.suggested_filename == "drop.pt.loaderlens.json"
    got = json.loads(Path(dl.value.path()).read_text(encoding="utf-8"))
    want = json.loads(to_json(scan_path(canary)))
    assert got.pop("path").endswith("drop.pt") and want.pop("path").endswith("drop.pt")
    assert got == want


STORED = """async () => {
  const opfs = [];
  for await (const k of (await navigator.storage.getDirectory()).keys()) opfs.push(k);
  return {
    cookie: document.cookie,
    local: Object.keys(localStorage),
    session: Object.keys(sessionStorage),
    indexedDB: (await indexedDB.databases()).map((d) => d.name),
    caches: await caches.keys(),
    opfs,
    serviceWorkers: (await navigator.serviceWorker.getRegistrations()).length,
  };
}"""


def test_nothing_is_stored_after_a_scan(page, base_url, tmp_path):
    # The privacy page says exactly this. If Pyodide or micropip ever starts caching, this fails
    # and the page must then name what is stored.
    page.goto(base_url)
    _scan(page, _canary(tmp_path, "storage.txt"))
    assert page.evaluate(STORED) == {
        "cookie": "", "local": [], "session": [], "indexedDB": [], "caches": [], "opfs": [],
        "serviceWorkers": 0,
    }  # fmt: skip
    assert page.context.cookies() == []


# Test-only hook: it lives here, not in the site. The next scan message gets a file name with a NUL
# in it, so the real Python code in the worker raises (ValueError: embedded null character).
FAIL_NEXT_SCAN = """() => {
  const send = Worker.prototype.postMessage;
  Worker.prototype.postMessage = function (m, t) {
    Worker.prototype.postMessage = send;
    return send.call(this, { ...m, name: "bad\\u0000name.pt" }, t);
  };
}"""


def test_a_scan_exception_shows_the_failed_state_within_two_seconds(page, base_url, tmp_path):
    canary = _canary(tmp_path, "forced.txt")
    page.goto(base_url)
    _scan(page, canary)  # boots Pyodide, so the timing below is the failure's own
    page.get_by_role("button", name="Scan another file").click()
    page.evaluate(FAIL_NEXT_SCAN)
    page.locator("#file-input").set_input_files(str(canary))
    alert = page.get_by_role("alert")
    alert.wait_for(timeout=2_000)
    text = alert.inner_text()
    assert "Scan failed: treat this file as UNANALYZABLE. Do not load it." in text
    assert "exit code 2" in text and "null" in text  # the Python error, not a boot problem
    page.wait_for_timeout(1_500)
    assert alert.is_visible() and page.locator(".progpanel").count() == 0  # nothing overwrote it
    _scan(page, canary)  # and the next scan works


def test_a_scan_over_budget_shows_the_failed_state_with_the_reason(page, base_url, tmp_path):
    # Hashing a tuple that holds the previous one twice, 60 deep, is 2**60 steps: the worker's
    # budget is what ends this scan, long before the page's 5-minute watchdog.
    from canaries import torch_zip

    from loaderlens.cli import main

    doubling = b"h\x00h\x00\x86q\x000" * 60
    path = torch_zip(tmp_path, b"\x80\x02K\x01q\x000" + doubling + b"}h\x00Ns.", name="deep.pt")
    page.goto(base_url)
    page.locator("#file-input").set_input_files(str(path))
    alert = page.get_by_role("alert")
    alert.wait_for(timeout=SCAN_TIMEOUT)
    text = alert.inner_text()
    assert "Scan failed: treat this file as UNANALYZABLE. Do not load it." in text
    assert "exit code 2" in text and "analysis budget exceeded" in text
    assert main(["scan", str(path)]) == 2  # the browser and the CLI agree
    _scan(page, _canary(tmp_path, "after-budget.txt"))  # and the next scan works


def test_investigation_drawer(page, base_url):
    page.goto(base_url)
    page.get_by_role("button", name="Malicious canary (STACK_GLOBAL)").click()
    page.get_by_text("CRITICAL").wait_for(timeout=SCAN_TIMEOUT)
    page.get_by_role("tab", name="Evidence").click()
    opener = page.get_by_role("button", name="Investigate builtins.open").first
    page.locator(".findings tbody tr").first.locator("td").last.click()  # anywhere on the row
    drawer = page.get_by_role("dialog")
    drawer.wait_for(timeout=2_000)
    text = drawer.inner_text()
    assert "STACK_GLOBAL" in text and "names the callable" in text and "invokes it" in text
    assert "before any callable runs" in text  # T1's reason
    for key in ["Tab"] * 6 + ["Shift+Tab"] * 6:
        page.keyboard.press(key)
        assert page.evaluate("() => !!document.activeElement.closest('dialog')"), key
    page.keyboard.press("Escape")
    drawer.wait_for(state="hidden", timeout=2_000)
    assert opener.evaluate("(el) => el === document.activeElement")


def test_drawer_motion_is_200ms_and_instant_when_reduced(page, base_url):
    page.goto(base_url)
    page.get_by_role("button", name="Malicious canary (STACK_GLOBAL)").click()
    page.get_by_text("CRITICAL").wait_for(timeout=SCAN_TIMEOUT)
    page.get_by_role("tab", name="Evidence").click()
    read = "(el) => getComputedStyle(el).transitionDuration"
    assert page.locator(".drawer").evaluate(read).split(",")[0] == "0.2s"
    page.emulate_media(reduced_motion="reduce")
    assert float(page.locator(".drawer").evaluate(read).split(",")[0].rstrip("s")) < 0.001


def test_drawer_renders_a_hostile_name_as_text(page, tmp_path):
    from loaderlens.cli import main as cli_main

    payload = "</script><img src=x onerror=document.title='pwned'>"
    bad = tmp_path / "x.pkl"
    bad.write_bytes(b"c" + payload.encode() + b"\nx\n)R.")
    out = tmp_path / "x.html"
    cli_main(["scan", str(bad), "--html", str(out)])
    page.goto(out.as_uri())
    page.get_by_role("tab", name="Evidence").click()
    page.locator(".findings tbody .linkbtn").first.click()
    drawer = page.get_by_role("dialog")
    drawer.wait_for(timeout=2_000)
    assert payload in page.locator(".ops").inner_text()
    assert payload in page.locator(".chain").inner_text()
    assert page.locator("img").count() == 0 and page.title() != "pwned"


def test_privacy_page(page, base_url):
    page.goto(base_url)
    page.get_by_role("button", name="Privacy and security").click()
    page.get_by_role("heading", name="Privacy and security").wait_for(timeout=2_000)
    assert "never uploaded" in page.inner_text("body")
    hrefs = page.eval_on_selector_all(".prose a", "(as) => as.map((a) => a.href)")
    # the anchors exist in the documents they point at
    arch = (ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
    assert "## 7. Trust boundaries & the tool's own threat model" in arch
    assert "## Limitations" in (ROOT / "bench" / "RESULTS.md").read_text(encoding="utf-8")
    assert [h.rsplit("/", 1)[1] for h in hrefs] == [
        "ARCHITECTURE.md#7-trust-boundaries--the-tools-own-threat-model",
        "RESULTS.md#limitations",
    ]


CONTRAST = """(el) => {
  const ctx = new OffscreenCanvas(1, 1).getContext("2d", { willReadFrequently: true });
  const lum = (...layers) => {
    for (const c of layers) { ctx.fillStyle = c; ctx.fillRect(0, 0, 1, 1); }
    const [r, g, b] = Array.from(ctx.getImageData(0, 0, 1, 1).data).slice(0, 3)
      .map((v) => v / 255).map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const bg = getComputedStyle(el.closest(".vd-pill")).backgroundColor;
  const [a, b] = [lum(bg), lum(bg, getComputedStyle(el).color)].sort((x, y) => y - x);
  return (a + 0.05) / (b + 0.05);
}"""


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_danger_pill_text_contrast(page, base_url, scheme):
    page.emulate_media(color_scheme=scheme)
    page.goto(base_url)
    page.get_by_role("button", name="Malicious canary (STACK_GLOBAL)").click()
    page.get_by_text("CRITICAL").wait_for(timeout=SCAN_TIMEOUT)
    assert page.locator(".t-danger .pill-primary").first.evaluate(CONTRAST) >= 4.5


def test_drawer_opcode_labels_are_not_clipped_on_a_phone(page, base_url):
    page.set_viewport_size({"width": 375, "height": 812})
    page.goto(base_url)
    page.get_by_role("button", name="Malicious canary (STACK_GLOBAL)").click()
    page.get_by_text("CRITICAL").wait_for(timeout=SCAN_TIMEOUT)
    page.get_by_role("tab", name="Evidence").click()
    page.locator(".findings tbody .linkbtn").first.click()
    wrap = page.locator(".drawer .tablewrap")
    wrap.wait_for(timeout=2_000)
    assert wrap.evaluate("(el) => el.scrollWidth <= el.clientWidth")
