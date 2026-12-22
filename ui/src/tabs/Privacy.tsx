import { GITHUB_BASE } from "../links";
import { PYODIDE_VERSION } from "../pyodide";
import { Arrow } from "../Icon";

// Every statement here is held by tests/e2e/test_site.py (requests, storage). Change them together.
export function Privacy({ onBack }: { onBack: () => void }) {
  return (
    <div class="card prose">
      <button class="linkbtn" onClick={onBack}><Arrow to="left" /> Back to scanning</button>
      <h1 class="headline" tabIndex={-1}>Privacy and security</h1>

      <h2>Your file</h2>
      <p>Your file is read into this tab's memory and scanned there by a Web Worker, which runs
        LoaderLens on Pyodide (Python in WebAssembly). It is never uploaded, and nothing inside it
        is executed. An automated browser test drops a marked file and fails if the marker shows up
        in any request.</p>
      <p>The file and its results are gone when you close or reload the tab.</p>

      <h2>Requests this site makes</h2>
      <ul>
        <li>To this site: the page, its scripts and fonts, the scanner package, the sample files
          and the benchmark results.</li>
        <li>To cdn.jsdelivr.net: Pyodide {PYODIDE_VERSION}, on your first scan. Like any CDN,
          jsDelivr sees your IP address and browser details. It does not see your file.</li>
      </ul>

      <h2>What is stored</h2>
      <p>No cookies and no analytics. The site writes nothing to local storage, session storage,
        IndexedDB or Cache Storage. Your browser may keep the downloaded site and Pyodide files in
        its normal HTTP cache, as it does for any site.</p>

      <h2>What a result does not tell you</h2>
      <p>LoaderLens models specific loaders and versions. A clean verdict covers those and nothing
        else. Read the{" "}
        <a href={`${GITHUB_BASE}/blob/HEAD/docs/ARCHITECTURE.md#7-trust-boundaries--the-tools-own-threat-model`}
          target="_blank" rel="noopener noreferrer">threat model</a>{" "}and the{" "}
        <a href={`${GITHUB_BASE}/blob/HEAD/bench/RESULTS.md#limitations`}
          target="_blank" rel="noopener noreferrer">benchmark's limitations</a>.</p>
    </div>
  );
}
