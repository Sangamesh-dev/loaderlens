/// <reference lib="webworker" />
import { PYODIDE_BASE, PYODIDE_MJS, PYODIDE_SRI } from "./pyodide";
import type { FromWorker, ToWorker } from "./worker-protocol";

// The scanner runs entirely here, off the main thread. It reads the dropped file's bytes from an
// in-memory buffer, writes them to Pyodide's in-memory FS, and calls loaderlens.scan_path. The file
// is never sent anywhere; the only network traffic is the pinned Pyodide runtime (cdn.jsdelivr) and
// the same-origin loaderlens wheel.

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Pyodide = any;
let pyodide: Pyodide = null;
let installed = false;

const ctx = self as unknown as DedicatedWorkerGlobalScope;
function post(msg: FromWorker): void {
  ctx.postMessage(msg);
}

async function sri(buf: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-384", buf);
  const bytes = new Uint8Array(digest);
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return "sha384-" + btoa(s);
}

async function loadVerifiedPyodide(): Promise<Pyodide> {
  // Fetch the exact pinned loader, verify its SRI, then import the VERIFIED bytes via a blob: URL.
  // Re-importing the remote URL would be a no-op integrity check (fetch-then-refetch TOCTOU), and
  // this worker is not covered by the page's <meta> CSP, so the SRI is the only guard on what runs.
  // indexURL is passed explicitly, so the loader fetches wasm/stdlib/packages from jsDelivr (whose
  // hashes Pyodide then checks against pyodide-lock.json), not relative to this blob.
  const resp = await fetch(PYODIDE_MJS);
  if (!resp.ok) throw new Error(`Could not fetch Pyodide (${resp.status})`);
  const buf = await resp.arrayBuffer();
  const got = await sri(buf);
  if (got !== PYODIDE_SRI) throw new Error(`Pyodide integrity check failed (${got})`);
  const blobUrl = URL.createObjectURL(new Blob([buf], { type: "text/javascript" }));
  try {
    const mod = await import(/* @vite-ignore */ blobUrl);
    return mod.loadPyodide({ indexURL: PYODIDE_BASE });
  } finally {
    URL.revokeObjectURL(blobUrl);
  }
}

async function boot(wheelUrl: string): Promise<void> {
  post({ type: "booting", msg: "Loading scanner, ~10 MB, once\u2026" });
  pyodide = await loadVerifiedPyodide();
  post({ type: "booting", msg: "Installing LoaderLens\u2026" });
  await pyodide.loadPackage("micropip");
  await pyodide.runPythonAsync(
    `import micropip\nawait micropip.install(${JSON.stringify(wheelUrl)}, deps=False)`,
  );
  installed = true;
}

async function scan(name: string, bytes: ArrayBuffer): Promise<void> {
  pyodide.FS.writeFile("/tmp/model.bin", new Uint8Array(bytes));
  const vector: string = await pyodide.runPythonAsync(
    "from pathlib import Path\n" +
      "from loaderlens.scan import scan_path\n" +
      "from loaderlens.report import to_json\n" +
      'to_json(scan_path(Path("/tmp/model.bin")))\n',
  );
  post({ type: "result", vector, name });
}

ctx.onmessage = async (e: MessageEvent<ToWorker>) => {
  const m = e.data;
  if (m.type !== "scan") return;
  try {
    if (!installed) await boot(m.wheelUrl);
    post({ type: "scanning" });
    await scan(m.name, m.bytes);
  } catch (err) {
    post({ type: "error", message: err instanceof Error ? err.message : String(err) });
  }
};
