/// <reference lib="webworker" />
import { PYODIDE_BASE, PYODIDE_MJS, PYODIDE_SRI } from "./pyodide";
import type { FromWorker, ToWorker } from "./worker-protocol";

// The scanner runs entirely here, off the main thread. It reads the dropped file's bytes from an
// in-memory buffer, writes them to Pyodide's in-memory FS, and walks the real pipeline stage by
// stage (container -> decode -> analyze), posting each with its real counts. The file is never sent
// anywhere; the only network traffic is the pinned Pyodide runtime (cdn.jsdelivr) and the
// same-origin loaderlens wheel.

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
  // Scan a file named with the ORIGINAL basename so the VerdictVector path (and the UI that renders
  // its basename) show the real name, not a fixed placeholder. The File API already gives a basename;
  // strip any stray separator and fall back if it is empty.
  const safe = name.replace(/[\\/]/g, "_").trim() || "model.bin";
  const fsPath = "/tmp/" + safe;
  pyodide.FS.writeFile(fsPath, new Uint8Array(bytes));
  try {
    await analyze(name, fsPath);
  } finally {
    pyodide.FS.unlink(fsPath); // scans must not pile up in the worker's memory
  }
}

async function analyze(name: string, fsPath: string): Promise<void> {

  // 1. Unpack: real container kind (torch zip vs raw pickle). Keeps _data/_p in Pyodide globals.
  const container: string = await pyodide.runPythonAsync(
    "from pathlib import Path\n" +
      "from loaderlens.containers import open_torch_zip, TorchZip\n" +
      `_p = Path(${JSON.stringify(fsPath)})\n` +
      "try:\n" +
      "    _z = open_torch_zip(_p)\n" +
      "    _data = _z.stream.data if isinstance(_z, TorchZip) else _p.read_bytes()\n" +
      '    _container = "torch zip" if isinstance(_z, TorchZip) else "raw pickle"\n' +
      "except Exception:\n" +
      "    _data = _p.read_bytes()\n" +
      '    _container = "raw pickle"\n' +
      "_container\n",
  );
  post({ type: "stage", stage: "unpack", text: container });

  // 2. Decode: real opcode count of the primary pickle stream.
  const ops: number = await pyodide.runPythonAsync(
    "from loaderlens.decoder import decode\n" +
      "try:\n    _ops = len(decode(_data).ops)\nexcept Exception:\n    _ops = 0\n_ops\n",
  );
  post({ type: "stage", stage: "decode", ops });

  // 3. Analyze: VM + resolver + profiles run inside scan_path; emit its real loader/call counts.
  post({ type: "stage", stage: "analyze" });
  const payload: string = await pyodide.runPythonAsync(
    "import json\n" +
      "from loaderlens import __version__\n" +
      "from loaderlens.scan import scan_path\n" +
      "from loaderlens.report import to_json, to_sarif\n" +
      "_v = scan_path(_p)\n" +
      "json.dumps({\n" +
      '  "vector": to_json(_v),\n' +
      '  "sarif": to_sarif(_v),\n' +
      '  "version": __version__,\n' +
      '  "loaders": len(_v.verdicts),\n' +
      '  "calls": sum(len(x.findings) for x in _v.verdicts),\n' +
      "})\n",
  );
  const r = JSON.parse(payload) as { vector: string; sarif: string; version: string; loaders: number; calls: number };
  post({ type: "result", vector: r.vector, sarif: r.sarif, version: r.version, name, ops, loaders: r.loaders, calls: r.calls });
}

ctx.onmessage = async (e: MessageEvent<ToWorker>) => {
  const m = e.data;
  if (m.type !== "scan") return;
  try {
    if (!installed) await boot(m.wheelUrl);
    await scan(m.name, m.bytes);
  } catch (err) {
    post({ type: "error", message: err instanceof Error ? err.message : String(err) });
  }
};
