import { useEffect, useRef, useState } from "preact/hooks";
import type { Bench, ReportData } from "./types";
import type { FromWorker, ToWorker } from "./worker-protocol";
import { Shell } from "./Shell";
import { ReportTabs } from "./ReportTabs";

const MAX_BYTES = 200 * 1024 * 1024;

type Sample = { label: string; file: string };
const SAMPLES: Sample[] = [
  { label: "Malicious canary (STACK_GLOBAL)", file: "samples/canary.pt" },
  { label: "Benign model (state_dict)", file: "samples/benign.pt" },
];

type Status =
  | { k: "idle" }
  | { k: "booting"; msg: string }
  | { k: "scanning"; name: string }
  | { k: "report"; data: ReportData; name: string; sample: boolean }
  | { k: "error"; message: string };

const PRIVACY = "Your file never leaves your browser. LoaderLens reads its bytes and executes nothing.";

export function LiveApp() {
  const [status, setStatus] = useState<Status>({ k: "idle" });
  const [dragging, setDragging] = useState(false);
  const worker = useRef<Worker | null>(null);
  const bench = useRef<Bench | null>(null);
  const wheel = useRef<string | null>(null);
  const pendingSample = useRef(false);

  useEffect(() => {
    // Same-origin metadata only (no file data): bench for the Compare tab, the wheel filename.
    fetch("./bench/results.json").then((r) => (r.ok ? r.json() : null)).then((b) => {
      bench.current = b as Bench | null;
    }).catch(() => undefined);
    fetch("./manifest.json").then((r) => r.json()).then((m) => {
      // Absolute URL: the worker resolves it from its own chunk location (/assets/), not the page.
      wheel.current = new URL((m as { wheel: string }).wheel, location.href).href;
    }).catch(() => undefined);

    const w = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
    w.onmessage = (e: MessageEvent<FromWorker>) => {
      const m = e.data;
      if (m.type === "booting") setStatus({ k: "booting", msg: m.msg });
      else if (m.type === "scanning") {
        setStatus((s) => (s.k === "report" ? s : { k: "scanning", name: s.k === "scanning" ? s.name : "" }));
      } else if (m.type === "result") {
        const data: ReportData = { vector: JSON.parse(m.vector), bench: bench.current, sarif: null };
        setStatus({ k: "report", data, name: m.name, sample: pendingSample.current });
      } else if (m.type === "error") setStatus({ k: "error", message: m.message });
    };
    worker.current = w;
    return () => w.terminate();
  }, []);

  function run(name: string, bytes: ArrayBuffer, sample: boolean) {
    if (!wheel.current) {
      setStatus({ k: "error", message: "Build manifest missing \u2014 run scripts/build_site.py." });
      return;
    }
    pendingSample.current = sample;
    setStatus({ k: "scanning", name });
    const msg: ToWorker = { type: "scan", name, bytes, wheelUrl: wheel.current };
    worker.current?.postMessage(msg, [bytes]);
  }

  async function onFile(file: File | undefined, sample = false) {
    if (!file) return;
    if (file.size > MAX_BYTES) {
      const mb = (file.size / 1e6).toFixed(0);
      setStatus({ k: "error", message: `That file is ${mb} MB. This demo caps at 200 MB \u2014 scan large files with the loaderlens CLI.` });
      return;
    }
    run(file.name, await file.arrayBuffer(), sample);
  }

  async function onSample(s: Sample) {
    const resp = await fetch("./" + s.file);
    run(s.label, await resp.arrayBuffer(), true);
  }

  function reset() {
    setStatus({ k: "idle" });
  }

  if (status.k === "report") {
    return (
      <Shell path={status.name} sample={status.sample}>
        <p class="rescan"><button class="btn" onClick={reset}>Scan another file</button></p>
        <ReportTabs data={status.data} />
      </Shell>
    );
  }

  const busy = status.k === "booting" || status.k === "scanning";
  return (
    <Shell>
      <div class="live">
        <div
          class={`dropzone${dragging ? " over" : ""}`}
          role="button"
          tabIndex={0}
          aria-label="Drop a model file to scan, or press Enter to choose one"
          aria-busy={busy}
          onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragging(false);
            void onFile(e.dataTransfer?.files?.[0]);
          }}
          onClick={() => document.getElementById("file-input")?.click()}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              document.getElementById("file-input")?.click();
            }
          }}
        >
          {status.k === "booting" ? (
            <p class="dz-status" role="status">{status.msg}</p>
          ) : status.k === "scanning" ? (
            <p class="dz-status" role="status">Scanning {status.name || "your file"}…</p>
          ) : (
            <>
              <p class="dz-title">Drop a model file here</p>
              <p class="dz-sub">or <span class="dz-link">choose a file</span> · up to 200 MB</p>
            </>
          )}
          <input id="file-input" type="file" tabIndex={-1} class="visually-hidden"
            onChange={(e) => void onFile((e.currentTarget as HTMLInputElement).files?.[0])} />
        </div>

        {status.k === "error" ? <p class="dz-error" role="alert">{status.message}</p> : null}

        <div class="samples">
          <span class="samples-label">Or try a sample:</span>
          {SAMPLES.map((s) => (
            <button key={s.file} class="btn" disabled={busy} onClick={() => void onSample(s)}>{s.label}</button>
          ))}
        </div>

        <p class="privacy">{PRIVACY}</p>
      </div>
    </Shell>
  );
}
