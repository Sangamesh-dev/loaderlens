import { useEffect, useRef, useState } from "preact/hooks";
import type { Bench, ReportData } from "./types";
import type { FromWorker, ToWorker } from "./worker-protocol";
import { Shell } from "./Shell";
import { ReportTabs, type TabId } from "./ReportTabs";
import { parseVector } from "./data";
import { budgetStop, exitCode } from "./headline";
import { GITHUB_BASE } from "./links";
import { Arrow } from "./Icon";
import { Privacy } from "./tabs/Privacy";

const MAX_BYTES = 200 * 1024 * 1024;
const MIN_SHOW = 600; // ms: keep the progress panel on screen long enough to read, even for a 40ms scan
const STEP_MS = 140; // readability floor: each stage stays lit at least this long (brief: ~120ms)
const WATCHDOG = 5 * 60_000; // ms of worker silence after which a scan counts as failed

type Sample = { label: string; file: string };
const SAMPLES: Sample[] = [
  { label: "Malicious canary (STACK_GLOBAL)", file: "samples/canary.pt" },
  { label: "Benign model (state_dict)", file: "samples/benign.pt" },
];

const STAGES = [
  { key: "unpack", label: "Unpack" },
  { key: "decode", label: "Decode" },
  { key: "vm", label: "VM" },
  { key: "resolver", label: "Resolver" },
  { key: "profiles", label: "Profiles" },
  { key: "verdict", label: "Verdict" },
] as const;

type Chip = { name: string; size: number; kind: string };
type Report = { data: ReportData; name: string; sample: boolean; tab: TabId };
type Status =
  | { k: "idle" }
  | { k: "booting"; msg: string; chip?: Chip }
  | { k: "scanning"; chip?: Chip; stageIdx: number; counter: string }
  | { k: "report"; report: Report }
  | { k: "privacy" }
  | { k: "failed"; detail: string } // the scan broke: fail closed, exit code 2
  | { k: "error"; message: string };

type ScanData = { container?: string; ops?: number; calls?: number; loaders?: number };

const PRIVACY = "Your file never leaves your browser. LoaderLens reads its bytes and executes nothing.";
const prefersReduced = () =>
  typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

function fmtSize(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
function kindOf(name: string, type: string): string {
  if (type) return type;
  const dot = name.lastIndexOf(".");
  return dot >= 0 ? name.slice(dot) : "file";
}

// The live counter shown above the track for the active stage. Every value is real (from worker
// events); stages whose data has not arrived yet show a verb, never a fake number.
function counterFor(idx: number, d: ScanData): string {
  switch (STAGES[idx]?.key) {
    case "unpack": return d.container ? `${d.container} unpacked` : "Reading file";
    case "decode": return d.ops != null ? `${d.ops} ops decoded` : "Decoding";
    case "vm": return d.calls != null ? `${d.calls} call${d.calls === 1 ? "" : "s"} found` : "Simulating";
    case "resolver": return d.calls != null ? `${d.calls} callable${d.calls === 1 ? "" : "s"} resolved` : "Resolving";
    case "profiles": return d.loaders != null ? `${d.loaders}/${d.loaders} loaders checked` : "Evaluating";
    default: return "Verdict ready";
  }
}

export function LiveApp() {
  const [status, setStatus] = useState<Status>({ k: "idle" });
  const [dragging, setDragging] = useState(false);
  const [shake, setShake] = useState(false);
  const worker = useRef<Worker | null>(null);
  const bench = useRef<Bench | null>(null);
  const wheel = useRef<string | null>(null);
  const send = useRef<(m: ToWorker) => void>(() => undefined);
  const watchdog = useRef<number | undefined>(undefined);
  const pending = useRef<{ sample: boolean; tab: TabId; chip?: Chip }>({ sample: false, tab: "verdict" });
  // Pacing state: real event data, the finished report (once it arrives), and the display cursor.
  const scan = useRef<{ data: ScanData; report?: Report; start: number; idx: number; started: boolean; timer?: number }>({
    data: {}, start: 0, idx: 0, started: false,
  });

  useEffect(() => {
    fetch("./bench/results.json").then((r) => (r.ok ? r.json() : null)).then((b) => {
      bench.current = b as Bench | null;
    }).catch(() => undefined);
    fetch("./manifest.json").then((r) => r.json()).then((m) => {
      wheel.current = new URL((m as { wheel: string }).wheel, location.href).href;
    }).catch(() => undefined);

    const toReportIfReady = () => {
      const r = scan.current.report;
      if (!r) return; // the verdict is drawn only once the worker's result has arrived
      const wait = prefersReduced() ? 0 : Math.max(0, MIN_SHOW - (Date.now() - scan.current.start));
      scan.current.timer = self.setTimeout(() => setStatus({ k: "report", report: r }), wait);
    };
    // Reveal one stage per STEP_MS so even a sub-100ms scan stays readable; the counts are real.
    const advance = () => {
      const idx = scan.current.idx;
      if (idx >= STAGES.length) { toReportIfReady(); return; }
      setStatus({ k: "scanning", chip: pending.current.chip, stageIdx: idx, counter: counterFor(idx, scan.current.data) });
      scan.current.idx = idx + 1;
      scan.current.timer = self.setTimeout(advance, prefersReduced() ? 0 : STEP_MS);
    };
    const startTicker = () => {
      if (scan.current.started) return;
      scan.current.started = true;
      advance();
    };

    // Stop everything that could still paint "scanning" and drop the worker: after a crash its
    // Pyodide may be unusable, so the next scan gets a new one.
    const fail = (detail: string) => {
      worker.current?.terminate();
      worker.current = null;
      showFailed(detail);
    };
    const showFailed = (detail: string) => {
      clearTimeout(scan.current.timer);
      clearTimeout(watchdog.current);
      setStatus({ k: "failed", detail });
    };
    const watch = () => {
      clearTimeout(watchdog.current);
      watchdog.current = self.setTimeout(() => fail("the scanner stopped responding"), WATCHDOG);
    };
    const onMessage = (m: FromWorker) => {
      if (m.type === "result") clearTimeout(watchdog.current);
      else watch();
      if (m.type === "booting") {
        setStatus({ k: "booting", msg: m.msg, chip: pending.current.chip });
      } else if (m.type === "stage") {
        if (m.stage === "unpack") scan.current.data.container = m.text;
        else if (m.stage === "decode") scan.current.data.ops = m.ops;
        startTicker();
      } else if (m.type === "result") {
        const vector = parseVector(m.vector);
        const over = budgetStop(vector);
        // nothing dangerous was found, but not everything was analysed: no result page for that
        if (over && exitCode(vector) === 2) return showFailed(over);
        const d = scan.current.data;
        d.calls = m.calls; d.loaders = m.loaders; if (d.ops == null) d.ops = m.ops;
        scan.current.report = {
          data: { vector, bench: bench.current, sarif: m.sarif, version: m.version,
            scanned_at: new Date().toISOString() },
          name: m.name, sample: pending.current.sample, tab: pending.current.tab,
        };
        startTicker();
        if (scan.current.idx >= STAGES.length) toReportIfReady(); // ticker already caught up
      } else if (m.type === "error") fail(m.message);
    };
    const start = () => {
      const w = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
      w.onmessage = (e: MessageEvent<FromWorker>) => {
        try {
          onMessage(e.data);
        } catch (err) {
          fail(err instanceof Error ? err.message : String(err));
        }
      };
      w.onerror = (e) => fail(e.message || "the scanner crashed");
      w.onmessageerror = () => fail("the scanner sent an unreadable result");
      return w;
    };
    send.current = (m) => {
      worker.current ??= start();
      watch(); // on every scan: a reused worker can go silent too
      worker.current.postMessage(m, [m.bytes]);
    };
    return () => {
      clearTimeout(scan.current.timer);
      clearTimeout(watchdog.current);
      worker.current?.terminate();
    };
  }, []);

  // Move focus to the verdict headline when the report lands (announces the result to AT).
  useEffect(() => {
    if (status.k === "report" || status.k === "privacy") document.querySelector<HTMLElement>(".headline")?.focus();
  }, [status.k]);

  function run(name: string, bytes: ArrayBuffer, sample: boolean, tab: TabId, chip?: Chip) {
    if (!wheel.current) {
      setStatus({ k: "error", message: "Build manifest missing \u2014 run scripts/build_site.py." });
      return;
    }
    if (scan.current.timer) clearTimeout(scan.current.timer);
    pending.current = { sample, tab, chip };
    scan.current = { data: {}, start: Date.now(), idx: 0, started: false };
    setStatus({ k: "scanning", chip, stageIdx: 0, counter: "Starting scan" });
    const msg: ToWorker = { type: "scan", name, bytes, wheelUrl: wheel.current };
    send.current(msg);
  }

  function reject(message: string) {
    setShake(true);
    setStatus({ k: "error", message });
  }

  async function onFile(file: File | undefined, sample = false, tab: TabId = "verdict") {
    if (!file) return reject("That doesn't look like a file. Drop a model file to scan.");
    if (file.size > MAX_BYTES) {
      return reject(`That file is ${fmtSize(file.size)}. This demo caps at 200 MB \u2014 scan large files with the loaderlens CLI.`);
    }
    const chip: Chip = { name: file.name, size: file.size, kind: kindOf(file.name, file.type) };
    let bytes: ArrayBuffer;
    try {
      bytes = await file.arrayBuffer();
    } catch (err) {
      return setStatus({ k: "failed", detail: `the browser could not read the file (${err})` });
    }
    run(file.name, bytes, sample, tab, chip);
  }

  async function onSample(s: Sample, tab: TabId = "verdict") {
    const buf = await fetch("./" + s.file).then((r) => (r.ok ? r.arrayBuffer() : null)).catch(() => null);
    if (!buf) return reject("The sample could not be downloaded. Check your connection and try again.");
    const chip: Chip = { name: s.file.split("/").pop() ?? s.label, size: buf.byteLength, kind: "sample" };
    run(chip.name, buf, true, tab, chip); // show the real file name, not the menu label
  }

  function reset() {
    setStatus({ k: "idle" });
  }

  if (status.k === "report") {
    return (
      <Shell path={status.report.name} sample={status.report.sample}>
        <div class="report-enter">
          <p class="rescan"><button class="btn" onClick={reset}>Scan another file</button></p>
          <ReportTabs data={status.report.data} sample={status.report.sample} initialTab={status.report.tab} />
        </div>
      </Shell>
    );
  }

  if (status.k === "privacy") {
    return <Shell><Privacy onBack={reset} /></Shell>;
  }

  const busy = status.k === "booting" || status.k === "scanning";

  return (
    <Shell>
      <div class="live">
        <header class={`hero${busy ? " hero--compact" : ""}`}>
          <h1 class="hero-h1">Find hidden code in AI model files</h1>
          <div class="hero-extra">
            <p class="hero-sub">LoaderLens predicts what each real loader (torch, pandas) would
              execute, without running anything.</p>
            <ol class="hero-steps">
              <li><span class="hero-step-n">1</span> Drop a <span class="mono">.pt</span>, <span class="mono">.pkl</span> or <span class="mono">.bin</span> file</li>
              <li><span class="hero-step-n">2</span> It's decoded and simulated in your browser</li>
              <li><span class="hero-step-n">3</span> See a per-loader verdict — nothing is executed</li>
            </ol>
            <p class="hero-links">
              <button class="linkbtn" onClick={() => onSample(SAMPLES[1], "compare")}>
                0 misses, 0 false positives, 0 errors on our 33-sample benchmark (vs 4 other scanners) <Arrow />
              </button>
              <a class="linkbtn" href={GITHUB_BASE} target="_blank" rel="noopener noreferrer">GitHub</a>
              <button class="linkbtn" onClick={() => onSample(SAMPLES[1], "how")}>How it works</button>
            </p>
          </div>
        </header>

        {busy ? (
          <ProgressPanel status={status} />
        ) : (
          <div
            class={`dropzone${dragging ? " over" : ""}${shake ? " shake" : ""}`}
            role="button"
            tabIndex={0}
            aria-label="Drop a model file to scan, or press Enter to choose one"
            onAnimationEnd={() => setShake(false)}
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
            <svg class="dz-icon" viewBox="0 0 24 24" aria-hidden="true">
              <path d="M12 16V4M12 4l-4 4M12 4l4 4" class="vd-stroke" />
              <path d="M4 16v3a1 1 0 001 1h14a1 1 0 001-1v-3" class="vd-stroke" />
            </svg>
            <p class="dz-title">{dragging ? "Release to scan" : "Drop a model file here"}</p>
            <p class="dz-sub">or <span class="dz-link">choose a file</span> · up to 200 MB</p>
          </div>
        )}

        <input id="file-input" type="file" hidden
          onChange={(e) => {
            const file = e.currentTarget.files?.[0];
            e.currentTarget.value = ""; // so that choosing the same file again fires a change
            void onFile(file);
          }} />
        {status.k === "failed" ? (
          <div class="card failed" role="alert">
            <p class="failed-title">Scan failed: treat this file as UNANALYZABLE. Do not load it.</p>
            <div class="badgerow">
              <span class="badge unan">UNANALYZABLE</span><span class="pill">exit code 2</span>
            </div>
            <p class="where">Reason: {status.detail.trim().split("\n").pop()?.slice(0, 400)}</p>
          </div>
        ) : null}
        {status.k === "error" ? <p class="dz-error" role="alert">{status.message}</p> : null}

        {!busy && (
          <div class="samples">
            <span class="samples-label">Or try a sample:</span>
            {SAMPLES.map((s) => (
              <button key={s.file} class="btn" onClick={() => void onSample(s)}>{s.label}</button>
            ))}
          </div>
        )}

        <p class="privacy">{PRIVACY}{" "}
          {!busy && <button class="linkbtn" onClick={() => setStatus({ k: "privacy" })}>Privacy and security</button>}</p>
      </div>
    </Shell>
  );
}

function FileChip({ chip }: { chip: Chip }) {
  return (
    <div class="filechip">
      <svg viewBox="0 0 24 24" aria-hidden="true" class="vd-fileicon">
        <path d="M6 2h8l4 4v16H6z" class="vd-stroke" /><path d="M14 2v4h4" class="vd-stroke" />
      </svg>
      <span class="fc-name mono">{chip.name}</span>
      <span class="fc-meta">{fmtSize(chip.size)} · {chip.kind}</span>
    </div>
  );
}

function Check() {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" class="track-check">
      <path d="M5 13l4 4L19 7" fill="none" stroke="currentColor" stroke-width="2.5"
        stroke-linecap="round" stroke-linejoin="round" />
    </svg>
  );
}

function ProgressPanel({ status }: { status: Status }) {
  const booting = status.k === "booting";
  const chip = status.k === "booting" || status.k === "scanning" ? status.chip : undefined;
  const stageIdx = status.k === "scanning" ? status.stageIdx : 0;
  const counter = status.k === "scanning" ? status.counter : status.k === "booting" ? status.msg : "";
  const progress = Math.min(1, stageIdx / (STAGES.length - 1));
  return (
    <div class="progpanel">
      {chip && <FileChip chip={chip} />}
      <div class="prog-counter mono" role="status" aria-live="polite">{counter}</div>
      {booting ? (
        <div class="bootbar" aria-hidden="true"><span /></div>
      ) : (
        <ol class="track" style={`--progress:${progress}`} aria-label="Scan pipeline">
          {STAGES.map((s, i) => {
            const state = i < stageIdx ? "done" : i === stageIdx ? "active" : "pending";
            return (
              <li key={s.key} class={`track-stage ${state}`}>
                <span class="track-node">{state === "done" ? <Check /> : i + 1}</span>
                <span class="track-name">{s.label}</span>
              </li>
            );
          })}
        </ol>
      )}
    </div>
  );
}
