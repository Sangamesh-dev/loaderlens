import { useEffect, useRef, useState } from "preact/hooks";
import type { Bench, ReportData } from "./types";
import type { FromWorker, ToWorker } from "./worker-protocol";
import { Shell } from "./Shell";
import { ReportTabs, type TabId } from "./ReportTabs";

const MAX_BYTES = 200 * 1024 * 1024;
const MIN_SHOW = 600; // ms: keep the pipeline on screen long enough to read, even for a 40ms scan
const GITHUB_URL = "https://github.com/loaderlens/loaderlens"; // placeholder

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
type StageKey = (typeof STAGES)[number]["key"];
type StageState = "pending" | "active" | "done";
type Pipe = Record<StageKey, { state: StageState; detail?: string }>;
const PIPE0 = (): Pipe =>
  Object.fromEntries(STAGES.map((s, i) => [s.key, { state: i === 0 ? "active" : "pending" }])) as Pipe;

type Chip = { name: string; size: number; kind: string };
type Status =
  | { k: "idle" }
  | { k: "booting"; msg: string; chip?: Chip }
  | { k: "scanning"; chip?: Chip; pipe: Pipe; live: string }
  | { k: "report"; data: ReportData; name: string; sample: boolean; tab: TabId }
  | { k: "error"; message: string };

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

export function LiveApp() {
  const [status, setStatus] = useState<Status>({ k: "idle" });
  const [dragging, setDragging] = useState(false);
  const [shake, setShake] = useState(false);
  const worker = useRef<Worker | null>(null);
  const bench = useRef<Bench | null>(null);
  const wheel = useRef<string | null>(null);
  const pending = useRef<{ sample: boolean; tab: TabId; chip?: Chip; start: number }>({
    sample: false, tab: "verdict", start: 0,
  });

  useEffect(() => {
    fetch("./bench/results.json").then((r) => (r.ok ? r.json() : null)).then((b) => {
      bench.current = b as Bench | null;
    }).catch(() => undefined);
    fetch("./manifest.json").then((r) => r.json()).then((m) => {
      wheel.current = new URL((m as { wheel: string }).wheel, location.href).href;
    }).catch(() => undefined);

    const w = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
    w.onmessage = (e: MessageEvent<FromWorker>) => {
      const m = e.data;
      if (m.type === "booting") {
        setStatus({ k: "booting", msg: m.msg, chip: pending.current.chip });
      } else if (m.type === "stage") {
        setStatus((s) => {
          const pipe: Pipe = s.k === "scanning" ? { ...s.pipe } : PIPE0();
          if (m.stage === "unpack") {
            pipe.unpack = { state: "done", detail: m.text };
            pipe.decode = { state: "active" };
          } else if (m.stage === "decode") {
            pipe.decode = { state: "done", detail: `${m.ops ?? 0} ops` };
            pipe.vm = { state: "active" };
          } else if (m.stage === "analyze") {
            pipe.vm = { state: "active" };
            pipe.resolver = { state: "active" };
            pipe.profiles = { state: "active" };
          }
          const live = m.stage === "decode" ? `Decoded ${m.ops ?? 0} ops`
            : m.stage === "unpack" ? `Unpacked ${m.text}` : "Analysing";
          return { k: "scanning", chip: pending.current.chip, pipe, live };
        });
      } else if (m.type === "result") {
        const pipe = PIPE0();
        for (const s of STAGES) pipe[s.key] = { state: "done" };
        pipe.decode.detail = `${m.ops} ops`;
        pipe.vm.detail = `${m.calls} call${m.calls === 1 ? "" : "s"}`;
        pipe.profiles.detail = `${m.loaders} loader${m.loaders === 1 ? "" : "s"}`;
        setStatus({ k: "scanning", chip: pending.current.chip, pipe, live: "Verdict ready" });
        const data: ReportData = { vector: JSON.parse(m.vector), bench: bench.current, sarif: m.sarif };
        const show = () =>
          setStatus({ k: "report", data, name: m.name, sample: pending.current.sample, tab: pending.current.tab });
        const wait = prefersReduced() ? 0 : Math.max(0, MIN_SHOW - (Date.now() - pending.current.start));
        wait ? setTimeout(show, wait) : show();
      } else if (m.type === "error") setStatus({ k: "error", message: m.message });
    };
    worker.current = w;
    return () => w.terminate();
  }, []);

  // Move focus to the verdict headline when the report lands (announces the result to AT).
  useEffect(() => {
    if (status.k === "report") {
      const el = document.querySelector<HTMLElement>(".headline");
      el?.focus();
    }
  }, [status.k]);

  function run(name: string, bytes: ArrayBuffer, sample: boolean, tab: TabId, chip?: Chip) {
    if (!wheel.current) {
      setStatus({ k: "error", message: "Build manifest missing \u2014 run scripts/build_site.py." });
      return;
    }
    pending.current = { sample, tab, chip, start: Date.now() };
    setStatus({ k: "scanning", chip, pipe: PIPE0(), live: "Starting scan" });
    const msg: ToWorker = { type: "scan", name, bytes, wheelUrl: wheel.current };
    worker.current?.postMessage(msg, [bytes]);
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
    run(file.name, await file.arrayBuffer(), sample, tab, chip);
  }

  async function onSample(s: Sample, tab: TabId = "verdict") {
    const resp = await fetch("./" + s.file);
    const buf = await resp.arrayBuffer();
    const chip: Chip = { name: s.file.split("/").pop() ?? s.label, size: buf.byteLength, kind: "sample" };
    run(s.label, buf, true, tab, chip);
  }

  function reset() {
    setStatus({ k: "idle" });
  }

  if (status.k === "report") {
    return (
      <Shell path={status.name} sample={status.sample}>
        <p class="rescan"><button class="btn" onClick={reset}>Scan another file</button></p>
        <ReportTabs data={status.data} initialTab={status.tab} />
      </Shell>
    );
  }

  const busy = status.k === "booting" || status.k === "scanning";

  return (
    <Shell>
      <div class="live">
        {status.k === "idle" && (
          <header class="hero">
            <h1 class="hero-h1">Find hidden code in AI model files</h1>
            <p class="hero-sub">LoaderLens predicts what each real loader (torch, pandas) would
              execute, without running anything.</p>
            <ol class="hero-steps">
              <li><span class="hero-step-n">1</span> Drop a <span class="mono">.pt</span>, <span class="mono">.pkl</span> or <span class="mono">.bin</span> file</li>
              <li><span class="hero-step-n">2</span> It's decoded and simulated in your browser</li>
              <li><span class="hero-step-n">3</span> See a per-loader verdict — nothing is executed</li>
            </ol>
            <p class="hero-links">
              <button class="linkbtn" onClick={() => onSample(SAMPLES[1], "compare")}>
                0 misses, 0 false positives, 0 errors vs 6 scanners →
              </button>
              <a class="linkbtn" href={GITHUB_URL} target="_blank" rel="noopener noreferrer">GitHub</a>
              <button class="linkbtn" onClick={() => onSample(SAMPLES[1], "how")}>How it works</button>
            </p>
          </header>
        )}

        {status.k === "scanning" ? (
          <div class="scanstage">
            {status.chip && <FileChip chip={status.chip} />}
            <Pipeline pipe={status.pipe} />
            <p class="visually-hidden" role="status" aria-live="polite">{status.live}</p>
          </div>
        ) : (
          <div
            class={`dropzone${dragging ? " over" : ""}${shake ? " shake" : ""}${busy ? " busy" : ""}`}
            role="button"
            tabIndex={0}
            aria-label="Drop a model file to scan, or press Enter to choose one"
            aria-busy={busy}
            onAnimationEnd={() => setShake(false)}
            onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragging(false);
              void onFile(e.dataTransfer?.files?.[0]);
            }}
            onClick={() => !busy && document.getElementById("file-input")?.click()}
            onKeyDown={(e) => {
              if (!busy && (e.key === "Enter" || e.key === " ")) {
                e.preventDefault();
                document.getElementById("file-input")?.click();
              }
            }}
          >
            {status.k === "booting" ? (
              <>
                {status.chip && <FileChip chip={status.chip} />}
                <p class="dz-status" role="status" aria-live="polite">{status.msg}</p>
                <div class="bootbar" aria-hidden="true"><span /></div>
              </>
            ) : (
              <>
                <svg class="dz-icon" viewBox="0 0 24 24" aria-hidden="true">
                  <path d="M12 16V4M12 4l-4 4M12 4l4 4" class="vd-stroke" />
                  <path d="M4 16v3a1 1 0 001 1h14a1 1 0 001-1v-3" class="vd-stroke" />
                </svg>
                <p class="dz-title">{dragging ? "Release to scan" : "Drop a model file here"}</p>
                <p class="dz-sub">or <span class="dz-link">choose a file</span> · up to 200 MB</p>
              </>
            )}
            <input id="file-input" type="file" tabIndex={-1} class="visually-hidden"
              onChange={(e) => void onFile((e.currentTarget as HTMLInputElement).files?.[0])} />
          </div>
        )}

        {status.k === "error" ? <p class="dz-error" role="alert">{status.message}</p> : null}

        {status.k !== "scanning" && (
          <div class="samples">
            <span class="samples-label">Or try a sample:</span>
            {SAMPLES.map((s) => (
              <button key={s.file} class="btn" disabled={busy} onClick={() => void onSample(s)}>{s.label}</button>
            ))}
          </div>
        )}

        <p class="privacy">{PRIVACY}</p>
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

function Pipeline({ pipe }: { pipe: Pipe }) {
  return (
    <ol class="pipeline" aria-label="Scan pipeline">
      {STAGES.map((s) => {
        const st = pipe[s.key];
        return (
          <li key={s.key} class={`ps-stage ${st.state}`}>
            <span class="ps-dot" aria-hidden="true" />
            <span class="ps-label">{s.label}</span>
            {st.detail && <span class="ps-count mono">{st.detail}</span>}
          </li>
        );
      })}
    </ol>
  );
}
