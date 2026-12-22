import { Fragment } from "preact";
import type { Bench, CellStatus, Metric, Sample } from "../types";
import { rate } from "../format";
import { HEADLINE_SENTENCE, INVOCATION, LIMITATIONS } from "../invocation";

const SYM: Record<CellStatus, string> = { detected: "\u2713", clean: "\u2717", error: "\u26a0", unanalyzable: "~" };

type Correct = "correct" | "wrong" | "unanalyzable";
// Colour each matrix cell by whether the tool was RIGHT vs the real-loader ground truth; the symbol
// still shows what the tool itself said. Never colour-only: a title/aria-label states correctness.
function correctness(s: Sample, status: CellStatus): Correct {
  if (status === "unanalyzable") return "unanalyzable";
  const right = s.malicious ? status === "detected" : status === "clean";
  return right ? "correct" : "wrong";
}

// Lower is better for every column except detection (higher is better). Nulls are ignored.
function bestOf(metrics: Metric[], pick: (m: Metric) => number | null, higher: boolean): number | null {
  const xs = metrics.map(pick).filter((x): x is number => x != null);
  if (xs.length === 0) return null;
  return higher ? Math.max(...xs) : Math.min(...xs);
}

function Best({ v, best, children }: { v: number | null; best: number | null; children: preact.ComponentChildren }) {
  const isBest = v != null && best != null && v === best;
  return isBest ? <strong>{children}</strong> : <>{children}</>;
}

export function Compare({ bench }: { bench: Bench | null }) {
  if (!bench)
    return (
      <div class="card">
        <p class="empty">No benchmark data in this report. Re-run with --bench-json to include it.</p>
      </div>
    );
  const tools = bench.tools;
  const ms = tools.map((t) => bench.metrics[t]).filter((m): m is Metric => !!m);
  const best = {
    missed: bestOf(ms, (m) => m.missed_malicious, false),
    fp: bestOf(ms, (m) => m.false_positive_rate_benign_models, false),
    err: bestOf(ms, (m) => m.error_rate, false),
    unan: bestOf(ms, (m) => m.flagged_unanalyzable_malicious, false),
    det: bestOf(ms, (m) => m.detection_rate_malicious, true),
  };

  const cats = new Map<string, Sample[]>();
  for (const s of bench.samples) { const a = cats.get(s.category) ?? []; a.push(s); cats.set(s.category, a); }

  return (
    <div class="cards">
      <div class="card">
        <h2>How LoaderLens compares</h2>
        <p>{HEADLINE_SENTENCE}</p>
      </div>

      <div class="card">
        <h2>Per-tool metrics</h2>
        <div class="tablewrap">
          <table>
            <thead>
              <tr><th>tool</th><th>missed</th><th>FP (benign)</th><th>errors</th><th>unanalyzable</th><th>detection</th></tr>
            </thead>
            <tbody>
              {tools.map((t) => {
                const m = bench.metrics[t];
                if (!m) return null;
                return (
                  <tr key={t} class={t === "loaderlens" ? "row-primary" : undefined}>
                    <td>{t}</td>
                    <td><Best v={m.missed_malicious} best={best.missed}>{m.missed_malicious}/{m.malicious_total}</Best></td>
                    <td><Best v={m.false_positive_rate_benign_models} best={best.fp}>{rate(m.false_positive_rate_benign_models, m.fp_n, m.benign_total)}</Best></td>
                    <td><Best v={m.error_rate} best={best.err}>{rate(m.error_rate, m.error_n, m.cells_total)}</Best></td>
                    <td><Best v={m.flagged_unanalyzable_malicious} best={best.unan}>{m.flagged_unanalyzable_malicious}/{m.malicious_total}</Best></td>
                    <td><Best v={m.detection_rate_malicious} best={best.det}>{rate(m.detection_rate_malicious, m.detected_n, m.malicious_total)}</Best></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <h2>Detection matrix</h2>
        <div class="tablewrap">
          <table class="matrix">
            <thead><tr><th>sample</th><th>truth</th>{tools.map((t) => <th key={t}>{t}</th>)}</tr></thead>
            <tbody>
              {Array.from(cats.entries()).map(([cat, ss]) => (
                <Fragment key={cat}>
                  <tr class="cat-row"><td colSpan={tools.length + 2}>{cat}</td></tr>
                  {ss.map((s) => (
                    <tr key={s.name}>
                      <td class="mono">{s.name}</td>
                      <td>{s.malicious ? "mal" : "benign"}</td>
                      {tools.map((t) => {
                        const c = s.cells.find((cell) => cell.tool === t);
                        if (!c) return <td key={t} class="sym" />;
                        const corr = correctness(s, c.status);
                        return (
                          <td key={t} class={`sym cell-${corr}`} title={corr} aria-label={corr}>{SYM[c.status]}</td>
                        );
                      })}
                    </tr>
                  ))}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
        <p class="where">Colour = right / wrong vs real-loader truth; symbol = what the tool said
          ({"\u2713"} detected {"\u00b7"} {"\u2717"} clean {"\u00b7"} {"\u26a0"} error {"\u00b7"} ~ unanalyzable).</p>
      </div>

      <div class="card">
        <h2>Invocation</h2>
        <div class="tablewrap">
          <table>
            <thead><tr><th>tool</th><th>version</th><th>command / API</th><th>doc citation</th></tr></thead>
            <tbody>
              {INVOCATION.map((r) => (
                <tr key={r.tool}><td>{r.tool}</td><td>{r.version}</td><td class="mono">{r.call}</td><td>{r.cite}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div class="note">
        <strong>Limitations</strong>
        <ul class="lim">{LIMITATIONS.map((l, i) => <li key={i}>{l}</li>)}</ul>
      </div>
    </div>
  );
}
