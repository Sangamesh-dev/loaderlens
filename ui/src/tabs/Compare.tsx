import { Fragment } from "preact";
import type { Bench, CellStatus } from "../types";
import { rate } from "../format";
import { HEADLINE_SENTENCE, INVOCATION, LIMITATIONS } from "../invocation";

const SYM: Record<CellStatus, string> = { detected: "\u2713", clean: "\u2717", error: "\u26a0", unanalyzable: "~" };
const SYMCLASS: Record<CellStatus, string> = {
  detected: "sym-detected", clean: "sym-clean", error: "sym-error", unanalyzable: "sym-unan",
};

export function Compare({ bench }: { bench: Bench | null }) {
  if (!bench)
    return (
      <div class="card">
        <p class="empty">No benchmark data in this report. Re-run with --bench-json to include it.</p>
      </div>
    );
  const tools = bench.tools;
  const cats = new Map<string, typeof bench.samples>();
  for (const s of bench.samples) { const a = cats.get(s.category) ?? []; a.push(s); cats.set(s.category, a); }

  return (
    <div class="cards">
      <div class="card">
        <h2>How LoaderLens compares</h2>
        <p>{HEADLINE_SENTENCE}</p>
      </div>

      <div class="card">
        <h2>Per-tool metrics</h2>
        <table>
          <thead>
            <tr><th>tool</th><th>detection</th><th>missed</th><th>unanalyzable</th><th>FP (benign)</th><th>errors</th></tr>
          </thead>
          <tbody>
            {tools.map((t) => {
              const m = bench.metrics[t];
              if (!m) return null;
              return (
                <tr key={t}>
                  <td>{t}</td>
                  <td>{rate(m.detection_rate_malicious, m.detected_n, m.malicious_total)}</td>
                  <td>{m.missed_malicious}/{m.malicious_total}</td>
                  <td>{m.flagged_unanalyzable_malicious}/{m.malicious_total}</td>
                  <td>{rate(m.false_positive_rate_benign_models, m.fp_n, m.benign_total)}</td>
                  <td>{rate(m.error_rate, m.error_n, m.cells_total)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <div class="card">
        <h2>Detection matrix</h2>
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
                      return <td key={t} class={`sym ${c ? SYMCLASS[c.status] : ""}`} title={c ? c.status : ""}>{c ? SYM[c.status] : ""}</td>;
                    })}
                  </tr>
                ))}
              </Fragment>
            ))}
          </tbody>
        </table>
        <p class="where">Key: {"\u2713"} detected {"\u00b7"} {"\u2717"} clean {"\u00b7"} {"\u26a0"} error {"\u00b7"} ~ unanalyzable</p>
      </div>

      <div class="card">
        <h2>Invocation</h2>
        <table>
          <thead><tr><th>tool</th><th>version</th><th>command / API</th><th>doc citation</th></tr></thead>
          <tbody>
            {INVOCATION.map((r) => (
              <tr key={r.tool}><td>{r.tool}</td><td>{r.version}</td><td class="mono">{r.call}</td><td>{r.cite}</td></tr>
            ))}
          </tbody>
        </table>
      </div>

      <div class="note">
        <strong>Limitations</strong>
        <ul class="lim">{LIMITATIONS.map((l, i) => <li key={i}>{l}</li>)}</ul>
      </div>
    </div>
  );
}
