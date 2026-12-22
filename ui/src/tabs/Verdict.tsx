import type { ProfileVerdict, VerdictVector } from "../types";
import { dangerousCallCount, exitCode, headline } from "../headline";

function laneClass(p: ProfileVerdict): string {
  if (p.effect === "SINK" || p.effect === "UNKNOWN_CALLABLE") return "l-danger";
  if (p.outcome === "UNANALYZABLE") return "l-unan";
  return "l-safe";
}
function pillClass(p: ProfileVerdict): string {
  if (p.effect === "SINK" || p.effect === "UNKNOWN_CALLABLE") return "danger";
  if (p.outcome === "UNANALYZABLE") return "unan";
  return "safe";
}
function where(p: ProfileVerdict): string {
  if (p.findings.length) {
    const f = p.findings[0];
    const loc = f.member ? ` in ${f.member}` : "";
    return `${f.module}.${f.name} via ${f.via} at byte ${f.pos}${loc}`;
  }
  if (p.notes.length) return p.notes[0];
  return "no findings";
}

function NotApplicable({ keys }: { keys: string[] }) {
  return <p class="where" style="margin-top:16px">Not applicable here: {keys.join(", ")}</p>;
}

export function Verdict({ vector }: { vector: VerdictVector }) {
  const h = headline(vector);
  const code = exitCode(vector);
  const badgeCls = h.tone === "danger" ? "danger" : h.tone === "warn" ? "unan" : "safe";

  if (vector.verdicts.length === 0) {
    return (
      <div class="card">
        <h1 class="headline">{h.title}</h1>
        <p class="empty">No loader profile applied to this file, so there is nothing to analyze
          (exit code {code}).</p>
        {vector.not_applicable.length > 0 && <NotApplicable keys={vector.not_applicable} />}
      </div>
    );
  }

  return (
    <div class="cards">
      <div class="card">
        <h1 class={`headline ${h.tone === "danger" ? "danger" : ""}`}>{h.title}</h1>
        <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
          <span class={`badge ${badgeCls}`}>{vector.worst}</span>
          <span class="pill">exit code {code}</span>
        </div>
        <div class="statrow">
          <div class="stat"><span class="n">{vector.verdicts.length}</span>
            <span class="k">loaders checked</span></div>
          <div class="stat"><span class="n">{dangerousCallCount(vector)}</span>
            <span class="k">dangerous calls</span></div>
          <div class="stat"><span class="n">0</span>
            <span class="k">code executed during scan</span></div>
        </div>
      </div>
      <div class="card">
        <h2>Per-loader verdict</h2>
        {vector.verdicts.map((p) => (
          <div class={`lane ${laneClass(p)}`} key={p.key}>
            <div><span class="loader">{p.row}</span> <span class="where">{p.mode}</span></div>
            <div class="where">{where(p)}</div>
            <div class="pill-cell"><span class={`badge ${pillClass(p)}`}>{p.effect} / {p.outcome}</span></div>
          </div>
        ))}
        {vector.not_applicable.length > 0 && <NotApplicable keys={vector.not_applicable} />}
      </div>
    </div>
  );
}
