import type { VerdictVector } from "../types";
import { dangerousCallCount, exitCode, headline, severityBadge } from "../headline";
import { VerdictDiagram } from "../VerdictDiagram";
import { FileCard } from "./FileCard";

function NotApplicable({ keys }: { keys: string[] }) {
  return <p class="where" style="margin-top:16px">Not applicable here: {keys.join(", ")}</p>;
}

export function Verdict({ vector }: { vector: VerdictVector }) {
  const h = headline(vector);
  const code = exitCode(vector);
  const file = vector.file_info ? <FileCard info={vector.file_info} /> : null;
  const recs = vector.recommendations ?? [];

  if (vector.verdicts.length === 0) {
    return (
      <div class="cards">
        <div class="card">
          <h1 class="headline" tabIndex={-1}>{h.title}</h1>
          <p class="empty">No loader profile applied to this file, so there is nothing to analyze
            (exit code {code}).</p>
          {vector.not_applicable.length > 0 && <NotApplicable keys={vector.not_applicable} />}
        </div>
        {file}
      </div>
    );
  }

  return (
    <div class="cards">
      <div class="card">
        <h1 class={`headline ${h.tone === "danger" ? "danger" : ""}`} tabIndex={-1}>{h.title}</h1>
        <div class="badgerow">
          <span class={`badge ${severityBadge(vector.worst)}`}>{vector.worst}</span>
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
        <VerdictDiagram vector={vector} />
        {vector.not_applicable.length > 0 && <NotApplicable keys={vector.not_applicable} />}
      </div>
      {recs.length > 0 && (
        <div class="card recs">
          <h2>What to do</h2>
          <ul>
            {recs.map((r) => (
              <li key={r.id}>{r.advice}
                {r.sources.map((s) => <div key={s} class="where cite">{s}</div>)}
              </li>
            ))}
          </ul>
        </div>
      )}
      {file}
    </div>
  );
}
