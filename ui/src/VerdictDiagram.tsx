import type { ProfileVerdict, VerdictVector } from "./types";
import { pillPrimary, withOpcodeNames } from "./pills";
import { basename } from "./format";
import { calleeOf, keyFinding } from "./headline";

type Tone = "danger" | "unan" | "safe";
function tone(p: ProfileVerdict): Tone {
  if (p.effect === "SINK" || p.effect === "UNKNOWN_CALLABLE") return "danger";
  if (p.outcome === "UNANALYZABLE") return "unan";
  return "safe";
}
function callee(p: ProfileVerdict): string | undefined {
  const f = keyFinding(p);
  return f && calleeOf(f);
}
function detail(p: ProfileVerdict): string {
  const f = keyFinding(p);
  if (f) {
    const loc = f.member ? ` in ${f.member}` : "";
    return `via ${f.via} at byte ${f.pos}${loc}`;
  }
  if (p.notes.length) return withOpcodeNames(p.notes[0]);
  return "no findings";
}

const LANE_H = 92; // fixed height fits a 2-line detail and keeps the SVG connectors aligned
const BUS_W = 72;

// The signature visual: the scanned file on the left, one lane per loader path fanning out to its
// verdict pill. Danger lanes are drawn in orange. Stacks vertically on mobile (connectors hidden).
export function VerdictDiagram({ vector }: { vector: VerdictVector }) {
  const ps = vector.verdicts;
  const n = ps.length;
  const h = n * LANE_H;
  const mid = h / 2;
  const cy = (i: number) => i * LANE_H + LANE_H / 2;

  return (
    <div class="vdiagram" style={`--lane-h:${LANE_H}px`}>
      <div class="vd-file" role="img" aria-label={`Scanned file ${basename(vector.path)}, ${n} loader paths`}>
        <svg class="vd-fileicon" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M6 2h8l4 4v16H6z" class="vd-stroke" />
          <path d="M14 2v4h4" class="vd-stroke" />
        </svg>
        <span class="vd-fname mono">{basename(vector.path)}</span>
        <span class="vd-fmeta">{n} loader{n === 1 ? "" : "s"}</span>
      </div>

      <svg class="vd-bus" width={BUS_W} height={h} viewBox={`0 0 ${BUS_W} ${h}`} aria-hidden="true" preserveAspectRatio="none">
        <path class="vd-trunk" d={`M0 ${mid} H ${BUS_W / 2}`} />
        {n > 1 && <path class="vd-trunk" d={`M${BUS_W / 2} ${cy(0)} V ${cy(n - 1)}`} />}
        {ps.map((p, i) => (
          <path key={p.key} class={`vd-branch b-${tone(p)}`} style={`--i:${i}`}
            d={`M${BUS_W / 2} ${cy(i)} H ${BUS_W}`} />
        ))}
      </svg>

      <ul class="vd-lanes">
        {ps.map((p, i) => (
          <li class={`vd-lane l-${tone(p)}`} key={p.key} style={`--i:${i}`}>
            <div class="vd-lane-main">
              <div class="vd-lane-head">
                <span class="vd-loader mono">{p.row}</span>
                <span class="vd-mode mono">{p.mode}</span>
              </div>
              <div class="vd-where mono">{detail(p)}</div>
            </div>
            <div class={`vd-pill t-${tone(p)}`}>
              <span class="pill-primary">{pillPrimary(p.effect, p.outcome, callee(p))}</span>
              <span class="pill-secondary mono">{p.effect} / {p.outcome}</span>
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}
