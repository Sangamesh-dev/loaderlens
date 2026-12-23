import { useEffect, useRef } from "preact/hooks";
import type { Finding, OpRow, ProfileVerdict, VerdictVector } from "./types";
import { calleeOf, keyFinding, severityBadge } from "./headline";
import { pillPrimary, withOpcodeNames } from "./pills";
import { Cross } from "./Icon";

export interface Selected { verdict: ProfileVerdict; finding: Finding }

const same = (a: Finding, b: Finding) =>
  a.module === b.module && a.name === b.name && a.pos === b.pos && a.member === b.member && a.via === b.via;

function Op({ op }: { op: OpRow }) {
  if ("skipped" in op) return <tr class="op-skip"><td colSpan={4}>{op.skipped} ops skipped</td></tr>;
  const names = op.role.includes("global"), invokes = op.role.includes("invoke");
  return (
    <tr class={`${names ? "op-global" : ""} ${invokes ? "op-invoke" : ""}`}>
      <td class="mono num">{op.pos}</td><td class="mono">{op.name}</td><td class="mono arg">{op.arg}</td>
      <td class="role">{names && <span>names the callable</span>}{invokes && <span>invokes it</span>}</td>
    </tr>
  );
}

export function FindingDetail({ vector, sel }: { vector: VerdictVector; sel: Selected }) {
  const { finding: f, verdict: v } = sel;
  const ops = f.ops_window ?? [], chain = f.resolution_chain ?? [];
  const missing = <p class="where">Opcode detail was not recorded for this finding. LoaderLens keeps
    it for the first findings of a loader (200 at most), sinks first.</p>;
  return (
    <div class="drawer-body">
      <section>
        <h3>Why this verdict</h3>
        <p>{f.why}</p>
        <p>{withOpcodeNames(v.why ?? "")}</p>
      </section>

      <section>
        <h3>How the callable was resolved</h3>
        {chain.length === 0 ? missing : (
          <ol class="chain">
            {chain.map((s, i) => "skipped" in s
              ? <li key={i} class="where">{s.skipped} earlier steps skipped</li>
              : (
                <li key={i}>
                  <div class="mono">{s.expr}{s.result != null && <span class="gives"> gives {s.result}</span>}</div>
                  <div class="where">{s.cls.replace(/_/g, " ")} at byte {s.pos}</div>
                  {s.source && <div class="where cite">{s.source}</div>}
                </li>
              ))}
          </ol>
        )}
      </section>

      <section>
        <h3>Opcodes{f.member ? <> in <span class="mono">{f.member}</span></> : null}</h3>
        {ops.length === 0 ? missing : (
          <div class="tablewrap">
            <table class="ops">
              <thead><tr><th>Byte</th><th>Opcode</th><th>Argument</th><th>Role</th></tr></thead>
              <tbody>{ops.map((op, i) => <Op key={i} op={op} />)}</tbody>
            </table>
          </div>
        )}
      </section>

      <section>
        <h3>What each loader does</h3>
        <ul class="loaders">
          {vector.verdicts.map((p) => {
            const hit = p.findings.some((x) => same(x, f));
            const verb = f.via === "GLOBAL" ? "Imports it" : "Runs it";
            const key = keyFinding(p);
            return (
              <li key={p.key}>
                <div class="loader-head">
                  <span class="mono">{p.row}@{p.version} {p.mode}</span>
                  <span class={`badge ${hit ? "danger" : severityBadge(p.severity)}`}>
                    {hit ? verb : pillPrimary(p.effect, p.outcome, key && calleeOf(key))}</span>
                </div>
                <div class="where">{withOpcodeNames(p.why ?? p.notes[0] ?? "")}</div>
                {!hit && p.more && <div class="where">{p.more}: this one may be among them.</div>}
              </li>
            );
          })}
        </ul>
      </section>
    </div>
  );
}

// A native modal dialog: the page behind it is inert, Esc closes it, and focus returns to the row's
// button. `sel` is kept while it slides out, so the panel does not empty before it is gone.
export function Drawer(
  { vector, sel, onClose }: { vector: VerdictVector; sel: Selected | null; onClose: () => void },
) {
  const ref = useRef<HTMLDialogElement>(null);
  const last = useRef<Selected | null>(null);
  if (sel) last.current = sel;
  const shown = sel ?? last.current;

  useEffect(() => {
    if (!sel || !ref.current) return;
    ref.current.showModal();
    ref.current.scrollTop = 0;
  }, [sel]);

  // Tab from the last control would leave for the browser's own UI; keep it in the drawer.
  function trap(e: KeyboardEvent) {
    if (e.key !== "Tab" || !ref.current) return;
    const stops = Array.from(ref.current.querySelectorAll<HTMLElement>("button, [tabindex='0']"));
    const at = stops.indexOf(document.activeElement as HTMLElement);
    e.preventDefault();
    stops[(at + (e.shiftKey ? -1 : 1) + stops.length) % stops.length]?.focus();
  }

  return (
    <dialog ref={ref} class="drawer" aria-labelledby="drawer-title" onClose={onClose} onKeyDown={trap}
      onClick={(e) => { if (e.target === ref.current) ref.current?.close(); }}>
      {shown && (
        <>
          <header class="drawer-head">
            <div>
              <h2 id="drawer-title" class="mono">{calleeOf(shown.finding)}</h2>
              <div class="badgerow">
                <span class={`badge ${severityBadge(shown.verdict.severity)}`}>{shown.verdict.severity}</span>
                <span class="pill">{shown.finding.cls.replace(/_/g, " ")}</span>
                <span class="pill mono">{shown.verdict.key}</span>
              </div>
            </div>
            <button class="btn iconbtn" aria-label="Close" onClick={() => ref.current?.close()}><Cross /></button>
          </header>
          <div class="drawer-scroll" tabIndex={0} role="region" aria-label="Finding detail">
            <FindingDetail vector={vector} sel={shown} />
          </div>
        </>
      )}
    </dialog>
  );
}
