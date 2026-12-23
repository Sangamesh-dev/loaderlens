import { render } from "preact";
import type { Finding, ProfileVerdict, ReportData } from "./types";
import { FindingDetail } from "./Drawer";
import { calleeOf, findingCount, severityBadge, visible } from "./headline";
import { fileName } from "./format";
import { withOpcodeNames } from "./pills";
import { Verdict } from "./tabs/Verdict";

const DETAILED = 10; // findings printed with full evidence per loader: a report can hold thousands

const sink = (f: Finding) => Number(f.cls === "direct_sink" || f.cls === "known_gadget");

function Loader({ p, data }: { p: ProfileVerdict; data: ReportData }) {
  // sinks first: a file must not be able to push its sink's evidence off the list
  const detailed = [...p.findings].sort((a, b) => sink(b) - sink(a)).slice(0, DETAILED);
  const rest = p.findings.length - detailed.length;
  return (
    <section class="pr-loader">
      <h2 class="mono">{p.key}</h2>
      <div class="badgerow">
        <span class={`badge ${severityBadge(p.severity)}`}>{p.severity}</span>
        <span class="pill mono">{p.effect} / {p.outcome}</span>
      </div>
      {p.why && <p>{withOpcodeNames(p.why)}</p>}
      {p.notes.length > 0 && <ul class="lim">{p.notes.map((n, i) => <li key={i}>{withOpcodeNames(n)}</li>)}</ul>}
      {p.findings.length === 0 ? <p class="where">No finding was recorded for this loader.</p> : (
        <>
          <h3>Findings: {findingCount(p).toLocaleString("en-US")}</h3>
          <table>
            <thead><tr><th>Callee</th><th>Class</th><th>Via</th><th>Stream</th><th>Byte</th></tr></thead>
            <tbody>
              {p.findings.map((f, i) => (
                <tr key={i}>
                  <td class="mono">{calleeOf(f)}</td><td>{f.cls.replace(/_/g, " ")}</td><td>{f.via}</td>
                  <td class="mono">{f.member ?? "\u2014"}</td><td class="mono">{f.pos}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {p.more && <p class="where">{p.more}.</p>}
          {detailed.map((f, i) => (
            <div key={i} class="pr-evidence">
              <h3 class="mono">{calleeOf(f)} at byte {f.pos}</h3>
              <FindingDetail vector={data.vector} sel={{ verdict: p, finding: f }} />
            </div>
          ))}
          {rest > 0 && <p class="where">Evidence is printed for {DETAILED} findings of each loader, sinks first. The
            JSON export has what was recorded for the other {rest.toLocaleString("en-US")}.</p>}
        </>
      )}
    </section>
  );
}

export function PrintReport({ data, sample }: { data: ReportData; sample?: boolean }) {
  const { vector } = data;
  return (
    <>
      <header class="pr-head">
        <p class="brand"><span class="lens">Loader</span>Lens report</p>
        {sample && <p><strong>Sample file: a real scan of a bundled harmless test file.</strong></p>}
        <dl class="facts">
          <dt>File</dt><dd class="mono">{visible(fileName(vector))}</dd>
          <dt>SHA-256</dt><dd class="mono">{vector.file_info?.sha256 ?? "not recorded"}</dd>
          <dt>Scanned</dt>
          <dd>{data.scanned_at ? `${data.scanned_at.slice(0, 16).replace("T", " ")} UTC` : "not recorded"}</dd>
          <dt>LoaderLens</dt><dd>{data.version ?? "version not recorded"}</dd>
        </dl>
      </header>
      <Verdict vector={vector} />
      <section class="card pr-limits">
        <h2>What this report does not tell you</h2>
        <ul class="lim">
          <li>The verdicts cover only the loader versions and modes listed here, not any other loader or version.</li>
          <li>LoaderLens looks at what runs while the file loads. It does not judge the weights, or code you run
            afterwards.</li>
          <li>UNANALYZABLE means LoaderLens could not follow the file to the end. It is never a clean result: treat
            the file as unsafe.</li>
        </ul>
      </section>
      {vector.verdicts.map((p) => <Loader key={p.key} p={p} data={data} />)}
    </>
  );
}

let undo: (() => void) | undefined;

// Adds the print-only document and sets the title, which browsers offer as the PDF's file name.
// Both the button and the browser's own print command (beforeprint) come here.
export function preparePrint(data: ReportData, sample?: boolean): void {
  if (undo) return;
  const title = document.title;
  const root = document.createElement("div");
  root.className = "print-root";
  document.body.append(root);
  render(<PrintReport data={data} sample={sample} />, root);
  document.title = `${visible(fileName(data.vector))} \u2014 LoaderLens report`;
  undo = () => {
    render(null, root);
    root.remove();
    document.title = title;
    undo = undefined;
  };
}

export function endPrint(): void {
  undo?.();
}
