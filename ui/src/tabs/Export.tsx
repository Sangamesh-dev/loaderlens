import { useState } from "preact/hooks";
import type { ReportData } from "../types";

function download(name: string, text: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function Export({ data }: { data: ReportData }) {
  const json = JSON.stringify(data.vector, null, 2);
  const [copied, setCopied] = useState(false);

  async function copy() {
    try {
      await navigator.clipboard?.writeText(json);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div class="cards">
      <div class="card">
        <h2>Export the verdict</h2>
        <div class="controls">
          <button class="btn" onClick={copy}>{copied ? "Copied" : "Copy JSON"}</button>
          <button class="btn" onClick={() => download("verdict.json", json, "application/json")}>
            Download JSON
          </button>
          {data.sarif
            ? (
              <button class="btn"
                onClick={() => download("verdict.sarif", data.sarif as string, "application/sarif+json")}>
                Download SARIF
              </button>
            )
            : null}
        </div>
        <p class="visually-hidden" role="status" aria-live="polite">{copied ? "JSON copied to clipboard" : ""}</p>
        {!data.sarif && (
          <p class="where">
            No SARIF is embedded in this report. Produce one alongside the HTML with:{" "}
            <code class="mono">loaderlens scan FILE --sarif report.sarif</code>
          </p>
        )}
      </div>
    </div>
  );
}
