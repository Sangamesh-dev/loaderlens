import type { ReportData } from "../types";
import { CopyButton } from "../CopyButton";
import { exportName, fileName } from "../format";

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
  const name = fileName(data.vector);

  return (
    <div class="cards">
      <div class="card">
        <h2>Export the verdict</h2>
        <div class="controls">
          <CopyButton text={json} label="Copy JSON" />
          <button class="btn" onClick={() => download(exportName(name, "json"), json, "application/json")}>
            Download JSON
          </button>
          {data.sarif
            ? (
              <button class="btn"
                onClick={() => download(exportName(name, "sarif.json"), data.sarif as string, "application/sarif+json")}>
                Download SARIF
              </button>
            )
            : null}
        </div>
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
