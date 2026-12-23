import { useState } from "preact/hooks";
import type { LoadResult } from "./data";
import { SAMPLE } from "./sample";
import { Shell } from "./Shell";
import { ReportTabs } from "./ReportTabs";

// Static report entry: render the embedded scan, or an explicit error state that never shows the
// sample unless the user asks for it.
export function App({ initial }: { initial: LoadResult }) {
  const [sample, setSample] = useState(false);

  if (initial.status === "ok") {
    return <Shell path={initial.data.vector.path}><ReportTabs data={initial.data} /></Shell>;
  }
  if (sample) {
    return <Shell path={SAMPLE.vector.path} sample><ReportTabs data={SAMPLE} sample /></Shell>;
  }
  return (
    <Shell>
      <div class="errorstate" role="alert">
        <p class="errmsg">Report data is missing or corrupt. Re-run <code class="mono">loaderlens
          scan</code> to produce the report.</p>
        <button class="btn" onClick={() => setSample(true)}>Try a sample</button>
      </div>
    </Shell>
  );
}
