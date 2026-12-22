import type { ReportData } from "./types";

export type LoadResult = { status: "ok"; data: ReportData } | { status: "error" };

// Read the injected report JSON from the <script type="application/json"> block and parse it as
// DATA (never eval, never innerHTML). If the block is absent, still the build placeholder, or
// malformed, return an error: the UI shows an explicit error state and NEVER silently shows the
// sample. The sample is only ever reached through an explicit user action.
export function loadData(doc: Document = document): LoadResult {
  const el = doc.getElementById("loaderlens-data");
  const raw = el?.textContent ?? "";
  try {
    const parsed = JSON.parse(raw) as Partial<ReportData>;
    if (parsed && typeof parsed === "object" && parsed.vector) {
      const data: ReportData = {
        vector: parsed.vector,
        bench: parsed.bench ?? null,
        sarif: parsed.sarif ?? null,
      };
      return { status: "ok", data };
    }
  } catch {
    // missing, placeholder, or malformed JSON
  }
  return { status: "error" };
}
