import type { ReportData } from "./types";
import { SAMPLE } from "./sample";

// Read the injected report JSON from the <script type="application/json"> block and parse it as
// DATA. Never eval, never innerHTML. Falls back to the dev sample when the placeholder is present.
export function loadData(doc: Document = document): ReportData {
  const el = doc.getElementById("loaderlens-data");
  const raw = el?.textContent ?? "";
  try {
    const parsed = JSON.parse(raw) as Partial<ReportData>;
    if (parsed && typeof parsed === "object" && parsed.vector) {
      return { vector: parsed.vector, bench: parsed.bench ?? null, sarif: parsed.sarif ?? null };
    }
  } catch {
    // placeholder or malformed: fall through to the dev sample
  }
  return SAMPLE;
}
