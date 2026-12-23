import type { Effect, Outcome, ReportData, VerdictVector } from "./types";
import { SEVERITIES } from "./headline";

const EFFECTS: Effect[] = ["NONE", "SAFE_ONLY", "SINK", "UNKNOWN_CALLABLE"];
const OUTCOMES: Outcome[] = ["COMPLETES", "RAISES_AFTER_EFFECTS", "BLOCKED_BY_LOADER", "UNANALYZABLE"];

// Parse the scanner's vector and throw unless it is one, and unless its severities are at least
// what its own (effect, outcome) pairs mean: a damaged result must read as a failed scan.
export function parseVector(raw: string): VerdictVector {
  return checkVector(JSON.parse(raw) as VerdictVector);
}

function checkVector(v: VerdictVector): VerdictVector {
  const fail = (what: string) => { throw new Error(`invalid scan result: ${what}`); };
  if (!v || !Array.isArray(v.verdicts) || !Array.isArray(v.not_applicable) || typeof v.path !== "string") {
    return fail("not a verdict vector");
  }
  if (v.verdicts.length + v.not_applicable.length === 0) return fail("it names no loader");
  const { file_info: file, recommendations: recs } = v;
  if (file && !(Array.isArray(file.streams) && Array.isArray(file.unsupported_ops) && typeof file.sha256 === "string"
    && typeof file.size === "number" && typeof file.opcode_count === "number"
    && typeof file.callable_count === "number")) return fail("file_info is malformed");
  if (recs && !(Array.isArray(recs) && recs.every((r) => Array.isArray(r?.sources)))) {
    return fail("recommendations are malformed");
  }
  let worst = -1;
  for (const p of v.verdicts) {
    if (!EFFECTS.includes(p.effect) || !OUTCOMES.includes(p.outcome) || !SEVERITIES.includes(p.severity)
      || !Array.isArray(p.findings) || !Array.isArray(p.notes)
      || !p.findings.every((f) => typeof f?.module === "string" && typeof f.name === "string"
        && typeof f.cls === "string")) return fail("a verdict is malformed");
    if (p.finding_count != null && !(p.finding_count >= p.findings.length)) return fail("a count is malformed");
    if (p.findings.length > 0 && (p.effect === "NONE" || p.effect === "SAFE_ONLY")) {
      return fail("a finding contradicts its verdict");
    }
    const floor = p.effect === "SINK" ? "CRITICAL" : p.effect === "UNKNOWN_CALLABLE" ? "HIGH"
      : p.outcome === "UNANALYZABLE" ? "MEDIUM" : p.outcome === "COMPLETES" ? "CLEAN" : "LOW";
    if (p.severity !== floor) return fail("a severity does not match its verdict");
    worst = Math.max(worst, SEVERITIES.indexOf(p.severity));
  }
  if (v.worst !== (SEVERITIES[worst] ?? null)) return fail("the summary does not match the verdicts");
  return v;
}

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
        vector: checkVector(parsed.vector),
        bench: parsed.bench ?? null,
        sarif: parsed.sarif ?? null,
        version: parsed.version,
        scanned_at: parsed.scanned_at,
      };
      return { status: "ok", data };
    }
  } catch {
    // missing, placeholder, malformed JSON, or a vector that contradicts itself
  }
  return { status: "error" };
}
