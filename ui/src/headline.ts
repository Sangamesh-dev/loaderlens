import type { Effect, Finding, ProfileVerdict, Severity, VerdictVector } from "./types";

export type Tone = "danger" | "warn" | "safe" | "none";

export const SEVERITIES: Severity[] = ["CLEAN", "LOW", "MEDIUM", "HIGH", "CRITICAL"];

export function severityBadge(s: Severity | null): "danger" | "unan" | "safe" {
  return s === "CRITICAL" || s === "HIGH" ? "danger" : s === "CLEAN" || s === "LOW" ? "safe" : "unan";
}

// Control, bidi and other invisible characters could disguise a name or reorder the text around it.
export function visible(s: string): string {
  return s.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`);
}

export function calleeOf(f: Finding): string {
  return visible(f.name ? `${f.module}.${f.name}` : f.module);
}

// The finding that speaks for a loader: its first sink or gadget, as recommend.why() picks it.
export function keyFinding(p: ProfileVerdict): Finding | undefined {
  return p.findings.find((f) => f.cls === "direct_sink" || f.cls === "known_gadget") ?? p.findings[0];
}

export interface Headline {
  title: string;
  tone: Tone;
}

// Mirrors cli.exit_code(): 3 no profile applies, 1 sink/unknown, 2 unanalyzable, 0 otherwise.
export function exitCode(v: VerdictVector): number {
  if (v.verdicts.length === 0) return 3;
  const risky: Effect[] = ["SINK", "UNKNOWN_CALLABLE"];
  if (v.verdicts.some((p) => risky.includes(p.effect))) return 1;
  if (v.verdicts.some((p) => p.outcome === "UNANALYZABLE")) return 2;
  return 0;
}

function first<T>(xs: T[], pred: (x: T) => boolean): T | undefined {
  for (const x of xs) if (pred(x)) return x;
  return undefined;
}

// Plain-English headline derived from the vector. The mode string (e.g. "weights_only=False")
// comes from the picked verdict, not from attacker-controlled text.
export function headline(v: VerdictVector): Headline {
  if (v.verdicts.length === 0) {
    return { title: "No loader profile applies to this file.", tone: "none" };
  }
  if (v.worst === "CRITICAL") {
    const sinks = v.verdicts.filter((p) => p.effect === "SINK");
    const completing = first(sinks, (p) => p.outcome === "COMPLETES");
    const pick: ProfileVerdict = completing ?? sinks[0] ?? v.verdicts[0];
    const title = completing
      ? `Dangerous: runs code if loaded with ${pick.mode}.`
      : `Dangerous: runs code, then errors, if loaded with ${pick.mode}.`;
    return { title, tone: "danger" };
  }
  if (v.worst === "HIGH") {
    const u = first(v.verdicts, (p) => p.effect === "UNKNOWN_CALLABLE") ?? v.verdicts[0];
    return { title: `Calls code LoaderLens cannot verify if loaded with ${u.mode}.`, tone: "warn" };
  }
  if (v.worst === "MEDIUM") {
    return { title: "Could not be fully analyzed \u2014 treat as unsafe until reviewed.", tone: "warn" };
  }
  if (v.worst === "LOW") {
    if (v.verdicts.some((p) => p.outcome === "COMPLETES")) {
      return { title: "Some loaders refuse this file; the others run only allowlisted code.", tone: "safe" };
    }
    if (v.verdicts.some((p) => p.effect !== "NONE")) {
      return { title: "Every loader checked stopped it; only allowlisted code ran first.", tone: "safe" };
    }
    return { title: "Every loader checked blocked it before any code ran.", tone: "safe" };
  }
  return { title: "No dangerous behavior found.", tone: "safe" };
}

export const findingCount = (p: ProfileVerdict): number => p.finding_count ?? p.findings.length;

// Unique callables outside the allowlists, and how many loaders reach any of them. A risky verdict
// without findings still counts as one call.
export function dangerousCalls(v: VerdictVector): { calls: number; loaders: number } {
  const risky = v.verdicts.filter((p) => p.effect === "SINK" || p.effect === "UNKNOWN_CALLABLE");
  const names = new Set(risky.flatMap((p) => p.findings.map(calleeOf)));
  return { calls: risky.length ? Math.max(1, names.size) : 0, loaders: risky.length };
}

// Why the scan stopped early, when a loader's analysis ran out of budget (profiles.evaluate).
export function budgetStop(v: VerdictVector): string | undefined {
  const prefix = "BUDGET: ";
  return v.verdicts.flatMap((p) => p.notes).find((n) => n.startsWith(prefix))?.slice(prefix.length);
}
