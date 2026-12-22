import { describe, expect, it } from "vitest";
import { dangerousCalls, exitCode, headline } from "../src/headline";
import type { ProfileVerdict, Severity, VerdictVector } from "../src/types";

function v(worst: Severity, verdicts: Partial<ProfileVerdict>[], not_applicable: string[] = []): VerdictVector {
  return {
    path: "x.pt",
    worst,
    not_applicable,
    verdicts: verdicts.map((p, i) => ({
      key: p.key ?? `K${i}`, row: p.row ?? `T${i}`, version: "2.15.0", mode: p.mode ?? "default",
      effect: p.effect ?? "NONE", outcome: p.outcome ?? "COMPLETES", severity: p.severity ?? "CLEAN",
      findings: p.findings ?? [], notes: p.notes ?? [],
    })),
  };
}

describe("headline derivation per worst-case shape", () => {
  it("CRITICAL sink that completes names the dangerous mode", () => {
    const h = headline(v("CRITICAL", [
      { effect: "NONE", outcome: "BLOCKED_BY_LOADER", mode: "weights_only=True" },
      { effect: "SINK", outcome: "COMPLETES", mode: "weights_only=False" },
    ]));
    expect(h.tone).toBe("danger");
    expect(h.title).toContain("weights_only=False");
    expect(h.title.toLowerCase()).toContain("dangerous");
  });
  it("CRITICAL sink that only raises after effects still says dangerous", () => {
    const h = headline(v("CRITICAL", [{ effect: "SINK", outcome: "RAISES_AFTER_EFFECTS", mode: "default" }]));
    expect(h.tone).toBe("danger");
    expect(h.title.toLowerCase()).toContain("then errors");
  });
  it("HIGH unknown callable", () => {
    const h = headline(v("HIGH", [{ effect: "UNKNOWN_CALLABLE", outcome: "COMPLETES", mode: "weights_only=False" }]));
    expect(h.tone).toBe("warn");
    expect(h.title.toLowerCase()).toContain("cannot verify");
  });
  it("MEDIUM unanalyzable", () => {
    const h = headline(v("MEDIUM", [{ effect: "NONE", outcome: "UNANALYZABLE" }]));
    expect(h.tone).toBe("warn");
  });
  it("LOW blocked", () => {
    const h = headline(v("LOW", [{ effect: "NONE", outcome: "BLOCKED_BY_LOADER" }]));
    expect(h.tone).toBe("safe");
  });
  it("CLEAN", () => {
    expect(headline(v("CLEAN", [{ effect: "SAFE_ONLY", outcome: "COMPLETES" }])).tone).toBe("safe");
  });
  it("empty vector (no applicable profile)", () => {
    const h = headline(v("CLEAN", [], ["P1@3.1.2"]));
    expect(h.tone).toBe("none");
    expect(h.title.toLowerCase()).toContain("no loader profile");
  });
});

describe("exitCode mirrors the CLI", () => {
  it("3 when no profile applies", () => expect(exitCode(v("CLEAN", []))).toBe(3));
  it("1 on a sink or unknown", () => {
    expect(exitCode(v("CRITICAL", [{ effect: "SINK", outcome: "COMPLETES" }]))).toBe(1);
    expect(exitCode(v("HIGH", [{ effect: "UNKNOWN_CALLABLE", outcome: "COMPLETES" }]))).toBe(1);
  });
  it("2 on unanalyzable", () => expect(exitCode(v("MEDIUM", [{ effect: "NONE", outcome: "UNANALYZABLE" }]))).toBe(2));
  it("0 otherwise", () => expect(exitCode(v("LOW", [{ effect: "NONE", outcome: "BLOCKED_BY_LOADER" }]))).toBe(0));
});

describe("dangerousCalls counts unique callables and the loaders that reach them", () => {
  const open = { module: "builtins", name: "open", cls: "direct_sink", via: "REDUCE", pos: 1, member: null, pass_no: 1, source: null };
  it("counts one callable once, however many loaders or calls reach it", () => {
    const vec = v("CRITICAL", [
      { effect: "SINK", outcome: "COMPLETES", findings: [open, { ...open, pos: 9 }] },
      { effect: "SINK", outcome: "COMPLETES", findings: [open, { ...open, module: "os", name: "system" }] },
      { effect: "NONE", outcome: "BLOCKED_BY_LOADER", findings: [] },
    ]);
    expect(dangerousCalls(vec)).toEqual({ calls: 2, loaders: 2 });
  });
  it("counts nothing when no loader runs any", () => {
    expect(dangerousCalls(v("LOW", [{ effect: "NONE", outcome: "BLOCKED_BY_LOADER", findings: [] }]))).toEqual({ calls: 0, loaders: 0 });
  });
  it("sums sink/unknown findings", () => {
    const vec = v("CRITICAL", [
      { effect: "SINK", outcome: "COMPLETES", findings: [{ module: "builtins", name: "open", cls: "direct_sink", via: "REDUCE", pos: 1, member: null, pass_no: 1, source: null }] },
      { effect: "NONE", outcome: "BLOCKED_BY_LOADER", findings: [] },
    ]);
    expect(dangerousCalls(vec)).toEqual({ calls: 1, loaders: 1 });
  });
});

describe("dangerousCalls counts a SINK effect even with zero findings", () => {
  it("a SINK profile with no findings still counts as 1", () => {
    const vec = v("CRITICAL", [{ effect: "SINK", outcome: "COMPLETES", findings: [] }]);
    expect(dangerousCalls(vec)).toEqual({ calls: 1, loaders: 1 });
  });
});
