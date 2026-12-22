import { describe, expect, it } from "vitest";
import { loadData, parseVector } from "../src/data";
import { vector, verdict } from "./fixtures";

const bad = (v: unknown) => () => parseVector(JSON.stringify(v));

describe("parseVector fails closed", () => {
  it("accepts a real vector, and an empty one with worst null", () => {
    expect(parseVector(JSON.stringify(vector())).worst).toBe("CRITICAL");
    expect(parseVector(JSON.stringify(vector({ verdicts: [], worst: null, not_applicable: ["P1@3"] }))).verdicts).toEqual([]);
  });
  it("throws on malformed JSON and on anything that is not a vector", () => {
    expect(() => parseVector('{"verdicts": ')).toThrow();
    for (const x of [null, 1, [], {}, { verdicts: {} }]) expect(bad(x)).toThrow();
  });
  it("throws on an unknown effect, outcome or severity", () => {
    for (const p of [{ effect: "X" }, { outcome: "X" }, { severity: "X" }, { findings: null }, { notes: 1 }])
      expect(bad(vector({ verdicts: [verdict(p as never)] }))).toThrow();
  });
  it("throws when `worst` or a severity shows less danger than the verdicts", () => {
    expect(bad(vector({ worst: "CLEAN" }))).toThrow();
    expect(bad(vector({ worst: null }))).toThrow();
    expect(bad(vector({ worst: "CLEAN", verdicts: [verdict({ severity: "CLEAN" })] }))).toThrow();
  });
});

describe("parseVector and damaged results", () => {
  it("rejects a finding under a verdict that says nothing ran", () => {
    const p = verdict({ effect: "NONE", severity: "CLEAN" });
    expect(bad(vector({ worst: "CLEAN", verdicts: [p] }))).toThrow();
  });
  it("rejects a result that names no loader at all", () => {
    expect(bad(vector({ worst: null, verdicts: [], not_applicable: [] }))).toThrow();
  });
  it("rejects shapes that would break the page later", () => {
    expect(bad(vector({ verdicts: [verdict({ findings: [null] as never })] }))).toThrow();
    expect(bad(vector({ recommendations: {} as never }))).toThrow();
    expect(bad(vector({ file_info: { name: "x" } as never }))).toThrow();
  });
  it("the static report validates too", () => {
    const d = document.implementation.createHTMLDocument("t");
    const s = d.createElement("script");
    s.id = "loaderlens-data";
    s.textContent = JSON.stringify({ vector: vector({ worst: "CLEAN" }) });
    d.body.appendChild(s);
    expect(loadData(d).status).toBe("error");
  });
});
