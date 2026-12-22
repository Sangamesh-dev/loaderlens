import { describe, expect, it } from "vitest";
import { parseVector } from "../src/data";
import { vector, verdict } from "./fixtures";

const bad = (v: unknown) => () => parseVector(JSON.stringify(v));

describe("parseVector fails closed", () => {
  it("accepts a real vector, and an empty one with worst null", () => {
    expect(parseVector(JSON.stringify(vector())).worst).toBe("CRITICAL");
    expect(parseVector(JSON.stringify(vector({ verdicts: [], worst: null }))).verdicts).toEqual([]);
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
