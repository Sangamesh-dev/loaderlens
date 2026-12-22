import { describe, expect, it } from "vitest";
import { loadData } from "../src/data";

function docWith(text: string | null): Document {
  const d = document.implementation.createHTMLDocument("t");
  if (text !== null) {
    const s = d.createElement("script");
    s.type = "application/json";
    s.id = "loaderlens-data";
    s.textContent = text;
    d.body.appendChild(s);
  }
  return d;
}

const VALID = JSON.stringify({
  vector: { path: "x.pt", worst: null, not_applicable: ["P1@3.1.2"], verdicts: [] },
  bench: null,
  sarif: null,
});

describe("loadData never silently shows sample data", () => {
  it("ok for a valid embedded block", () => {
    const r = loadData(docWith(VALID));
    expect(r.status).toBe("ok");
    if (r.status === "ok") expect(r.data.vector.path).toBe("x.pt");
  });
  it("error when the block is absent", () => {
    expect(loadData(docWith(null)).status).toBe("error");
  });
  it("error when the block is the unfilled placeholder", () => {
    expect(loadData(docWith("__LOADERLENS_DATA__")).status).toBe("error");
  });
  it("error when the JSON is malformed", () => {
    expect(loadData(docWith('{"vector": ')).status).toBe("error");
  });
  it("error when parsed but missing a vector", () => {
    expect(loadData(docWith('{"bench": null}')).status).toBe("error");
  });
});
