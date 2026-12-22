import { describe, expect, it } from "vitest";
import { fireEvent, render } from "@testing-library/preact";
import { App } from "../src/app";
import type { LoadResult } from "../src/data";

const OK: LoadResult = {
  status: "ok",
  data: {
    vector: {
      path: "real.pt", worst: "CLEAN", not_applicable: [],
      verdicts: [{
        key: "T1", row: "T1", version: "2.15.0", mode: "default",
        effect: "SAFE_ONLY", outcome: "COMPLETES", severity: "CLEAN", findings: [], notes: [],
      }],
    },
    bench: null, sarif: null,
  },
};
const ERR: LoadResult = { status: "error" };

describe("integrity: missing/corrupt data shows an error, never the sample", () => {
  it("shows the error state and no sample findings", () => {
    const { getByText, queryByText } = render(<App initial={ERR} />);
    expect(getByText(/missing or corrupt/i)).toBeTruthy();
    expect(getByText(/loaderlens scan/i)).toBeTruthy();
    expect(queryByText(/SAMPLE FILE/)).toBeNull();
    expect(queryByText(/example\/model\.pt/)).toBeNull(); // the sample's path never leaks
  });
  it("Try a sample reveals the sample under a visible SAMPLE FILE label", () => {
    const { getByText, getAllByText } = render(<App initial={ERR} />);
    fireEvent.click(getByText(/Try a sample/i));
    expect(getAllByText(/SAMPLE FILE/).length).toBeGreaterThan(0);
    expect(getAllByText(/model\.pt/).length).toBeGreaterThan(0); // the sample basename is shown
  });
  it("valid data renders the report without a SAMPLE FILE label", () => {
    const { getAllByText, queryByText } = render(<App initial={OK} />);
    expect(getAllByText("real.pt").length).toBeGreaterThan(0);
    expect(queryByText(/SAMPLE FILE/)).toBeNull();
  });
});
