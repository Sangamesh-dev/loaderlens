import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render } from "@testing-library/preact";
import { ReportTabs } from "../src/ReportTabs";
import type { ReportData } from "../src/types";
import { finding, PAYLOAD, vector, verdict } from "./fixtures";

const DATA: ReportData = {
  vector: vector(), bench: null, sarif: null, version: "0.0.1", scanned_at: "2026-12-23T14:05:09+00:00",
};
const root = () => document.querySelector(".print-root");
const print = (d: ReportData, sample = false) => {
  render(<ReportTabs data={d} sample={sample} />);
  window.dispatchEvent(new Event("beforeprint"));
  return root()!.textContent!;
};

afterEach(() => { window.dispatchEvent(new Event("afterprint")); cleanup(); vi.restoreAllMocks(); });

it("Export PDF prints the whole report under the file's name, then puts the page back", () => {
  document.title = "before";
  let title = "", text = "";
  window.print = vi.fn(() => { // a real browser fires both events around its dialog
    window.dispatchEvent(new Event("beforeprint"));
    title = document.title;
    text = root()!.textContent!;
    expect(document.querySelectorAll(".print-root").length).toBe(1);
    window.dispatchEvent(new Event("afterprint"));
  });
  const { getByText } = render(<ReportTabs data={DATA} initialTab="export" />);
  fireEvent.click(getByText("Export PDF"));
  expect(window.print).toHaveBeenCalledOnce();
  expect(title).toBe("m.pt \u2014 LoaderLens report");
  for (const s of ["m.pt", "ab".repeat(32), "2026-12-23 14:05 UTC", "0.0.1", "BLOCKED_BY_LOADER", "SINK / COMPLETES",
    "How the callable was resolved", "invokes it", "does not tell you"]) expect(text).toContain(s);
  expect(document.title).toBe("before");
  expect(root()).toBeNull();
});

it("the browser's own print command prints the same, and names a sample as one", () => {
  expect(print(DATA, true)).toContain("Sample file");
  expect(document.querySelectorAll(".pr-loader").length).toBe(2); // one per loader
});

it("leaving the report while printing cleans up", async () => {
  print(DATA);
  cleanup();
  await vi.waitFor(() => expect(root()).toBeNull()); // Preact runs effect cleanups after unmount
});

it("prints a sink's evidence however many other findings come before it", () => {
  const before = Array.from({ length: 10 }, (_, i) => finding({ pos: i, module: "a", name: "b", cls: "unknown" }));
  print({ ...DATA, vector: vector({ verdicts: [verdict({ findings: [...before, finding({ pos: 99 })] })] }) });
  expect(root()!.querySelector(".pr-evidence")!.textContent).toContain("os.system at byte 99");
});

it("says what was left out, and shows hostile names as text", () => {
  const many = Array.from({ length: 12 }, (_, i) => finding({ pos: i, name: PAYLOAD }));
  const v = vector({ verdicts: [verdict({ findings: many, finding_count: 5000, more: "4,988 more findings not shown" })] });
  const text = print({ ...DATA, vector: v });
  expect(text).toContain("Findings: 5,000");
  expect(text).toContain("4,988 more findings not shown");
  expect(text).toContain("the other 2");
  expect(text).toContain(PAYLOAD);
  expect(root()!.querySelector("img")).toBeNull();
});
