import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, waitFor } from "@testing-library/preact";
import { headline } from "../src/headline";
import { Verdict } from "../src/tabs/Verdict";
import { BLOCKED, finding, PAYLOAD, vector, verdict } from "./fixtures";

const OVER = "analysis budget exceeded (10,000,000 steps for the scan)";

describe("File card", () => {
  it("shows the facts and copies the hash", async () => {
    const writeText = vi.fn(async () => undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    const { container, getByRole, findByText } = render(<Verdict vector={vector()} />);
    const card = container.querySelector(".filecard") as HTMLElement;
    for (const t of ["m.pt", "1,234 bytes", "ab".repeat(32), "torch zip", "archive/data.pkl", "protocol 4", "12"])
      expect(card.textContent).toContain(t);
    fireEvent.click(getByRole("button", { name: "Copy SHA-256" }));
    expect(writeText).toHaveBeenCalledWith("ab".repeat(32));
    await findByText("Copied");
    vi.unstubAllGlobals();
  });
  it("does not claim a copy that did not happen", async () => {
    vi.stubGlobal("navigator", {});
    const { container, getByRole } = render(<Verdict vector={vector()} />);
    fireEvent.click(getByRole("button", { name: "Copy SHA-256" }));
    await waitFor(() => expect(container.textContent).toContain("Copy failed"));
    vi.unstubAllGlobals();
  });
  it("shows a stream that stopped early and ops it does not support", () => {
    const v = vector();
    v.file_info!.streams = [{ member: PAYLOAD, protocol: null, opcodes: 2, stop: "TRUNCATED", error: "ended before STOP" }];
    v.file_info!.unsupported_ops = ["NEXT_BUFFER at 2"];
    const { container } = render(<Verdict vector={v} />);
    const card = container.querySelector(".filecard") as HTMLElement;
    for (const t of ["TRUNCATED", "ended before STOP", "NEXT_BUFFER at 2", PAYLOAD, "protocol 0 or 1"])
      expect(card.textContent).toContain(t);
    expect(container.querySelector("img")).toBeNull();
    const row = Array.from(card.querySelectorAll("dt")).find((d) => d.nextElementSibling?.textContent === "NEXT_BUFFER at 2");
    expect(row?.textContent).toBe("Opcodes LoaderLens couldn't model");
  });
  it("is absent when the data has no file_info", () => {
    const { container } = render(<Verdict vector={vector({ file_info: null, recommendations: [] })} />);
    expect(container.querySelector(".filecard, .recs")).toBeNull();
  });
});

describe("dangerous-calls tile", () => {
  const tile = (v: ReturnType<typeof vector>) =>
    Array.from(render(<Verdict vector={v} />).container.querySelectorAll(".stat"))
      .map((s) => Array.from(s.children).map((c) => c.textContent).join(" "))
      .find((t) => t.includes("dangerous"));
  it("names unique calls and the loaders they run under", () => {
    expect(tile(vector())).toBe("1 dangerous call \u00b7 runs under 1 loader");
    const two = verdict({ findings: [finding(), finding({ pos: 50 }), finding({ name: "popen" })] });
    expect(tile(vector({ verdicts: [two, verdict()] }))).toBe("2 dangerous calls \u00b7 runs under 2 loaders");
    expect(tile(vector({ worst: "LOW", verdicts: [BLOCKED] }))).toBe("0 dangerous calls");
    const cut = verdict({ finding_count: 5000, more: "4,999 more findings not shown" }); // names the report left out are not counted
    expect(tile(vector({ verdicts: [cut] }))).toBe("1+ dangerous calls \u00b7 runs under 1 loader");
  });
});

it("a partial result says the analysis stopped early", () => {
  const p = verdict({ outcome: "UNANALYZABLE", notes: [`BUDGET: ${OVER}`] });
  expect(render(<Verdict vector={vector({ verdicts: [p] })} />).container.textContent).toContain(OVER);
  expect(render(<Verdict vector={vector()} />).container.textContent).not.toContain("budget");
});

describe("recommendations", () => {
  it("lists each advice with its sources as text", () => {
    const { container } = render(<Verdict vector={vector()} />);
    const recs = container.querySelector(".recs") as HTMLElement;
    expect(recs.textContent).toContain("Do not load this file.");
    expect(recs.textContent).toContain("https://docs.pytorch.org/docs/2.15/x");
    expect(recs.querySelector("a")).toBeNull(); // the report keeps zero network references
  });
});

describe("no state shows less danger than the verdict", () => {
  it("an unverifiable callable (HIGH, exit 1) gets the danger badge, as its lane does", () => {
    const p = verdict({ effect: "UNKNOWN_CALLABLE", severity: "HIGH" });
    const { container } = render(<Verdict vector={vector({ worst: "HIGH", verdicts: [p] })} />);
    expect(container.querySelector(".badgerow .badge")?.className).toContain("danger");
  });
  it("LOW does not claim every loader blocked a file that one of them loads", () => {
    const loads = verdict({ effect: "SAFE_ONLY", outcome: "COMPLETES", severity: "CLEAN", findings: [] });
    const h = headline(vector({ worst: "LOW", verdicts: [BLOCKED, loads] }));
    expect(h.title).toBe("Some loaders refuse this file; the others run only allowlisted code.");
    expect(headline(vector({ worst: "LOW", verdicts: [BLOCKED] })).title).toMatch(/Every loader checked blocked it/);
    const late = verdict({ effect: "SAFE_ONLY", outcome: "BLOCKED_BY_LOADER", severity: "LOW", findings: [] });
    expect(headline(vector({ worst: "LOW", verdicts: [late] })).title).not.toMatch(/before any code ran/);
  });
});
