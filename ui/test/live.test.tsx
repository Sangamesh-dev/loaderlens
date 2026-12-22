import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render } from "@testing-library/preact";
import { LiveApp } from "../src/LiveApp";
import { vector, verdict } from "./fixtures";

const FAILED = "Scan failed: treat this file as UNANALYZABLE. Do not load it.";
let workers: FakeWorker[] = [];
class FakeWorker {
  onmessage: ((e: { data: unknown }) => void) | null = null;
  onerror: ((e: unknown) => void) | null = null;
  onmessageerror: ((e: unknown) => void) | null = null;
  terminated = false;
  sent: unknown[] = [];
  constructor() { workers.push(this); }
  postMessage(m: unknown) { this.sent.push(m); }
  terminate() { this.terminated = true; }
  emit(data: unknown) { act(() => this.onmessage?.({ data })); }
}

beforeEach(() => {
  workers = [];
  vi.useFakeTimers();
  vi.stubGlobal("Worker", FakeWorker);
  vi.stubGlobal("fetch", async (u: string) => ({
    ok: true, json: async () => (u.includes("manifest") ? { wheel: "x.whl" } : null),
    arrayBuffer: async () => new ArrayBuffer(4),
  }));
});
afterEach(() => { cleanup(); vi.useRealTimers(); vi.unstubAllGlobals(); });

async function scanning() {
  const r = render(<LiveApp />);
  await act(async () => { await vi.advanceTimersByTimeAsync(0); });
  await act(async () => { fireEvent.click(r.getByText(/Malicious canary/)); await vi.advanceTimersByTimeAsync(0); });
  const w = workers[workers.length - 1];
  expect(w.sent.length).toBe(1);
  return { ...r, w };
}
const result = (v: string) => ({ type: "result", vector: v, sarif: "{}", name: "m.pt", ops: 1, loaders: 2, calls: 1 });

describe("a scan that fails is shown as UNANALYZABLE, never as a hang", () => {
  const cases: [string, (w: FakeWorker) => void][] = [
    ["the worker reports an exception", (w) => w.emit({ type: "error", message: "ValueError: boom" })],
    ["the vector is not JSON", (w) => w.emit(result('{"verdicts": '))],
    ["the vector does not validate", (w) => w.emit(result(JSON.stringify(vector({ worst: "CLEAN" }))))],
    ["the worker itself crashes", (w) => act(() => w.onerror?.({ message: "crash" }))],
    ["a message cannot be read", (w) => act(() => w.onmessageerror?.({}))],
  ];
  for (const [name, fail] of cases)
    it(name, async () => {
      const { w, getByRole, container } = await scanning();
      w.emit({ type: "stage", stage: "unpack", text: "torch zip" }); // the ticker is running
      fail(w);
      expect(getByRole("alert").textContent).toContain(FAILED);
      expect(getByRole("alert").textContent).toContain("exit code 2");
      await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
      expect(getByRole("alert").textContent).toContain(FAILED); // the ticker did not overwrite it
      expect(container.querySelector(".progpanel")).toBeNull();
      expect(w.terminated).toBe(true); // a broken Pyodide is not reused
    });
  it("a worker that goes silent", async () => {
    const { getByRole } = await scanning();
    await act(async () => { await vi.advanceTimersByTimeAsync(5 * 60_000 + 1); });
    expect(getByRole("alert").textContent).toContain(FAILED);
  });
  it("the next file is scanned by a fresh worker, and the watchdog is off after a report", async () => {
    const { w, getByText, queryByRole } = await scanning();
    w.emit({ type: "error", message: "x" });
    await act(async () => { fireEvent.click(getByText(/Malicious canary/)); await vi.advanceTimersByTimeAsync(0); });
    const next = workers[workers.length - 1];
    expect(next).not.toBe(w);
    next.emit(result(JSON.stringify(vector())));
    await act(async () => { await vi.advanceTimersByTimeAsync(6 * 60_000); });
    expect(queryByRole("alert")).toBeNull();
    expect(getByText("CRITICAL")).toBeTruthy();
  });
});

describe("a scan that ran out of budget", () => {
  const note = "BUDGET: analysis budget exceeded (10,000,000 steps for the scan)";
  const none = verdict({ effect: "NONE", outcome: "UNANALYZABLE", severity: "MEDIUM", findings: [], notes: [note] });
  it("is a failed scan with that reason, and the worker is kept", async () => {
    const { w, getByRole } = await scanning();
    w.emit(result(JSON.stringify(vector({ worst: "MEDIUM", verdicts: [none] }))));
    await act(async () => { await vi.advanceTimersByTimeAsync(6 * 60_000); });
    const text = getByRole("alert").textContent;
    expect(text).toContain(FAILED);
    expect(text).toContain("exit code 2");
    expect(text).toContain("Reason: analysis budget exceeded (10,000,000 steps for the scan)");
    expect(w.terminated).toBe(false);
  });
  it("still shows a dangerous call it had already found", async () => {
    const { w, queryByRole, getByText } = await scanning();
    const sink = verdict({ outcome: "UNANALYZABLE", notes: [note] });
    w.emit(result(JSON.stringify(vector({ verdicts: [none, sink] }))));
    await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
    expect(queryByRole("alert")).toBeNull();
    expect(getByText("CRITICAL")).toBeTruthy();
  });
});

it("a Python traceback is cut to the exception itself", async () => {
  const { w, getByRole } = await scanning();
  w.emit({ type: "error", message: "Traceback (most recent call last):\n  File x\n    ~~~^^^\nValueError: embedded null byte\n" });
  const text = getByRole("alert").textContent;
  expect(text).toContain("ValueError: embedded null byte");
  expect(text).not.toContain("Traceback");
});

it("a file the browser cannot read is a failed scan, not silence", async () => {
  const { container, getByRole } = render(<LiveApp />);
  const file = { name: "m.pt", size: 4, type: "", arrayBuffer: () => Promise.reject(new Error("NotReadableError")) };
  const input = container.querySelector("#file-input") as HTMLInputElement;
  Object.defineProperty(input, "files", { value: [file] });
  await act(async () => { fireEvent.change(input); await vi.advanceTimersByTimeAsync(0); });
  expect(getByRole("alert").textContent).toContain(FAILED);
});

it("a sample that does not download says so, and nothing is scanned", async () => {
  vi.stubGlobal("fetch", async () => ({ ok: false, status: 404, json: async () => ({}), arrayBuffer: async () => new ArrayBuffer(4) }));
  const { getByText, getByRole } = render(<LiveApp />);
  await act(async () => { fireEvent.click(getByText(/Malicious canary/)); await vi.advanceTimersByTimeAsync(0); });
  expect(getByRole("alert").textContent).toContain("sample could not be downloaded");
  expect(workers.every((w) => w.sent.length === 0)).toBe(true);
});

describe("landing", () => {
  it("clears the file input, so the same file can be chosen again after a failure", () => {
    const { container } = render(<LiveApp />);
    const input = container.querySelector("#file-input") as HTMLInputElement;
    let cleared = false;
    Object.defineProperty(input, "value", { set: (v) => { cleared = v === ""; }, get: () => "x" });
    fireEvent.change(input);
    expect(cleared).toBe(true);
  });
  it("has a main landmark and no control nested in the drop zone", () => {
    const { container } = render(<LiveApp />);
    expect(container.querySelector("main .dropzone")).toBeTruthy();
    expect(container.querySelector(".dropzone input, .dropzone button")).toBeNull();
    expect(container.querySelector<HTMLInputElement>("#file-input")?.hidden).toBe(true);
  });
  it("draws the arrow as SVG, not as a glyph", () => {
    const { container } = render(<LiveApp />);
    expect(container.textContent).not.toContain("\u2192");
    expect(container.querySelector(".hero-links svg")).toBeTruthy();
  });
  it("opens the privacy page and comes back", () => {
    const { getByRole, getByText } = render(<LiveApp />);
    fireEvent.click(getByRole("button", { name: "Privacy and security" }));
    expect(getByRole("heading", { level: 1 }).textContent).toBe("Privacy and security");
    expect(getByText(/jsDelivr sees your IP address/)).toBeTruthy();
    const links = Array.from(document.querySelectorAll("a[href*='docs/ARCHITECTURE.md'],a[href*='bench/RESULTS.md']"));
    expect(links.length).toBe(2);
    expect(document.body.textContent).not.toMatch(/GDPR|complian/i);
    fireEvent.click(getByRole("button", { name: /Back/ }));
    expect(getByText("Drop a model file here")).toBeTruthy();
  });
});

it("a reused worker that goes silent on the second scan also fails", async () => {
  const { w, getByText, getByRole } = await scanning();
  w.emit(result(JSON.stringify(vector())));
  await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
  fireEvent.click(getByRole("button", { name: "Scan another file" }));
  await act(async () => { fireEvent.click(getByText(/Malicious canary/)); await vi.advanceTimersByTimeAsync(0); });
  expect(w.sent.length).toBe(2);
  await act(async () => { await vi.advanceTimersByTimeAsync(5 * 60_000 + 1); });
  expect(getByRole("alert").textContent).toContain(FAILED);
});
