import { beforeAll, describe, expect, it } from "vitest";
import { fireEvent, render, within } from "@testing-library/preact";
import { VerdictDiagram } from "../src/VerdictDiagram";
import { Evidence } from "../src/tabs/Evidence";
import { BLOCKED, finding, PAYLOAD, polyfillDialog as polyfill, vector, verdict } from "./fixtures";

beforeAll(polyfill);

const two = vector({
  worst: "CRITICAL",
  verdicts: [
    BLOCKED,
    verdict({ key: "P1@3", row: "P1", mode: "default", effect: "UNKNOWN_CALLABLE", severity: "HIGH",
      findings: [finding({ module: "nosuch", name: "f", cls: "unknown", source: null, pos: 3 })] }),
    verdict(),
  ],
});

describe("Evidence table", () => {
  it("has a severity column and lists the most severe first", () => {
    const { container } = render(<Evidence vector={two} />);
    const rows = Array.from(container.querySelectorAll("tbody tr"));
    expect(rows.map((r) => r.querySelector(".badge")?.textContent)).toEqual(["CRITICAL", "HIGH"]);
    expect(rows.every((r) => r.querySelector(".badge.danger"))).toBe(true);
  });
  it("searches the callee, and keeps the filters", () => {
    const { container, getByRole, getByLabelText } = render(<Evidence vector={two} />);
    fireEvent.input(getByRole("searchbox"), { target: { value: "NOSUCH.f" } });
    expect(container.querySelectorAll("tbody tr").length).toBe(1);
    fireEvent.change(getByLabelText("Class"), { target: { value: "direct_sink" } });
    expect(container.querySelectorAll("tbody tr").length).toBe(0);
    expect(container.textContent).toContain("0 of 2 findings");
  });
});

describe("a report that lists only some findings", () => {
  it("shows the true count and how many are left out", () => {
    const v = vector({ verdicts: [BLOCKED, verdict({ finding_count: 205000, more: "204,999 more findings not shown" })] });
    const { container } = render(<Evidence vector={v} />);
    expect(container.textContent).toContain("1 of 205,000 findings");
    expect(container.textContent).toContain("T2@2.15.0[weights_only=False]: 204,999 more findings not shown");
  });
});

describe("a loader whose list is cut", () => {
  it("does not suggest that it misses the finding", () => {
    const cut = verdict({ findings: [finding({ name: "popen" })], finding_count: 1201, more: "1,200 more findings not shown" });
    const t8 = verdict({ key: "T8", row: "T8" });
    const r = render(<Evidence vector={vector({ verdicts: [t8, cut] })} />);
    fireEvent.click(r.getByRole("button", { name: "Investigate os.system" }));
    const [first, second] = Array.from(r.container.querySelectorAll(".loaders > li"));
    expect(first.textContent).not.toContain("not shown");
    expect(second.textContent).toContain("1,200 more findings not shown: this one may be among them.");
  });
});

describe("investigation drawer", () => {
  function open(v = two, name = "os.system") {
    const r = render(<Evidence vector={v} />);
    fireEvent.click(r.getByRole("button", { name: `Investigate ${name}` }));
    return { ...r, d: r.container.querySelector("dialog") as HTMLDialogElement };
  }
  it("opens from a row with the callable, window, chain, loaders and why", () => {
    const { d } = open();
    expect(d.hasAttribute("open")).toBe(true);
    const q = within(d);
    expect(q.getByRole("heading", { level: 2, hidden: true }).textContent).toBe("os.system");
    expect(d.textContent).toContain("os.system is a direct sink.");
    expect(d.textContent).toContain("https://example.org/seed#L1");
    expect(d.querySelector(".op-global")?.textContent).toContain("GLOBAL");
    expect(d.querySelector(".op-global")?.textContent).toContain("names the callable");
    expect(d.querySelector(".op-invoke")?.textContent).toContain("invokes it");
    expect(d.textContent).toContain("7 ops skipped");
    expect(d.querySelectorAll(".chain > li").length).toBe(2);
    expect(d.textContent).toContain("T1 stops at byte 2 before any callable runs.");
    expect(d.querySelectorAll(".loaders > li").length).toBe(3); // every loader, not only this one
  });
  it("closes on its button and can open another row", () => {
    const { d, getByRole } = open();
    fireEvent.click(within(d).getByRole("button", { name: "Close", hidden: true }));
    expect(d.hasAttribute("open")).toBe(false);
    fireEvent.click(getByRole("button", { name: "Investigate nosuch.f" }));
    expect(d.querySelector("h2")?.textContent).toBe("nosuch.f");
    expect(d.hasAttribute("open")).toBe(true);
  });
  it("one op that names and invokes carries both labels", () => {
    const v = vector({ verdicts: [verdict({ findings: [finding({
      ops_window: [{ pos: 1, name: "INST", arg: "os system", role: "global+invoke" }] })] })] });
    const row = open(v).d.querySelector(".ops tr.op-invoke");
    expect(row?.textContent).toContain("names the callable");
    expect(row?.textContent).toContain("invokes it");
  });
  it("says so when a finding carries no opcode detail", () => {
    const v = vector({ verdicts: [verdict({ findings: [finding({ ops_window: [], resolution_chain: [] })] })] });
    expect(open(v).d.textContent).toContain("not recorded for this finding");
  });
  it("renders a hostile module name as text everywhere", () => {
    const f = finding({
      module: PAYLOAD, name: "x", why: `${PAYLOAD}.x is unknown`,
      ops_window: [{ pos: 0, name: "GLOBAL", arg: `${PAYLOAD} x`, role: "global+invoke" }],
      resolution_chain: [{ expr: `${PAYLOAD}.x`, result: PAYLOAD, cls: "unknown", source: null, pos: 0 }],
    });
    const { d, container } = open(vector({ verdicts: [verdict({ findings: [f], why: PAYLOAD })] }), `${PAYLOAD}.x`);
    expect(d.querySelector(".ops")?.textContent).toContain(PAYLOAD);
    expect(d.querySelector(".chain")?.textContent).toContain(PAYLOAD);
    expect(container.querySelector("img, script")).toBeNull();
  });
});

describe("what is named and what is said", () => {
  const f1 = finding({ module: "foo", name: "bar", cls: "unknown", pos: 3 });
  it("a loader is described by its sink, not by its first finding", () => {
    const other = verdict({ key: "P1@3", row: "P1", findings: [f1, finding({ pos: 99 })] });
    const v = vector({ verdicts: [verdict(), other] });
    const { container, getAllByRole } = render(<Evidence vector={v} />);
    fireEvent.click(getAllByRole("button", { name: "Investigate os.system" })[0]);
    expect(container.querySelector(".loaders")?.textContent).not.toContain("foo.bar");
    const d = render(<VerdictDiagram vector={vector({ verdicts: [other] })} />).container;
    expect(d.querySelector(".pill-primary")?.textContent).toBe("Runs os.system");
    expect(d.querySelector(".vd-where")?.textContent).toContain("byte 99");
  });
  it("control and bidi characters in a name are shown as escapes", () => {
    const f = finding({ module: "safe\u202egnp", name: "x\ny" });
    const { container } = render(<Evidence vector={vector({ verdicts: [verdict({ findings: [f], why: "" })] })} />);
    fireEvent.click(container.querySelector("tbody button")!);
    expect(container.innerHTML).not.toContain("\u202e");
    expect(container.querySelector("h2")?.textContent).toBe("safe\\u{202e}gnp.x\\u{a}y");
  });
  it("no findings on an unanalyzable file does not read as reassurance", () => {
    const p = verdict({ effect: "NONE", outcome: "UNANALYZABLE", severity: "MEDIUM", findings: [] });
    const { container } = render(<Evidence vector={vector({ worst: "MEDIUM", verdicts: [p] })} />);
    expect(container.textContent).toContain("could not fully analyse");
  });
});
