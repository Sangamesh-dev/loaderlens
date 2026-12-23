import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render } from "@testing-library/preact";
import { exportName } from "../src/format";
import { Export } from "../src/tabs/Export";
import { vector } from "./fixtures";

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

describe("exportName", () => {
  it.each([
    ["model.pt", "model.pt.loaderlens.json"],
    ["x y.pkl", "x y.pkl.loaderlens.json"],
    ["../../etc/pass\\wd", ".._.._etc_pass_wd.loaderlens.json"],
    ['a<b>:"|?*.pt', "a_b______.pt.loaderlens.json"],
    ["abc\u202etp.exe\u0000\n", "abc_tp.exe__.loaderlens.json"], // bidi override, NUL, newline
    ["CON.pt", "_CON.pt.loaderlens.json"], // a device name on Windows, whatever follows the dot
    ["", "report.loaderlens.json"],
    ["  . ", "report.loaderlens.json"],
  ])("%j", (name, want) => expect(exportName(name, "json")).toBe(want));
  it("does not cut a character in half", () =>
    expect(exportName("a".repeat(119) + "\u{1F600}.pt", "json")).toContain("a\u{1F600}.loaderlens"));
  it("keeps a very long name short enough to save", () =>
    expect(exportName("a".repeat(5000), "sarif.json").length).toBeLessThan(200));
});

it("two scanned files download under their own names", () => {
  const names: string[] = [];
  URL.createObjectURL = () => "blob:x";
  URL.revokeObjectURL = () => undefined;
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    names.push(this.download);
  });
  for (const name of ["one.pt", "two.pkl"]) {
    const v = vector({ file_info: { ...vector().file_info!, name } });
    const { getByText } = render(<Export data={{ vector: v, bench: null, sarif: "{}" }} />);
    fireEvent.click(getByText("Download JSON"));
    fireEvent.click(getByText("Download SARIF"));
    cleanup();
  }
  expect(names).toEqual(["one.pt.loaderlens.json", "one.pt.loaderlens.sarif.json",
    "two.pkl.loaderlens.json", "two.pkl.loaderlens.sarif.json"]);
});
