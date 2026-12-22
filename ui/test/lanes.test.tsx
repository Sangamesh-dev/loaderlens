import { describe, expect, it } from "vitest";
import { render } from "@testing-library/preact";
import { Verdict } from "../src/tabs/Verdict";
import type { ProfileVerdict, VerdictVector } from "../src/types";

function mk(p: Partial<ProfileVerdict>, i = 0): ProfileVerdict {
  return {
    key: p.key ?? `K${i}`, row: p.row ?? `T${i}`, version: "2.15.0", mode: p.mode ?? "default",
    effect: p.effect ?? "NONE", outcome: p.outcome ?? "COMPLETES", severity: p.severity ?? "CLEAN",
    findings: p.findings ?? [], notes: p.notes ?? [],
  };
}

describe("lane rendering per verdict shape", () => {
  const vector: VerdictVector = {
    path: "x.pt", worst: "CRITICAL", not_applicable: ["P1@3.1.2"],
    verdicts: [
      mk({ effect: "SINK", outcome: "COMPLETES", mode: "weights_only=False",
        findings: [{ module: "builtins", name: "open", cls: "direct_sink", via: "REDUCE", pos: 87, member: "archive/data.pkl", pass_no: 1, source: null }] }, 0),
      mk({ effect: "NONE", outcome: "BLOCKED_BY_LOADER", mode: "weights_only=True", notes: ["UnpicklingError: Unsupported operand 140"] }, 1),
      mk({ effect: "NONE", outcome: "UNANALYZABLE", mode: "default", notes: ["truncated"] }, 2),
    ],
  };

  it("renders a danger lane for SINK with the finding location", () => {
    const { container, getByText } = render(<Verdict vector={vector} />);
    expect(container.querySelectorAll(".vd-lane.l-danger").length).toBe(1);
    expect(getByText(/Runs builtins\.open/)).toBeTruthy();
    expect(getByText(/via REDUCE at byte 87/)).toBeTruthy();
  });
  it("renders a safe lane for BLOCKED and a purple lane for UNANALYZABLE", () => {
    const { container } = render(<Verdict vector={vector} />);
    expect(container.querySelectorAll(".vd-lane.l-safe").length).toBe(1);
    expect(container.querySelectorAll(".vd-lane.l-unan").length).toBe(1);
  });
  it("lists not-applicable profiles", () => {
    const { getByText } = render(<Verdict vector={vector} />);
    expect(getByText(/Not applicable here: P1@3\.1\.2/)).toBeTruthy();
  });
  it("shows the empty state when no profile applies", () => {
    const empty: VerdictVector = { path: "x", worst: "CLEAN", not_applicable: [], verdicts: [] };
    const { getByText } = render(<Verdict vector={empty} />);
    expect(getByText(/No loader profile applied/)).toBeTruthy();
  });
});
