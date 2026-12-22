import type { Finding, ProfileVerdict, VerdictVector } from "../src/types";

export const PAYLOAD = "</script><img src=x onerror=alert(1)>";

export function finding(p: Partial<Finding> = {}): Finding {
  return {
    module: "os", name: "system", cls: "direct_sink", via: "REDUCE", pos: 41, member: "archive/data.pkl",
    pass_no: 1, source: "https://example.org/seed#L1", why: "os.system is a direct sink.",
    ops_window: [
      { pos: 18, name: "GLOBAL", arg: "os system", role: "global" },
      { skipped: 7 },
      { pos: 41, name: "REDUCE", arg: "", role: "invoke" },
    ],
    resolution_chain: [
      { expr: "builtins.__import__('os')", result: "os", cls: "direct_sink", source: "https://example.org/imp", pos: 20 },
      { expr: "os.system", result: null, cls: "direct_sink", source: "https://example.org/seed#L1", pos: 41 },
    ],
    ...p,
  };
}

export function verdict(p: Partial<ProfileVerdict> = {}): ProfileVerdict {
  return {
    key: "T2@2.15.0[weights_only=False]", row: "T2", version: "2.15.0", mode: "weights_only=False",
    effect: "SINK", outcome: "COMPLETES", severity: "CRITICAL", findings: [finding()], notes: [],
    end_pos: null, why: "T2 calls os.system, a direct sink, and the load completes.", ...p,
  };
}

export const BLOCKED = verdict({
  key: "T1@2.15.0[weights_only=True]", row: "T1", mode: "weights_only=True", effect: "NONE",
  outcome: "BLOCKED_BY_LOADER", severity: "LOW", findings: [], end_pos: 2,
  notes: ["UnpicklingError: Unsupported operand 140"], why: "T1 stops at byte 2 before any callable runs.",
});

export function vector(p: Partial<VerdictVector> = {}): VerdictVector {
  return {
    path: "m.pt", worst: "CRITICAL", not_applicable: [], verdicts: [BLOCKED, verdict()],
    file_info: {
      name: "m.pt", size: 1234, sha256: "ab".repeat(32), container: "torch zip",
      streams: [{ member: "archive/data.pkl", protocol: 4, opcodes: 12, stop: "STOP", error: null }],
      opcode_count: 12, callable_count: 1, unsupported_ops: [],
    },
    recommendations: [{ id: "untrusted-code", advice: "Do not load this file.", sources: ["https://docs.pytorch.org/docs/2.15/x"] }],
    ...p,
  };
}

// jsdom has no modal dialogs; Chromium's real ones are covered by tests/e2e.
export function polyfillDialog(): void {
  HTMLDialogElement.prototype.showModal = function () { this.setAttribute("open", ""); };
  HTMLDialogElement.prototype.close = function () {
    if (!this.hasAttribute("open")) return;
    this.removeAttribute("open");
    this.dispatchEvent(new Event("close"));
  };
}
