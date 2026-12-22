import type { ReportData } from "./types";

// Dev/test fallback only. The real report always carries injected data, so this is used when the
// embedded JSON is still the build placeholder (dev server, vitest). Not shown in a real report.
export const SAMPLE: ReportData = {
  vector: {
    path: "example/model.pt",
    worst: "CRITICAL",
    not_applicable: ["P1@3.1.2"],
    verdicts: [
      {
        key: "T1@2.15.0[weights_only=True]", row: "T1", version: "2.15.0", mode: "weights_only=True",
        effect: "NONE", outcome: "BLOCKED_BY_LOADER", severity: "LOW",
        findings: [], notes: ["UnpicklingError: Unsupported operand 140"],
      },
      {
        key: "T2@2.15.0[weights_only=False]", row: "T2", version: "2.15.0", mode: "weights_only=False",
        effect: "SINK", outcome: "COMPLETES", severity: "CRITICAL",
        findings: [
          { module: "builtins", name: "open", cls: "direct_sink", via: "REDUCE", pos: 87,
            member: "archive/data.pkl", pass_no: 1,
            source: "https://github.com/python/cpython/blob/v3.12.10/Python/pylifecycle.c#L2530" },
        ],
        notes: [],
      },
    ],
  },
  bench: {
    tools: ["loaderlens", "picklescan"],
    samples: [
      { name: "baseline_global.pkl", category: "baseline", malicious: true,
        ran: { torch_false: true, torch_true: false, pandas: true }, size: 48,
        cells: [{ tool: "loaderlens", status: "detected", ms: 300 }, { tool: "picklescan", status: "detected", ms: 200 }] },
      { name: "benign_linear.pt", category: "benign", malicious: false,
        ran: { torch_false: false, torch_true: false, pandas: false }, size: 1200,
        cells: [{ tool: "loaderlens", status: "clean", ms: 310 }, { tool: "picklescan", status: "clean", ms: 210 }] },
    ],
    metrics: {
      loaderlens: { detection_rate_malicious: 1, detected_n: 1, malicious_total: 1, missed_malicious: 0,
        flagged_unanalyzable_malicious: 0, false_positive_rate_benign_models: 0, fp_n: 0, benign_total: 1,
        error_rate: 0, error_n: 0, cells_total: 2, median_ms_per_file: 305, mb_per_s: 0.01 },
      picklescan: { detection_rate_malicious: 1, detected_n: 1, malicious_total: 1, missed_malicious: 0,
        flagged_unanalyzable_malicious: 0, false_positive_rate_benign_models: 0, fp_n: 0, benign_total: 1,
        error_rate: 0, error_n: 0, cells_total: 2, median_ms_per_file: 205, mb_per_s: 0.01 },
    },
  },
  sarif: null,
};
