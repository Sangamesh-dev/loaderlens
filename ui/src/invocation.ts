// Fixed project facts for the Compare tab. NOT attacker-controlled (they describe LoaderLens and
// the benchmark). Citation URLs are rendered as plain text, never as links, so the report keeps
// zero network references.

export const HEADLINE_SENTENCE =
  "Only tool with 0 misses, 0 false positives and 0 errors on this corpus " +
  "(17 malicious, 16 benign).";

export interface InvocationRow {
  tool: string;
  version: string;
  call: string;
  cite: string;
}

export const INVOCATION: InvocationRow[] = [
  { tool: "loaderlens", version: "0.0.1", call: "python -m loaderlens scan FILE", cite: "this project" },
  { tool: "loaderlens-ablation", version: "0.0.1", call: "python -m loaderlens scan FILE --ablation", cite: "this project (loader rules off)" },
  { tool: "picklescan", version: "1.0.5", call: "picklescan -p FILE", cite: "README: picklescan --path ... (-p = --path)" },
  { tool: "modelscan", version: "0.8.8", call: "modelscan -p FILE -r json -o OUT", cite: "README: modelscan -p /path/to/model_file (-r/-o documented)" },
  { tool: "modelaudit", version: "0.2.1", call: "scan_file(path) (library; no CLI)", cite: "README: from modelaudit_picklescan import scan_file" },
  { tool: "fickling", version: "0.1.13", call: "is_likely_safe(path) / scan_zip_archive(path)", cite: "README documents the library API and the CLI" },
  { tool: "fickling-cli", version: "0.1.13", call: "fickling --check-safety -p FILE", cite: "README: fickling --check-safety -p pickled.data" },
];

export const LIMITATIONS: string[] = [
  "Self-authored corpus: every sample was written for this benchmark, so it reflects the author's model of each tool. The external category mitigates this with 3 samples that rebuild publicly disclosed bypass classes (CVE-2025-1944, CVE-2025-1945, Hide-and-Seek arXiv:2508.19774).",
  "Small n: 17 malicious and 16 benign models; a single sample moves a rate several points. Raw k/n counts are shown beside every rate.",
  "Startup-dominated timings: samples are ~KB, so ms/file and MB/s measure process + interpreter startup, not scan throughput.",
  "Scanner versions: picklescan 1.0.5, modelscan 0.8.8, modelaudit-picklescan 0.2.1, fickling 0.1.13, torch 2.15.0+cpu. Results are specific to these versions.",
  "Unanalyzable on 1/16 benign samples (legacy raw torch pickle format), counted separately from false positives.",
  "Withheld samples: two samples are left out of the corpus and of every number here until the affected vendors have been told. LoaderLens called neither of them clean.",
];
