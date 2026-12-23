// TS types mirror the JSON that `loaderlens scan --json` emits and bench/results.json.
// All string fields below originate from an attacker-controlled file and are rendered ONLY
// as Preact text nodes.

export type Severity = "CLEAN" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type Effect = "NONE" | "SAFE_ONLY" | "SINK" | "UNKNOWN_CALLABLE";
export type Outcome =
  | "COMPLETES"
  | "RAISES_AFTER_EFFECTS"
  | "BLOCKED_BY_LOADER"
  | "UNANALYZABLE";

export type OpRow = { pos: number; name: string; arg: string; role: string } | { skipped: number };
export type ChainStep =
  | { expr: string; result: string | null; cls: string; source: string | null; pos: number }
  | { skipped: number };

export interface FileInfo {
  name: string;
  size: number;
  sha256: string;
  container: string;
  streams: { member: string | null; protocol: number | null; opcodes: number; stop: string; error: string | null }[];
  opcode_count: number;
  callable_count: number;
  unsupported_ops: string[];
}

export interface Recommendation { id: string; advice: string; sources: string[] }

export interface Finding {
  module: string;
  name: string;
  cls: string;
  via: string;
  pos: number;
  member: string | null;
  pass_no: number;
  source: string | null;
  why?: string;
  ops_window?: OpRow[];
  resolution_chain?: ChainStep[];
}

export interface ProfileVerdict {
  key: string;
  row: string;
  version: string;
  mode: string;
  effect: Effect;
  outcome: Outcome;
  severity: Severity;
  findings: Finding[]; // what the report lists, sinks first when it is cut
  finding_count?: number; // all of them
  more?: string | null; // "N more findings not shown"
  notes: string[];
  end_pos?: number | null;
  why?: string;
}

export interface VerdictVector {
  path: string;
  verdicts: ProfileVerdict[];
  not_applicable: string[];
  worst: Severity | null;
  file_info?: FileInfo | null;
  recommendations?: Recommendation[];
}

export type CellStatus = "detected" | "clean" | "error" | "unanalyzable";

export interface Cell {
  tool: string;
  status: CellStatus;
  ms: number;
}

export interface Sample {
  name: string;
  category: string;
  malicious: boolean;
  ran: { torch_false: boolean; torch_true: boolean; pandas: boolean };
  size: number;
  cells: Cell[];
}

export interface Metric {
  detection_rate_malicious: number | null;
  detected_n: number;
  malicious_total: number;
  missed_malicious: number;
  flagged_unanalyzable_malicious: number;
  false_positive_rate_benign_models: number | null;
  fp_n: number;
  benign_total: number;
  error_rate: number;
  error_n: number;
  cells_total: number;
  median_ms_per_file: number;
  mb_per_s: number | null;
}

export interface Bench {
  samples: Sample[];
  metrics: Record<string, Metric>;
  tools: string[];
}

export interface ReportData {
  vector: VerdictVector;
  bench: Bench | null;
  sarif: string | null;
  version?: string; // of LoaderLens
  scanned_at?: string; // ISO 8601, UTC
}
