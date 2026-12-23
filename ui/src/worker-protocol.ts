// The typed boundary between the page and the Pyodide worker. The page sends file BYTES (never a
// URL, never an upload); the worker streams real progress events, then the VerdictVector JSON and
// a SARIF document it generated locally with loaderlens.report. Nothing else crosses.
export type ToWorker = { type: "scan"; name: string; bytes: ArrayBuffer; wheelUrl: string };

export type Stage = "unpack" | "decode" | "analyze";
export type FromWorker =
  | { type: "booting"; msg: string }
  | { type: "stage"; stage: Stage; text?: string; ops?: number }
  | { type: "result"; vector: string; sarif: string; version: string; name: string; ops: number; loaders: number; calls: number }
  | { type: "error"; message: string };
