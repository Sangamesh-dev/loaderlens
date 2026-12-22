// The typed boundary between the page and the Pyodide worker. The page sends file BYTES (never a
// URL, never an upload); the worker returns the VerdictVector JSON. Nothing else crosses.
export type ToWorker = { type: "scan"; name: string; bytes: ArrayBuffer; wheelUrl: string };
export type FromWorker =
  | { type: "booting"; msg: string }
  | { type: "scanning" }
  | { type: "result"; vector: string; name: string }
  | { type: "error"; message: string };
