// Pinned Pyodide distribution. 314.0.8 is the latest stable release at least two weeks old
// (published 2026-11-13) whose CPython is 3.14 — new enough for tomllib (which loaderlens needs
// for its data/*.toml tables) and pure-Python, so the loaderlens wheel installs via micropip with
// no native build. Loaded from jsDelivr, pinned to the exact version; the worker verifies the SRI
// of pyodide.mjs below before importing it.
export const PYODIDE_VERSION = "314.0.8";
export const PYODIDE_BASE = `https://cdn.jsdelivr.net/pyodide/v${PYODIDE_VERSION}/full/`;
export const PYODIDE_MJS = `${PYODIDE_BASE}pyodide.mjs`;
export const PYODIDE_SRI = "sha384-VR+eYp8LZKGhhQ7Nql3TONJIMizM0VRxz87k6V7IyuQHElicjy7ULmkOuB2LFR3b";
