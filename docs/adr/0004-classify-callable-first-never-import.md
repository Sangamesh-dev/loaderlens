# ADR 0004: Classify the resolved callable first; reachability is secondary; never import

- **Status:** Accepted
- **Date:** 2026-12-12

## Context

Denylist scanners (ModelScan, PickleScan's dangerous tier; see COMPETITORS.md) miss callables that are not on the list. Full transitive import-graph reachability flags almost every module, because most of them transitively import `os` or `subprocess`.

The obvious way to check that a name exists is to import it. That executes module code chosen by the attacker, which is exactly what LoaderLens must never do.

## Decision

- **Every `CallEffect` is classified first**, by its resolved `(module, name)` after alias normalisation and any profile remap (e.g. P1 pass 2 `_class_locations_map`). It gets exactly one class:
  - `direct_sink`
  - `known_gadget`
  - `allowlisted` (per-loader allowlist, e.g. T1's)
  - `unknown`
- **The seed tables are cited TOML** (PLANNED, week 2, PLAN Task 4).
- **Reachability is a secondary signal, depth-capped, and only for `unknown`** (PLANNED, week 8, Task 14). It may annotate an unknown callable but never upgrades an `allowlisted` one.
- **The resolver never imports a module named in a pickle.** No `importlib`, no `__import__`, no `pkgutil` resolution. Names stay strings.
- **Questions such as "does this name exist?" and "what does it import?"** are answered by static AST analysis of a pinned site-packages snapshot read as text.

## Alternatives considered

- **Denylist:** incomplete by construction.
- **Import and inspect:** executes attacker-chosen module code.
- **Reachability as the primary signal:** too many false positives.

## Consequences

- `unknown` is a first-class result (`effect = UNKNOWN_CALLABLE`, ADR 0001), not "safe".
- Whether a P1 stage-1 lookup fails depends on what is installed where the file is loaded. A snapshot narrows this; when it cannot decide, both branches are evaluated (ARCHITECTURE.md §5b).
- How to build the snapshot without installing or importing packages is still open. PLAN does not schedule it (ARCHITECTURE.md §10).
- A test must prove `sys.modules` is unchanged by classification: DONE (week 2). `tests/test_never_imports.py` classifies names including `antigravity`, `this`, a missing module and `os` with a meta-path finder that fails any new import and `open` refused, and asserts `sys.modules` is identical and nothing is printed; it also AST-scans every file in `src/loaderlens` for imports of loaders, `eval`/`exec`/`__import__`, computed `getattr` and real loader calls.
