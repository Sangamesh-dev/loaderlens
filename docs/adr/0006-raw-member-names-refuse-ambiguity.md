# ADR 0006: Read raw member names and refuse ambiguity

- **Status:** Accepted (raw names PLANNED, week 3; ambiguity refusal BUILT)
- **Date:** 2026-12-12

## Context

Different libraries test and read containers differently:

- torch checks only the first 4 bytes for a zip and reads records through its C++ reader (T1). How that reader resolves the `<prefix>/data.pkl` record is UNVERIFIED.
- numpy also accepts an empty-zip signature (N2).
- transformers uses `zipfile.is_zipfile` (H1).

Python's `zipfile` normalises names: on Windows `\` becomes `/` in `ZipInfo.filename`. So the same archive can expose different names on different hosts. If the scanner picks a different record than the loader would, the payload is never scanned.

## Decision

- **Match on raw names.** Containers match records on raw `ZipInfo.orig_filename` (and raw tar member names), never on host-normalised names.
- **Refuse rather than guess.** When the layout does not identify exactly one stream the way the loader would, the container step raises `ContainerError`, and every profile whose container test matched gets `UNANALYZABLE` (ADR 0001). That covers:
  - zero or several candidate records;
  - case-variant collisions;
  - records spread across several top-level prefixes;
  - corrupt, encrypted or oversized members.
- **Confirm with an oracle.** Oracle tests on real `torch.save` output confirm the layout (ADR 0005).

## Alternatives considered

- **Pick the first match:** an attacker controls the order.
- **Pick the stdlib's choice:** it disagrees with torch's C++ reader in unknown ways.
- **Scan every candidate and report the worst:** plausible later, but it still mis-attributes which record the loader runs.

## Consequences

- **Already built** (`containers.open_torch_zip`):
  - ambiguity refusal: several `data.pkl` records, case-insensitive;
  - the 512 MiB member cap;
  - wrapping of zip/zlib errors.
- **Gaps in today's code:**
  - it uses `namelist()`, not `orig_filename`;
  - it accepts mixed top-level prefixes;
  - its `constants.pkl` check is case-sensitive and not tied to the `data.pkl` prefix;
  - "not a torch zip" and "corrupt/ambiguous" raise the same `ContainerError`, so `scan` must call `is_torch_zip` first to tell not-applicable apart from UNANALYZABLE.

  All four are planned for week 3 (ARCHITECTURE.md §10).
- Some benign but unusual archives will be reported `UNANALYZABLE`. That is the fail-closed price.
