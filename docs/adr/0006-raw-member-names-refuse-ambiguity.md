# ADR 0006: Read raw member names and refuse ambiguity

- **Status:** Accepted; BUILT for the torch zip 2026-12-21 (PLAN Task 2b, commits 8b4dedb and 91e1528)
- **Date:** 2026-12-12
- **Amended:** 2026-12-21. Torch's record resolution is now observed; see "Amendment log" below.

## Context

Different libraries test and read containers differently:

- torch checks only the first 4 bytes for a zip and reads records through its C++ reader (T1). How that reader resolves the `<prefix>/data.pkl` record was UNVERIFIED when this ADR was written. It is now observed by running real torch 2.15.0 and 2.5.1 on 23 crafted layouts (LOADER_MATRIX "Observed: torch zip record resolution"). The C++ source has still not been read.
- numpy also accepts an empty-zip signature (N2).
- transformers uses `zipfile.is_zipfile` (H1).

Python's `zipfile` normalises names: on Windows `\` becomes `/` in `ZipInfo.filename`. So the same archive can expose different names on different hosts. If the scanner picks a different record than the loader would, the payload is never scanned.

## Decision

- **Match on raw names.** Containers match records on raw `ZipInfo.orig_filename` (and raw tar member names), never on host-normalised names.
- **Refuse rather than guess.** When the layout does not identify exactly one stream the way the loader would, the container step raises `ContainerError`, and every profile whose container test matched gets `UNANALYZABLE` (ADR 0001). That covers:
  - zero or several candidate records;
  - case-variant collisions;
  - records spread across several top-level prefixes;
  - data before the first record, or a central directory that is not where the end record says;
  - corrupt, encrypted or oversized members, and names flagged UTF-8 that are not.
- **Not applicable is not unanalyzable.** A file whose first 4 bytes are not `PK\x03\x04` raises `NotTorchZip` (the torch-zip profile does not apply), not `ContainerError`.
- **Confirm with an oracle.** Oracle tests on real `torch.save` output confirm the layout (ADR 0005).

## Alternatives considered

- **Pick the first match:** an attacker controls the order.
- **Pick the stdlib's choice:** it disagrees with torch's C++ reader in unknown ways.
- **Scan every candidate and report the worst:** plausible later, but it still mis-attributes which record the loader runs.

## Consequences

- **Built** (`containers.open_torch_zip`, `_torch_layout`): stored names (`orig_filename`) throughout, read by `ZipInfo`; a single top-level prefix; ambiguity refusal; the 512 MiB member cap; wrapping of zip/zlib/name-decoding errors; the `NotTorchZip`/`ContainerError` split.
- **TorchScript detection stays case-sensitive**, tied to the prefix: exactly `<prefix>/constants.pkl`. Torch treats `archive/Constants.pkl` as an ordinary archive and loads `data.pkl` (observed), so a case-insensitive check would skip the record torch runs.
- Tar members (T3–T5) and the other containers still have to follow this ADR when they are built.
- Some benign but unusual archives will be reported `UNANALYZABLE`. That is the fail-closed price.

## Amendment log

- **2026-12-21:** marked BUILT for the torch zip. Replaced the UNVERIFIED record-resolution claim with the observed rules. Added refusal of data before the first record and of a misplaced central directory, plus the `NotTorchZip` split. Recorded why the TorchScript check stays case-sensitive.
