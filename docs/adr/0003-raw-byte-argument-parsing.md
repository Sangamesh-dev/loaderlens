# ADR 0003: Parse security-relevant opcode arguments from raw bytes

- **Status:** Accepted (implementation PLANNED, week 2; not yet listed in PLAN Task 3)
- **Date:** 2026-12-12

## Context

`decoder.decode()` (BUILT, `src/loaderlens/decoder.py`) takes both the opcode table and every argument from `pickletools.genops`. pickletools is a disassembler, and its argument model is not the one the loaders use. Observed with the current decoder:

- `decode(b"cbuilt\\x69ns\nopen\n.")` yields `GLOBAL` with arg `'builtins open'`. The escape sequence is decoded and module and name are joined by a space.
- `decode(b"cbuiltins\nopen x\n.")` yields `'builtins open x'`, so the module/name split is ambiguous.
- `PROTO 6`, `NEXT_BUFFER` and `READONLY_BUFFER` decode as `complete=True`.

The loaders reach either the C `_pickle` or the pure-Python `pickle._Unpickler` (matrix background note and rows J1, P1 pass 2), or torch's own weights-only VM (T1). A decoder that reads names differently from them is a parser differential. That means a name we classify may not be the name the loader resolves.

## Decision

- **Keep pickletools as the opcode table only:** opcode codes, names and argument widths.
- **Parse from the raw stream bytes, as `pickle._Unpickler` reads them:**
  - the arguments of `GLOBAL` and `INST` (the two newline-terminated lines, kept separate);
  - the string operands that feed `STACK_GLOBAL`;
  - the indices of memo ops (`PUT`, `BINPUT`, `LONG_BINPUT`, `GET`, `BINGET`, `LONG_BINGET`, `MEMOIZE`).
- **Keep the exact bytes.** `Opcode` gains a `raw: bytes` field.
- **Report why decoding stopped.** `DecodeResult` gains a `stop` reason so that `PROTO > 5` and buffer opcodes are flagged, never silently complete (ADR 0001).
- **Verify against the real unpickler.** A differential oracle test compares our parsed names with `pickle._Unpickler` on canary bytes.

## Alternatives considered

- **Keep pickletools arguments and post-process them:** escape decoding loses information that cannot be recovered.
- **Write our own opcode table:** this duplicates the stdlib and risks drifting from it for no gain.

## Consequences

- The `Op`/`DecodeResult` types change, and the VM (Task 3) consumes `raw` for names and memo indices.
- Differences between the C `_pickle` and `pickle._Unpickler` (if any are found) become per-profile data, not decoder branches.
- Until this lands, a GLOBAL argument containing a space or a backslash escape may be split or classified wrongly (ARCHITECTURE.md §10).
