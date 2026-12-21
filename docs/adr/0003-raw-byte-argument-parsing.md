# ADR 0003: Parse security-relevant opcode arguments from raw bytes

- **Status:** Accepted; BUILT 2026-12-21 (PLAN Task 2b, commits 924d1d0 and 91e1528)
- **Date:** 2026-12-12
- **Amended:** 2026-12-21. Names follow the code, and the STRING family is scoped out; see "Amendment log" below.

## Context

Before 2026-12-21, `decoder.decode()` took both the opcode table and every argument from `pickletools.genops`. pickletools is a disassembler, and its argument model is not the one the loaders use. Observed with that decoder:

- `decode(b"cbuilt\\x69ns\nopen\n.")` yields `GLOBAL` with arg `'builtins open'`. The escape sequence is decoded and module and name are joined by a space.
- `decode(b"cbuiltins\nopen x\n.")` yields `'builtins open x'`, so the module/name split is ambiguous.
- `PROTO 6`, `NEXT_BUFFER` and `READONLY_BUFFER` decode as `complete=True`.

The loaders reach either the C `_pickle` or the pure-Python `pickle._Unpickler` (matrix background note and rows J1, P1 pass 2), or torch's own weights-only VM (T1). A decoder that reads names differently from them is a parser differential. That means a name we classify may not be the name the loader resolves.

## Decision

- **Keep pickletools as the opcode table only:** opcode codes, names and argument widths.
- **Parse from the raw stream bytes, as `pickle._Unpickler` reads them:**
  - the arguments of `GLOBAL` and `INST` (the two newline-terminated lines, kept separate);
  - the `UNICODE`, `SHORT_BINUNICODE`, `BINUNICODE` and `BINUNICODE8` operands, which feed `STACK_GLOBAL` (pickle.py L1401, L1468; `BINUNICODE8` lengths above `sys.maxsize` are rejected as at L1415);
  - the indices of memo ops (`PUT`, `BINPUT`, `LONG_BINPUT`, `GET`, `BINGET`, `LONG_BINGET`, `MEMOIZE`).
- **Not parsed raw: `STRING`, `BINSTRING`, `SHORT_BINSTRING` and `PERSID`.** Their value depends on the unpickler's `encoding` argument (`_decode_string`, pickle.py L1365; default `"ASCII"`, L1183), and `PERSID` is ASCII-decoded (L1288). The decoder keeps pickletools' reading as `Op.arg`; a profile that needs the loader's reading re-decodes `Op.raw`. pickletools is more lenient here (for example it reads `S'\xc3\xa9'` as latin-1), so the error direction is over-reporting, not missing a name.
- **Keep the exact bytes.** `Op` gains a `raw: bytes` field.
- **Report why decoding stopped.** `DecodeResult` gains `stop_reason: StopReason` (`STOP`, `TRUNCATED`, `MALFORMED`, `OP_BUDGET`, `UNSUPPORTED_PROTOCOL`, `BUFFER_OPCODE`, `INVALID_OPCODE`), so `PROTO > 5` and buffer opcodes are never silently complete (ADR 0001). Ops parsed before a stop are kept.
- **Verify against the real unpicklers.** A differential oracle (`tests/test_decoder_oracle.py`) compares our parsed names and memo indices with both `pickle._Unpickler` and the C `_pickle.Unpickler`.

## Alternatives considered

- **Keep pickletools arguments and post-process them:** escape decoding loses information that cannot be recovered.
- **Write our own opcode table:** this duplicates the stdlib and risks drifting from it for no gain.

## Consequences

- The `Op`/`DecodeResult` types change, and the VM (Task 3) consumes `raw` for names and memo indices.
- Differences between the C `_pickle` and `pickle._Unpickler` become per-profile data, not decoder branches. Two were found and are pinned in `C_DIFFERS`: an empty module line, and a last GLOBAL line with no newline. In both, `pickle._Unpickler` calls `find_class` and C `_pickle` raises first.
- Some streams still decode as complete where both unpicklers raise (`PUT -1`, a `FRAME` longer than the data). The VM and profiles (PLAN Tasks 3 and 5) must model those raises.

## Amendment log

- **2026-12-21:** marked BUILT. Type names now follow the code (`Op`, `stop_reason`). The raw-parsed string operands are narrowed to the UNICODE family; the STRING family and `PERSID` stay on pickletools, with `Op.raw` kept, because their decoding is a per-loader `encoding` choice. Recorded the two C-vs-Python differences.
- **2026-12-21 (later):** `PERSID` is now parsed raw (`line[:-1].decode("ascii")`, pickle.py L1288; `_pickle.c` load_persid is ASCII too). It has no `encoding` choice, and pickletools escape-decodes it, so the decoder refused `P\\x` while both unpicklers load it: an under-report, not the over-report the first text assumed (`tests/test_decoder_oracle.py::test_persid_with_a_backslash_loads_in_both`). A one-quote `STRING` (`S'`) and an `INT` `+01`/`-01`/` 01` now stop `MALFORMED`: pickle.py raises on all of them.
