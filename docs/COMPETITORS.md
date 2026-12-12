# Competitors and prior work

Researched 2026-12-12. Versions come from PyPI JSON (`https://pypi.org/pypi/<name>/json`) and the GitHub Releases API (`/repos/<owner>/<repo>/releases/latest`), both queried that day. Claims are quoted from or summarised from each project's own README or paper at the cited version. Numbers in "What it claims" are **the project's own claims**; we have not reproduced them.

---

## fickling (Trail of Bits)

- **Latest version:** 0.1.13 (PyPI; GitHub release `v0.1.13`, 2026-11-03).
- **Approach:** emulation plus an **allowlist**. It uses a custom "Pickle Machine" implementation that "symbolically executes code rather than overtly executing it" to decompile and analyse pickles. Its runtime hook (`fickling.hook.activate_safe_ml_environment()`) "only checks the imports against an allowlist of imports from ML libraries that are considered safe". It can also detect and create PyTorch polyglots.
- **What it claims:** a decompiler, static analyzer and bytecode rewriter for pickle. It can detect and halt malicious files at load time by hooking `pickle` (raising `UnsafeFileError`).
- **Source:** https://github.com/trailofbits/fickling/blob/v0.1.13/README.md

## ModelScan (Protect AI)

- **Latest version:** 0.8.8 (PyPI; GitHub release `v0.8.8`, 2026-02-18).
- **Approach:** **denylist** / signature matching. The README says it "reads the content of the file one byte at a time just like a string, looking for code signatures that are unsafe", ranked CRITICAL/HIGH/MEDIUM/LOW.
- **What it claims:** scans H5, Pickle and SavedModel formats (PyTorch, TensorFlow, Keras, Sklearn, XGBoost) and calls itself "the first model scanning tool to support multiple model formats".
- **Source:** https://github.com/protectai/modelscan/blob/v0.8.8/README.md
- **Note:** the Hide-and-Seek paper (Table II) lists three ModelScan exception sites that it used to bypass scanning, against ModelScan V0.8.5 per the paper: https://arxiv.org/html/2508.19774v1

## PickleScan (mmaitre314)

- **Latest version:** 1.0.5 (PyPI; GitHub release `v1.0.5`, 2026-07-01).
- **Approach:** a **denylist** with an allowlist tier. It walks opcodes with `pickletools.genops` (`_list_globals`) to collect imported globals. Each global is then classified against `_unsafe_globals` (Dangerous) and `_safe_globals` (Innocuous); anything else is "Suspicious", or "Dangerous" under `--strict`. Source: `src/picklescan/scanner.py` lines 88, 122, 308-319 and 404-452 at v1.0.5.
- **What it claims:** "Security scanner detecting Python Pickle files performing suspicious actions". It scans local files, directories, URLs, zip archives "a-la PyTorch", `.npy` (with numpy installed) and Hugging Face repos, with ClamAV-style exit codes.
- **Source:** https://github.com/mmaitre314/picklescan/blob/v1.0.5/README.md and https://github.com/mmaitre314/picklescan/blob/v1.0.5/src/picklescan/scanner.py

## modelaudit-picklescan (promptfoo)

- **Latest version:** 0.1.17 (PyPI, uploaded 2026-11-30). It is extracted from `modelaudit` (0.2.61 on PyPI, GitHub release `v0.2.61`, 2026-12-10).
- **Approach:** a static opcode walker with **denylist plus allowlist** rule codes (`DANGEROUS_CALL`, `DANGEROUS_GLOBAL`, `NON_ALLOWLISTED_GLOBAL`, …). It reconstructs STACK_GLOBAL operands (`MALFORMED_STACK_GLOBAL`) and decodes nested payloads (raw / base64 / hex nested pickles: S213 / S601 / S602). It is bounded and fail-closed (status complete / inconclusive / error; verdict clean / suspicious / malicious / unknown). The scanner engine is written in Rust.
- **What it claims:** inspects pickle streams and PyTorch ZIP checkpoints "without unpickling them". Reports are typed and can feed "CI, SARIF exporters, or custom policy engines". The parent `modelaudit` CLI claims "40+ model/archive format scanners, SARIF and JSON output".
- **Source:** https://pypi.org/project/modelaudit-picklescan/ (README for 0.1.17) and https://github.com/promptfoo/modelaudit/tree/main/packages/modelaudit-picklescan. The README is mirrored on `main`; it is UNVERIFIED that this is byte-identical to the 0.1.17 tag.

## PickleGuard

- **Latest version:** 1.0.1 (PyPI, uploaded 2026-02-04).
- **Approach:** **emulation** (abstract interpretation) plus a **denylist**. The README lists "Opcode Parsing" and "Stack Simulation: Abstract interpretation without code execution", a list of "Dangerous Callables (200+)", and obfuscation checks (nested module paths, INST, STACK_GLOBAL, BUILD injection, base64/hex payloads, Unicode homoglyphs).
- **What it claims:** TPR 96.4% / FPR 0.0% on the PickleBall dataset (84 malicious) plus 268 benign Hugging Face models, versus Picklescan at 92.9% / 6.2%. Supports raw pickle, PyTorch `.pt/.pth/.bin`, NumPy `.npy/.npz` and ONNX, with SARIF output.
- **Source:** https://pypi.org/project/pickleguard/1.0.1/
- **Caveat:** the PyPI metadata's Homepage/Repository URLs point to the placeholder `github.com/yourusername/pickleguard`, so we could not locate source code. The implementation and benchmark are **UNVERIFIED** beyond the PyPI description.

## SafePickle — arXiv 2602.19818

- **Latest version:** arXiv v1, submitted 2026-02-23 (title: "SafePickle: Robust and Generic ML Detection of Malicious Pickle-based ML Models").
- **Approach:** **ML**. It "statically extracts structural and semantic features from Pickle bytecode and applies supervised and unsupervised models", with no policy generation or code instrumentation.
- **What it claims:** a labelled dataset of 727 Hugging Face pickle files; 90.01% F1 versus 7.23–62.75% for ModelScan, Fickling, ClamAV and VirusTotal; 81.22% F1 out-of-distribution on PickleBall versus 76.09% for PickleBall; and "the only one to correctly parse and classify 9/9 evasive Hide-and-Seek malicious models".
- **Source:** https://arxiv.org/abs/2602.19818

## pickle-fuzzer (Cisco AI Defense)

- **Latest version:** v1.0.1 (GitHub release, 2026-03-31).
- **Approach:** not a detector. It is a **structure-aware fuzzer / test-case generator**, written in Rust. It simulates the pickle stack and memo so it emits valid opcode sequences for protocols 0–5, and has mutators (bitflip, boundary, offbyone, …; `--unsafe-mutations` for memoindex / typeconfusion).
- **What it claims:** "generates complex, valid pickle bytecode across all protocol versions (0-5) for use in fuzzing and testing pickle parsing implementations", meaning parsers and validators such as scanners.
- **Source:** https://github.com/cisco-ai-defense/pickle-fuzzer/blob/v1.0.1/README.md

## Context: the Hide-and-Seek paper (not a tool)

Liu et al., "The Art of Hide and Seek: Making Pickle-Based Model Supply Chain Poisoning Stealthy Again", USENIX Security '26 (https://www.usenix.org/conference/usenixsecurity26/presentation/liu-tong; preprint https://arxiv.org/html/2508.19774v1). It reports 22 pickle loading paths across 5 frameworks, 19 of them missed by all scanners tested; 9 scanner-side "exception oriented programming" (EOP) bypasses; and 133 gadgets with an 89% bypass rate against the best scanner. It is the main motivation for LoaderLens's coverage and exception-fidelity goals. See `LOADER_MATRIX.md`.

---

## Positioning statement for LoaderLens

LoaderLens does not claim a new pickle VM, a new obfuscation decoder, an ML classifier or a fuzzer; it reuses those ideas where useful. Its contribution is **loading-path coverage** (a source-cited matrix of how each framework's public loader reaches `pickle`, through which containers) and **loader-faithful exception and fallback handling** (it reports what *the real loader* would do on a malformed stream, not what a generic parser does). Verdicts come from **classifying each resolved callable** as direct sink, known gadget, allowlisted constructor or unknown, with depth-capped reachability only as a secondary signal.
