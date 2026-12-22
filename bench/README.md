# Benchmark

`run_bench.py` runs LoaderLens and four other scanners over the same generated files and writes
[RESULTS.md](RESULTS.md) and [results.json](results.json). Scanner versions and the environment are
in [VERSIONS.md](VERSIONS.md).

Every sample is written by `corpus.py` on your machine. The malicious ones are benign canaries:
their only effect is to create a marker file (see [corpus/README.md](../corpus/README.md)).
`truth.py` decides what counts as malicious by loading each sample with the real loader. The
scanners run as local subprocesses, on these files only.
