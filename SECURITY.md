# Security policy

## Reporting a problem

Please report security problems privately, through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue.

The report we most want is a file that a supported loader would run code from, while LoaderLens calls it clean or shows less than the loader does. Crashes, hangs and problems in the HTML report or the demo site belong here too.

Tell us the LoaderLens version, the loader and its version, and how the file is built. **Do not attach a working malicious file.** A description, or a benign version that only writes a marker file, is enough.

## Supported versions

LoaderLens is at 0.0.1. Fixes go to the latest code on the default branch.

## What the test corpus contains

This repository has no malicious files. Tests and the benchmark generate their samples when they run, and every dangerous-looking sample is a benign canary: its only effect is to create a marker file ([rules](corpus/README.md)).

Samples in the benchmark's `external` category rebuild publicly disclosed bypasses, and each one cites its source in [bench/corpus.py](bench/corpus.py).

## Problems in other scanners

If the benchmark shows that another scanner misses something with no public report, the sample stays out of this repository until the vendor has been told.
