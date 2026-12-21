# LoaderLens

LoaderLens is an early-stage (v0.0.1), local-first static analyzer for pickle-based ML model files.
Status: the opcode decoder, the torch-zip reader and the verdict model are built and checked against real `pickle` and torch 2.15.0/2.5.1; the VM, classifier, loader profiles and CLI are not, so it cannot scan a file yet.
It aims to model how real loaders (torch.load, numpy.load, joblib.load, pandas.read_pickle, …) actually reach `pickle`: which containers they unpack, which unpickler class they use, and what they do when a stream fails to parse.
Each resolved callable is classified as a direct sink, known gadget, allowlisted constructor or unknown, rather than matched against a denylist.
It never executes the file, makes no network calls, and needs no LLM to give a verdict.
See [docs/SCOPE.md](docs/SCOPE.md) for what is in and out of scope, and [docs/COMPETITORS.md](docs/COMPETITORS.md) for how it relates to existing tools.
The design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), with decisions recorded in [docs/adr/](docs/adr/).

Licensed under Apache-2.0.
