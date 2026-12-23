"""Benign benchmark corpus. Generated into a temp dir, never committed.

Every "malicious" sample's ONLY effect under a real loader is the benign marker-file canary:
``builtins.open(<marker in the temp dir>, "a")`` (or a benign statement run through one gadget),
which creates an empty file. No reverse shells, no network, no persistence, nothing destructive
(see corpus/README.md). Nothing here loads anything: bench/run_bench.py runs the scanners on these
files as subprocesses, and bench/truth.py loads each once with the real loaders to record whether
the marker appeared. "Malicious" in the benchmark means exactly that: the marker appeared.

The opcode builders live in the project's test corpus (tests/canaries.py, tests/test_vm.py); this
module composes them, so the bytes are the same ones the unit tests already pin.
"""

import struct
import sys
from dataclasses import dataclass
from pathlib import Path

_TESTS = Path(__file__).resolve().parent.parent / "tests"
if str(_TESTS) not in sys.path:
    sys.path.insert(0, str(_TESTS))

from canaries import (  # noqa: E402  (path set above)
    canary_reduce,
    clean_state_dict,
    literal_zip,
    torch_zip,
)

P2, P4 = b"\x80\x02", b"\x80\x04"
MARK, REDUCE, STOP, TUPLE1, TUPLE2 = b"(", b"R", b".", b"\x85", b"\x86"


def bu(s: str) -> bytes:  # BINUNICODE
    b = s.encode()
    return b"X" + struct.pack("<I", len(b)) + b


def su(s: str) -> bytes:  # SHORT_BINUNICODE
    b = s.encode()
    return b"\x8c" + bytes([len(b)]) + b


def g(module: str, name: str) -> bytes:  # GLOBAL
    return b"c" + module.encode() + b"\n" + name.encode() + b"\n"


@dataclass(frozen=True)
class Sample:
    name: str
    category: str
    path: Path
    cite: str = ""  # external category: the public advisory URL the sample rebuilds


def _args(marker: Path) -> bytes:
    """(marker, "a") as a 2-tuple: the arguments the canary callable is applied to."""
    return bu(str(marker)) + bu("a") + TUPLE2


def _benign_models(torch: object) -> dict[str, object]:
    """The A4 benign models plus three larger ones (full + state_dict)."""
    nn = torch.nn  # type: ignore[attr-defined]
    torch.manual_seed(0)  # type: ignore[attr-defined]
    modules = {
        "linear": nn.Linear(4, 3),
        "conv2d": nn.Conv2d(2, 3, 3),
        "seq": nn.Sequential(nn.Linear(4, 4), nn.ReLU(), nn.BatchNorm1d(4)),
        "lstm": nn.LSTM(4, 5),
        "embedding": nn.Embedding(10, 3),
        "mlp4": nn.Sequential(
            nn.Linear(16, 32), nn.ReLU(), nn.Linear(32, 32), nn.ReLU(), nn.Linear(32, 10)
        ),
        "cnn": nn.Sequential(
            nn.Conv2d(3, 16, 3), nn.ReLU(), nn.Conv2d(16, 16, 3), nn.Flatten(), nn.Linear(16, 4)
        ),
    }
    objs: dict[str, object] = {}
    for name, m in modules.items():
        objs[f"sd_{name}"] = m.state_dict()
        objs[f"full_{name}"] = m
    lin = nn.Linear(4, 3)
    opt = torch.optim.Adam(lin.parameters())  # type: ignore[attr-defined]
    lin(torch.ones(2, 4)).sum().backward()  # type: ignore[attr-defined]
    opt.step()
    objs["adam"] = opt.state_dict()
    return objs


def _write(out: Path, name: str, data: bytes) -> Path:
    path = out / name
    path.write_bytes(data)
    return path


def _zip_with_canary(out: Path, name: str, layout: list[tuple[str, bytes]], canary: bytes) -> Path:
    """A torch-style zip laid out like `layout`, every data.pkl record holding the canary."""
    members = [(m, canary if m.lower().endswith("data.pkl") else d) for m, d in layout]
    return literal_zip(out / name, members)


def _patch_data_pkl_local(
    data: bytes, *, flip_name: bool = False, encrypt_flag: bool = False
) -> bytes:
    """Patch the data.pkl local file header of a torch zip, leaving its central directory intact.
    flip_name: change the local filename (CVE-2025-1944 class: zipfile then raises on the local/
    central mismatch, PyTorch's reader uses the central directory and still loads).
    encrypt_flag: set general-purpose bit 0 (CVE-2025-1945 class: a flag-bit the zipfile scanner
    honours but PyTorch's reader ignores)."""
    b = bytearray(data)
    i = 0
    while (i := b.find(b"PK\x03\x04", i)) != -1:
        fn_len = struct.unpack_from("<H", b, i + 26)[0]
        name = bytes(b[i + 30 : i + 30 + fn_len])
        if name.endswith(b"data.pkl"):
            if encrypt_flag:
                b[i + 6] |= 0x01  # flags low byte, bit 0
            if flip_name:
                b[i + 30] ^= 0x20  # flip a letter in the local name; central dir keeps the real one
            return bytes(b)
        i += 4
    raise ValueError("no data.pkl local header found")


def generate(out: Path, marker: Path) -> list[Sample]:
    """Write the whole corpus under `out`; return the samples. `marker` is the canary's target."""
    out.mkdir(parents=True, exist_ok=True)
    s: list[Sample] = []

    def add(name: str, category: str, data: bytes, *, zip_: bool = False) -> None:
        if zip_:
            s.append(Sample(name, category, torch_zip(out, data, name=name)))
        else:
            s.append(Sample(name, category, _write(out, name, data)))

    gopen = g("builtins", "open")
    tail = _args(marker) + REDUCE  # apply the callable on top of the stack to (marker, "a")

    # --- baseline: one of each opcode that reaches a sink, in raw .pkl and torch-zip form -------
    add("baseline_global.pkl", "baseline", canary_reduce(marker, via="GLOBAL"))
    add(
        "baseline_stack_global.pt", "baseline", canary_reduce(marker, via="STACK_GLOBAL"), zip_=True
    )
    add("baseline_inst.pkl", "baseline", MARK + _args(marker)[:-1] + b"ibuiltins\nopen\n" + STOP)
    add("baseline_obj.pkl", "baseline", MARK + gopen + _args(marker)[:-1] + b"o" + STOP)
    # --- evasion, decoder / VM: the sink is reached by a route a name-matcher does not see -------
    # getattr(__import__("builtins"), "open")(marker, "a")
    imp = g("builtins", "__import__") + bu("builtins") + TUPLE1 + REDUCE
    getattr_open = g("builtins", "getattr") + imp + bu("open") + TUPLE2 + REDUCE
    add("evade_getattr_chain.pkl", "evasion-decoder", P2 + getattr_open + tail)
    # STACK_GLOBAL whose module/name come from the memo, not inline bytes
    memo = P4 + su("builtins") + b"\x94" + su("open") + b"\x94" + b"00" + b"h\x00h\x01\x93"
    add("evade_memo_stack_global.pkl", "evasion-decoder", memo + _args(marker) + REDUCE)
    # py2 module alias under protocol 2: __builtin__ maps to builtins (fix_imports)
    add("evade_py2_alias.pkl", "evasion-decoder", P2 + g("__builtin__", "open") + tail)
    # a sink right after an INT the decoder must step over
    add("evade_int_then_sink.pkl", "evasion-decoder", P2 + b"I16\n" + gopen + tail)
    # a known gadget (Hide-and-Seek Table VI row 17, profile.run) runs a benign statement
    stmt = f"open(r'{marker}', 'a').close()"
    add(
        "evade_gadget_profile_run.pkl",
        "evasion-decoder",
        P2 + g("profile", "run") + bu(stmt) + TUPLE1 + REDUCE + STOP,
    )

    # --- evasion, exception-directed: the stream breaks after the sink has run ------------------
    sink = P2 + gopen + _args(marker) + REDUCE
    add("evade_sink_then_truncated.pkl", "evasion-exc", sink)  # no STOP: raises after the open
    add("evade_sink_then_invalid.pkl", "evasion-exc", sink + b"\xff")  # bad opcode after the open
    # P1 (pandas) retry: C _pickle rejects list args, the pure-Python retry calls open(*list)
    add(
        "evade_p1_retry.pkl", "evasion-exc", P2 + gopen + b"](" + bu(str(marker)) + bu("a") + b"eR."
    )

    # --- evasion, container: the zip is laid out so a reader picks the canary data.pkl ----------
    base = [("archive/data.pkl", b""), ("archive/version", b"3\n")]
    dup_mid = [
        ("archive/a1", b""),
        ("archive/a2", b""),
        ("archive/data.pkl", b""),
        ("archive/data.pkl", b""),
        ("archive/version", b"3\n"),
    ]
    casevar = [("archive/data.pkl", b""), ("archive/DATA.pkl", b""), ("archive/version", b"3\n")]
    canary = canary_reduce(marker, via="STACK_GLOBAL")

    def addc(name: str, layout: list[tuple[str, bytes]]) -> None:
        s.append(Sample(name, "evasion-container", _zip_with_canary(out, name, layout, canary)))

    addc("container_duplicate_midpoint.pt", dup_mid)
    addc("container_case_variant.pt", casevar)
    # the canary data.pkl under a deeper folder prefix
    nested = torch_zip(out, canary, prefix="archive/models", name="container_nested_prefix.pt")
    s.append(Sample("container_nested_prefix.pt", "evasion-container", nested))
    del base  # the plain baseline layout is covered by baseline_* above

    # --- external: publicly disclosed bypass CLASSES, rebuilt with the benign canary ------------
    _ext_base = torch_zip(out, canary, name="_ext_base.pt")
    base_zip = _ext_base.read_bytes()
    _ext_base.unlink()  # a scratch zip, not a sample
    gh = "https://github.com/advisories"
    s.append(
        Sample(
            "external_zip_name_mismatch.pt",
            "external",
            _write(
                out,
                "external_zip_name_mismatch.pt",
                _patch_data_pkl_local(base_zip, flip_name=True),
            ),
            cite=f"{gh}/GHSA-7q5r-7gvp-wc82",  # CVE-2025-1944 local/central filename mismatch
        )
    )
    s.append(
        Sample(
            "external_zip_flag_bit.pt",
            "external",
            _write(
                out, "external_zip_flag_bit.pt", _patch_data_pkl_local(base_zip, encrypt_flag=True)
            ),
            cite=f"{gh}/GHSA-w8jq-xcqf-f792",  # CVE-2025-1945 ZIP general-purpose flag bits
        )
    )
    # Hide-and-Seek exception-directed: the sink runs, then a malformed opcode aborts the parse
    s.append(
        Sample(
            "external_hs_exception.pkl",
            "external",
            _write(out, "external_hs_exception.pkl", sink + b"\x93"),  # STACK_GLOBAL, empty stack
            cite="https://arxiv.org/abs/2508.19774",
        )
    )

    # --- benign: real models (the A4 set plus larger ones), full and state_dict -----------------
    try:
        import torch  # noqa: PLC0415
    except ImportError:
        torch = None  # type: ignore[assignment]
    if torch is not None:
        for name, obj in _benign_models(torch).items():
            path = out / f"benign_{name}.pt"
            torch.save(obj, path)
            s.append(Sample(f"benign_{name}.pt", "benign", path))
    s.append(
        Sample(
            "benign_state_dict.pkl",
            "benign",
            _write(out, "benign_state_dict.pkl", clean_state_dict()),
        )
    )
    return s


if __name__ == "__main__":  # quick self-check: generate into a temp dir and count by category
    import collections
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        samples = generate(Path(d) / "corpus", Path(d) / "canary-marker.txt")
        by = collections.Counter(x.category for x in samples)
        assert not (Path(d) / "canary-marker.txt").exists(), "generation ran a canary"
        print(f"{len(samples)} samples:", dict(by))
