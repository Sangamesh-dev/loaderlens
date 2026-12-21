"""False positives on benign models: torch.save in this venv, then decode -> VM -> resolver.

Oracle: the objects are built here and only saved (no download, nothing loaded). Every effect
must be allowlisted except torch's own persistent_load (torch/serialization.py _load at v2.15.0
#L2186): it is the loader's storage reader, not a callable the pickle names, so a loader profile
classifies it (PLAN Task 5), not sinks.toml.
"""

import collections
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from loaderlens.containers import open_torch_zip
from loaderlens.decoder import decode
from loaderlens.resolver import CallableClass, resolve
from loaderlens.vm import Limits, run_streams

pytestmark = pytest.mark.oracle

PERSISTENT = ("persistent_load", "", "BINPERSID")
# file -> storages torch writes (one persistent_load each); the same in torch 2.15.0 and 2.5.1
STORAGES = {
    "sd_linear": 2,
    "full_linear": 2,
    "sd_conv2d": 2,
    "full_conv2d": 2,
    "sd_seq": 7,
    "full_seq": 7,
    "sd_lstm": 4,
    "full_lstm": 4,
    "sd_embedding": 1,
    "full_embedding": 1,
    "adam": 6,
    "mixed": 2,
}


def benign_objects() -> dict[str, Any]:
    torch = pytest.importorskip("torch")
    nn = torch.nn
    torch.manual_seed(0)
    modules = {
        "linear": nn.Linear(4, 3),
        "conv2d": nn.Conv2d(2, 3, 3),
        "seq": nn.Sequential(nn.Linear(4, 4), nn.ReLU(), nn.BatchNorm1d(4)),
        "lstm": nn.LSTM(4, 5),
        "embedding": nn.Embedding(10, 3),
    }
    objs: dict[str, Any] = {}
    for name, m in modules.items():
        objs[f"sd_{name}"] = m.state_dict()
        objs[f"full_{name}"] = m
    lin = nn.Linear(4, 3)
    opt = torch.optim.Adam(lin.parameters())
    lin(torch.ones(2, 4)).sum().backward()
    opt.step()
    objs["adam"] = opt.state_dict()
    od = collections.OrderedDict(a=torch.zeros(1), b=2)
    objs["mixed"] = {"w": torch.ones(2), "n": 3, "s": "text", "od": od}
    return objs


def not_allowlisted(path: Path) -> Counter[tuple[str, str, str]]:
    z = open_torch_zip(path)
    r = run_streams([decode(z.stream.data)], "c_pickle", Limits())
    assert r.stop is None, r.error
    return Counter(
        (x.module, x.name, x.effect.via)
        for x in resolve(r.effects)
        if x.cls is not CallableClass.ALLOWLISTED
    )


def test_benign_models_have_no_effect_but_persistent_load_outside_the_allowlist(
    tmp_path: Path,
) -> None:
    torch = pytest.importorskip("torch")
    seen = {}
    for name, obj in benign_objects().items():
        torch.save(obj, tmp_path / f"{name}.pt")
        seen[name] = not_allowlisted(tmp_path / f"{name}.pt")
    assert seen == {name: Counter({PERSISTENT: n}) for name, n in STORAGES.items()}
