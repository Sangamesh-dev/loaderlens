import pickle
import pickletools
from pathlib import Path

import pytest
from canaries import canary_reduce

VIAS = ["GLOBAL", "STACK_GLOBAL", "MEMO"]


@pytest.mark.oracle
@pytest.mark.parametrize("via", VIAS)
def test_canary_fires_under_stdlib_pickle(tmp_path: Path, via: str) -> None:
    # Oracle: ground truth on bytes built in this test. Effect is limited to tmp_path.
    marker = tmp_path / "canary.marker"
    f = pickle.loads(canary_reduce(marker, via=via))
    f.close()
    assert marker.exists()


@pytest.mark.parametrize("via", VIAS)
def test_canary_bytes_are_valid_pickle_without_loading(tmp_path: Path, via: str) -> None:
    marker = tmp_path / "m"
    ops = [op.name for op, _, _ in pickletools.genops(canary_reduce(marker, via=via))]
    assert ops[-1] == "STOP" and "REDUCE" in ops
    assert not marker.exists()
