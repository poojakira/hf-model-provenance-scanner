"""Regression tests for actual local read limits, independent of stat results."""

import pytest

from scanner.cli import _read_local_bounded


@pytest.mark.parametrize("limit", [0, 1, 1024])
def test_read_exact_limit(tmp_path, limit):
    path = tmp_path / "artifact.bin"
    path.write_bytes(b"x" * limit)
    assert _read_local_bounded(str(path), limit) == b"x" * limit


@pytest.mark.parametrize("limit", [0, 1, 1024])
def test_read_rejects_growth_beyond_limit(tmp_path, limit):
    path = tmp_path / "artifact.bin"
    path.write_bytes(b"x" * limit)
    assert path.stat().st_size == limit
    with path.open("ab") as stream:
        stream.write(b"x")
    with pytest.raises(OSError, match="exceeds read limit"):
        _read_local_bounded(str(path), limit)


def test_read_rejects_negative_limit(tmp_path):
    path = tmp_path / "artifact.bin"
    path.write_bytes(b"example")
    with pytest.raises(ValueError, match="nonnegative"):
        _read_local_bounded(str(path), -1)
