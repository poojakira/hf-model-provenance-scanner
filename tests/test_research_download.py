"""Synthetic transport fixtures; not a live Hub download."""

import hashlib
import io
import time

import pytest

from experiments.research_download import _check_url, artifact_url, store_stream

DATA = b"abcd"
SHA = hashlib.sha256(DATA).hexdigest()


class Response(io.BytesIO):
    def __init__(self, data, headers=None):
        super().__init__(data)
        self.headers = headers or {}


@pytest.mark.parametrize("headers", [{}, {"Content-Length": "4"}])
def test_exact_boundary(tmp_path, headers):
    dest = tmp_path / "model"
    assert store_stream(Response(DATA, headers), dest, size=4, sha256=SHA, limit=4) == {
        "bytes": 4,
        "sha256": SHA,
    }
    assert dest.read_bytes() == DATA


@pytest.mark.parametrize(
    "data,headers,size,sha,limit",
    [
        (DATA, {}, 4, SHA, 3),
        (DATA + b"e", {}, 4, SHA, 4),
        (DATA[:-1], {}, 4, SHA, 4),
        (b"abce", {}, 4, SHA, 4),
        (DATA, {"Content-Length": "3"}, 4, SHA, 4),
        (DATA, {"Content-Length": "5"}, 4, SHA, 4),
        (DATA, {"Content-Length": "4, 4"}, 4, SHA, 4),
        (DATA, {"Content-Encoding": "gzip"}, 4, SHA, 4),
        (DATA, {"Content-Range": "bytes 0-3/4"}, 4, SHA, 4),
    ],
)
def test_reject_and_cleanup(tmp_path, data, headers, size, sha, limit):
    with pytest.raises(ValueError):
        store_stream(
            Response(data, headers), tmp_path / "model", size=size, sha256=sha, limit=limit
        )
    assert not list(tmp_path.iterdir())


def test_interrupted(tmp_path):
    class Interrupted(Response):
        def read(self, n):
            raise OSError("connection lost")

    with pytest.raises(OSError):
        store_stream(Interrupted(DATA), tmp_path / "model", size=4, sha256=SHA)
    assert not list(tmp_path.iterdir())


def test_deadline(tmp_path):
    with pytest.raises(TimeoutError):
        store_stream(
            Response(DATA), tmp_path / "model", size=4, sha256=SHA, deadline=time.monotonic() - 1
        )
    assert not list(tmp_path.iterdir())


def test_no_overwrite(tmp_path):
    dest = tmp_path / "model"
    dest.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        store_stream(Response(DATA), dest, size=4, sha256=SHA)
    assert dest.read_bytes() == b"existing"
    assert list(tmp_path.iterdir()) == [dest]


@pytest.mark.parametrize(
    "url",
    [
        "http://huggingface.co/a",
        "https://huggingface.co.evil.test/a",
        "https://evil.test/a",
        "https://user@huggingface.co/a",
        "https://huggingface.co:444/a",
    ],
)
def test_unsafe_origin(url):
    with pytest.raises(ValueError):
        _check_url(url)


def test_pin_and_path():
    assert artifact_url("a/b", "a" * 40, "models/x.onnx").endswith(
        "/" + "a" * 40 + "/models/x.onnx"
    )
    for revision, filename in [("main", "x"), ("z" * 40, "x"), ("a" * 40, "../x")]:
        with pytest.raises(ValueError):
            artifact_url("a/b", revision, filename)
