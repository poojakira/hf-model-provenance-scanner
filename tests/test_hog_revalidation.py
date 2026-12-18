"""Targeted security fixtures and real model artifact regression checks."""

import json

import pytest

pytest.importorskip("cv2")
pytest.importorskip("safetensors")
pytest.importorskip("skimage")

from experiments.hog_revalidation import digest, encode, execute, key_for, scan  # noqa: E402


def test_changed_dependency_runs():
    cache = {}
    execute("check", {"artifact": "a"}, lambda: 1, cache)
    result = execute("check", {"artifact": "b"}, lambda: 2, cache, True)
    assert not result["reused"] and result["receipt"]["result"] == 2


def test_same_dependency_reuses():
    cache = {}
    a = execute("check", {"artifact": "a"}, lambda: 1, cache)
    b = execute("check", {"artifact": "a"}, lambda: pytest.fail("unexpected run"), cache, True)
    assert b["reused"] and a["digest"] == b["digest"]


def test_tampered_receipt_rejected():
    cache = {}
    deps = {"artifact": "a"}
    execute("check", deps, lambda: 1, cache)
    key = key_for("check", deps)
    raw, expected = cache[key]
    cache[key] = (raw + b" ", expected)
    with pytest.raises(ValueError, match="digest mismatch"):
        execute("check", deps, lambda: 2, cache, True)


def test_rehashed_wrong_identity_rejected():
    cache = {}
    deps = {"artifact": "a"}
    execute("check", deps, lambda: 1, cache)
    key = key_for("check", deps)
    row = json.loads(cache[key][0])
    row["task"] = "other"
    raw = encode(row)
    cache[key] = (raw, digest(raw))
    with pytest.raises(ValueError, match="identity mismatch"):
        execute("check", deps, lambda: 2, cache, True)


def test_malformed_header_detected():
    assert scan(b"bad")[0]["rule"] == "HFS-055"
