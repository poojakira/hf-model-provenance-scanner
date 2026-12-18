"""Synthetic format regression fixtures; no inference claims."""

import json
import struct

import pytest

from scanner.analyzer.safetensors_scanner import analyze_safetensors_file


def artifact(offsets, payload):
    header = {
        str(i): {"dtype": "U8", "shape": [1], "data_offsets": pair}
        for i, pair in enumerate(offsets)
    }
    raw = json.dumps(header).encode()
    return struct.pack("<Q", len(raw)) + raw + payload


@pytest.mark.parametrize(
    "offsets,payload",
    [
        ([[0, 2]], b"x"),
        ([[0, 1]], b"xy"),
        ([[1, 2]], b"xy"),
        ([[0, 2], [1, 2]], b"xy"),
        ([[0, True]], b"x"),
        ([[-1, 1]], b"x"),
        ([[1, 0]], b"x"),
        ([[0]], b"x"),
    ],
)
def test_invalid_offsets(offsets, payload):
    assert any(
        f.rule_id == "HFS-055"
        for f in analyze_safetensors_file("x.safetensors", artifact(offsets, payload))
    )


def test_contiguous_offsets():
    assert not analyze_safetensors_file("x.safetensors", artifact([[0, 1], [1, 2]], b"xy"))
