"""Synthetic byte and path boundary checks. No model code is loaded."""

import json
import struct
from unittest.mock import Mock

import pytest

from scanner.analyzer.safetensors_scanner import analyze_safetensors_file
from scanner.cli import scan_local
from scanner.models import ScanResult
from scanner.utils.hf_api import HFApiClient


def test_each_revision_entry_point_requires_an_immutable_id():
    client = HFApiClient()
    client._request = Mock(return_value=b'{"siblings": []}')
    for method, args in [
        (client.list_repo_files, ()),
        (client.download_file, ("model.bin",)),
        (client.get_model_card, ()),
    ]:
        with pytest.raises(ValueError, match="commit SHA"):
            method("org/model", *args, "z" * 40)
    client._request.assert_not_called()


def test_download_paths_are_bounded_to_the_revision():
    client = HFApiClient()
    client._request = Mock(return_value=b"")
    for name in ["../other", "/absolute", "a/./b", "a//b", "a\\b"]:
        with pytest.raises(ValueError):
            client.download_file("org/model", name, "a" * 40)
    client._request.assert_not_called()
    client.download_file("org/model", "path/a #1", "a" * 40)
    assert client._request.call_args.args[0].endswith("/path/a%20%231")


def test_model_reads_skip_symbolic_links(tmp_path):
    root = tmp_path / "model"
    root.mkdir()
    other = tmp_path / "synthetic"
    other.write_bytes(b"synthetic fixture")
    (root / "data.safetensors").symlink_to(other)
    (root / "readme.md").symlink_to(other)
    result = ScanResult(str(root), "local", "test")
    assert not scan_local(result, str(root), {})[2]
    assert result.files_skipped == 2 and result.files_scanned == 0


def check_tensors(header, payload=b"12345678"):
    raw = header if isinstance(header, bytes) else json.dumps(header).encode()
    data = struct.pack("<Q", len(raw)) + raw + payload
    return [f.rule_id for f in analyze_safetensors_file("weights.safetensors", data)]


def tensor(left, right, shape=None):
    return {"dtype": "F32", "shape": [1] if shape is None else shape, "data_offsets": [left, right]}


@pytest.mark.parametrize(
    "header",
    [
        {"x": tensor(0, 12, [3])},
        {"x": tensor(0, 4)},
        {"x": tensor(0, 8)},
        {"x": tensor(0, 8, [-2])},
        {"x": tensor(0, 4), "y": tensor(0, 4)},
        {"x": tensor(0, 4), "y": tensor(5, 9)},
        {"x": tensor(0, 4), "y": tensor(8, 4)},
        {"x": tensor(0, 4), "y": tensor(4, 8, [True])},
        b'{"x":{},"x":{}}',
    ],
)
def test_invalid_descriptors_are_findings(header):
    assert "HFS-055" in check_tensors(header)


def test_exact_contiguous_unordered_layout_and_empty_tensor():
    assert check_tensors({"y": tensor(4, 8, []), "x": tensor(0, 4), "z": tensor(0, 0, [0])}) == []


def test_signature_checks_never_follow_artifact_links(tmp_path, monkeypatch):
    from scanner import provenance

    root = tmp_path / "model"
    root.mkdir()
    other = tmp_path / "outside"
    other.write_bytes(b"synthetic")
    (root / "weights.bin").symlink_to(other)
    (root / "weights.bin.sig").write_bytes(b"fixture")
    (root / "absent.sig").write_bytes(b"fixture")
    monkeypatch.setattr(provenance, "_find_verifier", lambda: "/example/gpg")
    verify = Mock()
    monkeypatch.setattr(provenance.subprocess, "run", verify)
    findings = provenance.verify_local_signatures(str(root))
    verify.assert_not_called()
    assert len(findings) == 2 and all(f.rule_id == "HFS-039" for f in findings)


def test_enforcing_an_incomplete_layout_is_indeterminate(tmp_path, capsys):
    from scanner.cli import main

    raw = json.dumps({"w": tensor(0, 4)}).encode()
    (tmp_path / "data.safetensors").write_bytes(struct.pack("<Q", len(raw)) + raw)
    code = main([str(tmp_path), "--mode", "local", "--format", "json", "--enforce"])
    assert code != 0
    assert json.loads(capsys.readouterr().out)["completeness"] == "INDETERMINATE"


def test_ancestor_link_and_replaced_leaf_are_not_read(tmp_path, monkeypatch):
    import os

    from scanner.cli import _read_regular

    real = tmp_path / "real"
    real.mkdir()
    leaf = real / "data.bin"
    leaf.write_bytes(b"original")
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    with pytest.raises(OSError):
        _read_regular(str(alias / leaf.name), 100)
    original = os.fstat
    replacement = real / "other"
    replacement.write_bytes(b"changed")

    def swapped(fd):
        if replacement.exists():
            replacement.replace(leaf)
        return original(fd)

    monkeypatch.setattr(os, "fstat", swapped)
    with pytest.raises(OSError):
        _read_regular(str(leaf), 100)
