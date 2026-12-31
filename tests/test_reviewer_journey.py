"""Reviewer journey regression: artifact selection to risk-review decision.

Pins the four outcomes documented in docs/PRODUCT.md, using committed local
fixtures and no network:

1. Clean supported artifact -> LOW, COMPLETE, exit 0 (not a proof of safety).
2. Pickle with a dangerous callable -> HFS-050 critical, exit 1 under --enforce.
3. Corrupt pickle -> INDETERMINATE, never reported clean.
4. Artifact changed after a trusted baseline -> HFS-061 new-finding alert.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from scanner.cli import main

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _scan(target: Path, out: Path, *extra: str) -> tuple[int, dict]:
    argv = [
        str(target),
        "-m",
        "local",
        "--no-network",
        "--format",
        "json",
        "--output",
        str(out),
        *extra,
    ]
    try:
        code = main(argv)
    except SystemExit as exc:  # CLI may exit via SystemExit
        code = exc.code
    return int(code or 0), json.loads(out.read_text())


def _repo(tmp_path: Path, name: str, files: dict[str, Path]) -> Path:
    repo = tmp_path / name
    repo.mkdir()
    for dest, src in files.items():
        shutil.copy(src, repo / dest)
    return repo


@pytest.fixture
def safe_repo(tmp_path):
    return _repo(
        tmp_path,
        "safe",
        {
            "model.safetensors": FIXTURES / "binary" / "safe_model.safetensors",
            "config.json": FIXTURES / "benign" / "config.json",
        },
    )


def test_clean_artifact_is_low_and_complete(safe_repo, tmp_path):
    code, report = _scan(safe_repo, tmp_path / "r.json", "--enforce")
    assert code == 0
    assert report["completeness"] == "COMPLETE"
    assert report["risk"]["level"] == "LOW"
    assert report["findings"] == []


def test_dangerous_pickle_blocks_with_cwe_502(tmp_path):
    repo = _repo(
        tmp_path, "mal", {"pytorch_model.bin": FIXTURES / "binary" / "malicious_os_system.pkl"}
    )
    code, report = _scan(repo, tmp_path / "r.json", "--enforce")
    assert code == 1
    (finding,) = [f for f in report["findings"] if f["rule_id"] == "HFS-050"]
    assert finding["severity"] == "critical"
    assert finding["cwe"] == "CWE-502"
    assert "Do NOT load" in finding["remediation"]


def test_corrupt_pickle_is_indeterminate_not_clean(tmp_path):
    repo = _repo(
        tmp_path, "corrupt", {"model.pkl": FIXTURES / "binary" / "corrupted_with_globals.pkl"}
    )
    code, report = _scan(repo, tmp_path / "r.json", "--enforce")
    assert code == 1
    assert report["completeness"] == "INDETERMINATE"
    assert "HFS-096" in {f["rule_id"] for f in report["findings"]}


def test_change_after_trusted_baseline_is_flagged(safe_repo, tmp_path):
    baseline = tmp_path / "baseline.json"
    code, _ = _scan(safe_repo, tmp_path / "first.json", "--save-baseline", str(baseline))
    assert code == 0
    shutil.copy(
        FIXTURES / "binary" / "malicious_metadata.safetensors", safe_repo / "model.safetensors"
    )
    code, report = _scan(safe_repo, tmp_path / "second.json", "--baseline", str(baseline))
    assert code == 1
    assert "HFS-061" in {f["rule_id"] for f in report["findings"]}


@pytest.mark.parametrize("contents", [None, "{", "{}", "[]", '{"files": null}'])
def test_requested_baseline_must_be_available(safe_repo, tmp_path, contents, capsys):
    baseline = tmp_path / "missing_or_invalid.json"
    if contents is not None:
        baseline.write_text(contents, encoding="utf-8")
    report = tmp_path / "review.json"
    with pytest.raises(SystemExit) as exc:
        main([str(safe_repo), "--no-network", "--baseline", str(baseline), "--output", str(report)])
    assert exc.value.code == 2
    assert "--baseline" in capsys.readouterr().err
    assert not report.exists()


def test_current_risk_is_evaluated_before_drift(safe_repo, tmp_path):
    baseline = tmp_path / "trusted.json"
    code, _ = _scan(safe_repo, tmp_path / "first.json", "--save-baseline", str(baseline))
    assert code == 0
    shutil.copy(FIXTURES / "binary" / "malicious_os_system.pkl", safe_repo / "weights.pkl")
    code, report = _scan(safe_repo, tmp_path / "second.json", "--baseline", str(baseline))
    assert code == 1
    assert any(
        f["rule_id"] == "HFS-062" and "Risk score escalated" in f["evidence"]
        for f in report["findings"]
    )


def test_incomplete_inspection_preserves_existing_baseline(tmp_path, capsys):
    repo = _repo(
        tmp_path, "corrupt", {"model.pkl": FIXTURES / "binary" / "corrupted_with_globals.pkl"}
    )
    baseline = tmp_path / "approved.json"
    baseline.write_text("preserve", encoding="utf-8")
    code, report = _scan(
        repo, tmp_path / "r.json", "--fail-on", "never", "--save-baseline", str(baseline)
    )
    assert code == 1
    assert report["completeness"] == "INDETERMINATE"
    assert "Baseline not saved" in capsys.readouterr().err
    assert baseline.read_text(encoding="utf-8") == "preserve"


@pytest.mark.parametrize("fmt", ["text", "html", "sarif"])
def test_incomplete_status_survives_export(tmp_path, fmt):
    repo = _repo(
        tmp_path, "corrupt", {"model.pkl": FIXTURES / "binary" / "corrupted_with_globals.pkl"}
    )
    output = tmp_path / "report"
    args = [str(repo), "-m", "local", "--no-network", "--format", fmt, "--output", str(output)]
    assert main([*args, "--enforce"]) == 1
    body = output.read_text(encoding="utf-8")
    if fmt == "sarif":
        properties = json.loads(body)["runs"][0]["invocations"][0]["properties"]
        assert properties["completeness"] == "INDETERMINATE"
    else:
        assert "Completeness: INDETERMINATE" in body


@pytest.mark.parametrize("baseline_flag", ["--baseline", "--save-baseline"])
@pytest.mark.parametrize("writer", ["--output", "--aibom", "--runtime-policy"])
@pytest.mark.parametrize("alias", ["same", "hardlink", "symlink"])
def test_report_cannot_replace_baseline(safe_repo, tmp_path, baseline_flag, writer, alias, capsys):
    trusted = tmp_path / "trusted.json"
    trusted.write_bytes(b"preserve before any write")
    target = tmp_path / "alias.json"
    if alias == "hardlink":
        target.hardlink_to(trusted)
    elif alias == "symlink":
        target.symlink_to(trusted)
    else:
        target = trusted
    with pytest.raises(SystemExit) as exc:
        main([str(safe_repo), "--no-network", baseline_flag, str(trusted), writer, str(target)])
    assert exc.value.code == 2
    assert "require distinct paths" in capsys.readouterr().err
    assert trusted.read_bytes() == b"preserve before any write"


def test_failed_stat_stops_promotion(safe_repo, tmp_path, monkeypatch):
    def unavailable(path):
        raise PermissionError("metadata unavailable")

    monkeypatch.setattr("scanner.utils.file_filter.os.path.getsize", unavailable)
    baseline = tmp_path / "new.json"
    assert main([str(safe_repo), "--no-network", "--save-baseline", str(baseline)]) == 2
    assert not baseline.exists()


def test_html_escapes_target_and_error():
    from scanner.formatters.html_formatter import format_html
    from scanner.models import ScanResult

    result = ScanResult("<target>", "local", "test")
    result.error = "<error>"
    report = format_html(result)
    assert "&lt;target&gt;" in report
    assert "&lt;error&gt;" in report


def test_duplicate_members_indeterminate():
    import io
    import zipfile

    from scanner.analyzer.pickle_scanner import analyze_pickle_file

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as stream:
        stream.writestr("data.pkl", b"first")
        with pytest.warns(UserWarning):
            stream.writestr("data.pkl", b"second")
    findings = analyze_pickle_file("model.pt", archive.getvalue())
    assert any(f.rule_id == "HFS-096" for f in findings)


@pytest.mark.parametrize("artifact", ["malformed.gguf", "malformed.safetensors"])
def test_uninspectable_header_stops_release(tmp_path, artifact):
    baseline = tmp_path / "baseline.json"
    code, report = _scan(
        FIXTURES / "binary" / artifact,
        tmp_path / "report.json",
        "--enforce",
        "--save-baseline",
        str(baseline),
    )
    assert code != 0
    assert report["completeness"] == "INDETERMINATE"
    assert not baseline.exists()


@pytest.mark.parametrize("count", [1, 10001])
def test_unread_metadata_is_indeterminate(tmp_path, count):
    import struct

    target = tmp_path / "short.gguf"
    target.write_bytes(struct.pack("<4sIQQQ", b"GGUF", 3, 0, count, 1) + b"x")
    code, report = _scan(target, tmp_path / "r.json", "--enforce")
    assert code != 0
    assert report["completeness"] == "INDETERMINATE"
