"""G0 transport and static inspection preflight. Never executes an ONNX model."""

import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from huggingface_hub import HfApi

from experiments.research_download import DEFAULT_LIMIT, download

REPO = "AutowareFoundation/domain_seg"
MODEL = "models/domainseg_fp32.onnx"
OUT = Path("av-run-evidence")


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def main():
    OUT.mkdir(exist_ok=True)
    api = HfApi(endpoint="https://huggingface.co", token=False)
    # Discovery is not an evaluation pin. Resolve once, then use only that
    # immutable revision for metadata and bytes. Preserve it for later review.
    revision = api.model_info(REPO, token=False, timeout=30).sha
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise RuntimeError("Immutable Hub revision unavailable")
    info = api.model_info(REPO, revision=revision, files_metadata=True, token=False, timeout=30)
    if info.sha != revision:
        raise RuntimeError("Hub metadata revision mismatch")
    matches = [entry for entry in info.siblings if entry.rfilename == MODEL]
    if len(matches) != 1:
        raise RuntimeError("Expected exactly one checkpoint metadata entry")
    item = matches[0]
    lfs = item.lfs
    if lfs is None or lfs.size != item.size:
        raise RuntimeError("Missing or inconsistent publisher LFS metadata")
    expected = lfs.sha256
    metadata = {
        "repo": REPO,
        "revision": revision,
        "filename": MODEL,
        "bytes": item.size,
        "sha256": expected,
        "scope": "G0 transport discovery only; not a preregistered G1 evaluation",
    }
    (OUT / "publisher-metadata.json").write_text(json.dumps(metadata, indent=2))
    print(json.dumps(metadata), flush=True)
    with tempfile.TemporaryDirectory(prefix="domainseg-g0-") as directory:
        path = Path(directory) / "model.onnx"
        receipt = download(
            REPO, revision, MODEL, path, size=item.size, sha256=expected, limit=DEFAULT_LIMIT
        )
        (OUT / "download-receipt.json").write_text(json.dumps(receipt, indent=2))
        report = OUT / "baseline-scan.json"
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "scanner.cli",
                str(path),
                "--mode",
                "local",
                "--no-network",
                "--enforce",
                "--max-binary-mb",
                "256",
                "--format",
                "json",
                "--output",
                str(report),
            ],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        (OUT / "baseline-scan.log").write_text(proc.stdout + proc.stderr)
        if not report.is_file() or sha(path) != expected:
            raise RuntimeError("Missing scanner evidence or changed checkpoint bytes")
        result = json.loads(report.read_text())
        accepted = (
            proc.returncode == 0
            and result.get("completeness") == "COMPLETE"
            and result.get("files_scanned") == 1
            and result.get("files_skipped") == 0
            and not result.get("error")
        )
        status = {
            "checkpoint_sha256": expected,
            "report_sha256": sha(report),
            "scanner_exit_code": proc.returncode,
            "completeness": result.get("completeness"),
            "static_inspection_passed": accepted,
            "model_executed": False,
            "deployment_authorized": False,
            "review": "HOLD",
        }
        (OUT / "preflight.json").write_text(json.dumps(status, indent=2))
        print(json.dumps(status), flush=True)
        if not accepted:
            raise RuntimeError("Static inspection rejected checkpoint; inference is prohibited")


if __name__ == "__main__":
    main()
