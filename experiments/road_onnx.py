"""Bounded offline roadwork perception comparison, not driving-policy validation."""

import hashlib
import json
import platform
import subprocess
import sys
import time
from pathlib import Path

import numpy as np
import onnx
import onnxruntime as ort
import psutil
from huggingface_hub import HfApi, hf_hub_download
from PIL import Image, ImageEnhance

REPO = "AutowareFoundation/domain_seg"
MODEL = "models/domainseg_fp32.onnx"
IMAGE = "assets/highway.jpg"
OUT = Path("av-run-evidence")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def scan(path, label):
    report = OUT / (label + "-scan.json")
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
            "--format",
            "json",
            "--output",
            str(report),
        ],
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    (OUT / (label + "-scan.log")).write_text(proc.stdout + proc.stderr)
    if not report.is_file() or proc.returncode not in (0, 1):
        raise RuntimeError("Scanner did not produce a valid report")
    return {
        "exit_code": proc.returncode,
        "sha256": sha(report),
        "artifact_sha256": sha(path),
        "report": json.loads(report.read_text()),
    }


def session(path, optimized=None):
    opt = ort.SessionOptions()
    opt.intra_op_num_threads = 2
    opt.inter_op_num_threads = 1
    opt.graph_optimization_level = (
        ort.GraphOptimizationLevel.ORT_ENABLE_BASIC
        if optimized
        else ort.GraphOptimizationLevel.ORT_DISABLE_ALL
    )
    if optimized:
        opt.optimized_model_filepath = str(optimized)
    start = time.perf_counter()
    result = ort.InferenceSession(str(path), sess_options=opt, providers=["CPUExecutionProvider"])
    return result, (time.perf_counter() - start) * 1000


def checked(path):
    model = onnx.load(str(path), load_external_data=False)
    if any(t.data_location == onnx.TensorProto.EXTERNAL for t in model.graph.initializer):
        raise ValueError("External weights unsupported")
    if any(n.domain not in ("", "ai.onnx") for n in model.graph.node):
        raise ValueError("Nonstandard operator domain unsupported")
    if any(n.op_type in ("If", "Loop", "Scan") for n in model.graph.node):
        raise ValueError("Nested control flow unsupported")
    onnx.checker.check_model(model, full_check=True)


def main():
    OUT.mkdir(exist_ok=True)
    info = HfApi().model_info(REPO, files_metadata=True, token=False)
    revision = info.sha
    if not revision or len(revision) != 40:
        raise RuntimeError("Unresolved revision")
    sizes = {s.rfilename: s.size for s in info.siblings}
    for name, limit in [(MODEL, 100_000_000), (IMAGE, 10_000_000)]:
        if sizes.get(name) is None or not 0 < sizes[name] <= limit:
            raise RuntimeError("Artifact size unavailable or exceeds bound: " + name)
    path = Path(hf_hub_download(REPO, MODEL, revision=revision, token=False))
    image_path = Path(hf_hub_download(REPO, IMAGE, revision=revision, token=False))
    image = Image.open(image_path).convert("RGB").resize((640, 320))
    candidate = OUT / "optimized.onnx"
    checked(path)
    base_scan = scan(path, "baseline")
    # Scanner is advisory for this isolated, known-publisher research execution;
    # every scanner finding is preserved and release review remains HOLD.
    base, base_ms = session(path)
    _, _ = session(path, candidate)
    checked(candidate)
    cand_scan = scan(candidate, "candidate")
    transformed, candidate_ms = session(candidate)
    rows = []
    process = psutil.Process()
    for name, photo in [
        ("publisher_example", image),
        ("contrast_stress", ImageEnhance.Contrast(image).enhance(0.4)),
        ("brightness_stress", ImageEnhance.Brightness(image).enhance(1.5)),
    ]:
        x = np.asarray(photo, dtype=np.float32) / 255
        x = (
            (x - np.array([0.485, 0.456, 0.406], np.float32))
            / np.array([0.229, 0.224, 0.225], np.float32)
        ).transpose(2, 0, 1)[None]
        output = []
        metrics = []
        for label, sess in [("baseline", base), ("candidate", transformed)]:
            start = time.perf_counter()
            cpu = time.process_time()
            y = sess.run(None, {sess.get_inputs()[0].name: x})[0]
            elapsed = (time.perf_counter() - start) * 1000
            if y.shape != (1, 1, 320, 640) or not np.isfinite(y).all():
                raise ValueError("Invalid output")
            output.append(y)
            saved = OUT / (name + "-" + label + ".npy")
            np.save(saved, y, allow_pickle=False)
            metrics.append(
                {
                    "label": label,
                    "ms": elapsed,
                    "cpu_s": time.process_time() - cpu,
                    "rss_bytes": process.memory_info().rss,
                    "output_sha256": sha(saved),
                    "positive_pixels": int((y > 0).sum()),
                }
            )
        a, b = output
        rows.append(
            {
                "scenario": name,
                "input_sha256": hashlib.sha256(x.tobytes()).hexdigest(),
                "max_abs_delta": float(np.max(np.abs(a - b))),
                "changed_mask_pixels": int(np.count_nonzero((a > 0) != (b > 0))),
                "measurements": metrics,
            }
        )
    report = {
        "model_repo": REPO,
        "revision": revision,
        "model_sha256": sha(path),
        "model_bytes": path.stat().st_size,
        "candidate_sha256": sha(candidate),
        "candidate_bytes": candidate.stat().st_size,
        "image_sha256": sha(image_path),
        "runtime": ort.__version__,
        "hardware": platform.machine(),
        "baseline_load_ms": base_ms,
        "candidate_load_ms": candidate_ms,
        "baseline_scan": base_scan,
        "candidate_scan": cand_scan,
        "rows": rows,
        "scope": "Publisher example, two artificial photometric perturbations; no labels or driving simulator",
        "deployment_authorized": False,
        "review": "HOLD",
    }
    (OUT / "report.json").write_text(json.dumps(report, indent=2, allow_nan=False))
    # Do not redistribute the checkpoint or optimized model in workflow artifacts.
    candidate.unlink()
    print(json.dumps({k: v for k, v in report.items() if not k.endswith("_scan")}, indent=2))


if __name__ == "__main__":
    main()
