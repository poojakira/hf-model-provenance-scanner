"""CPU component experiment, not an AV benchmark or safety evaluation."""

import argparse
import hashlib
import importlib.metadata as md
import json
import platform
import time
from pathlib import Path

import cv2
import numpy as np
import psutil
import skimage


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(out):
    out.mkdir(parents=True, exist_ok=True)
    cv2.setNumThreads(1)
    proc = psutil.Process()
    start = time.perf_counter()
    weights = cv2.HOGDescriptor_getDefaultPeopleDetector().astype("<f4")
    load_ms = (time.perf_counter() - start) * 1000
    base, candidate = out / "baseline.npy", out / "candidate.npy"
    np.save(base, weights, allow_pickle=False)
    np.save(candidate, weights.astype("<f2"), allow_pickle=False)
    rows = []
    for name in ("camera.png", "astronaut.png", "motorcycle_left.png"):
        path = Path(skimage.__file__).parent / "data" / name
        image = cv2.imread(str(path))
        if image is None:
            raise ValueError(f"Unreadable input: {path}")
        row = {"input": name, "sha256": sha(path), "shape": list(image.shape)}
        for label, artifact in [("baseline", base), ("candidate", candidate)]:
            t = time.perf_counter()
            w = np.load(artifact, allow_pickle=False).astype(np.float32)
            hog = cv2.HOGDescriptor()
            hog.setSVMDetector(w)
            artifact_load_ms = (time.perf_counter() - t) * 1000
            timings = []
            outputs = []
            cpu_start = proc.cpu_times()
            for _ in range(3):
                t = time.perf_counter()
                boxes, scores = hog.detectMultiScale(image, winStride=(8, 8), scale=1.05)
                patch = cv2.resize(image, (64, 128))
                features = hog.compute(patch).ravel()
                score = float(np.dot(features, w[:-1]) + w[-1])
                timings.append((time.perf_counter() - t) * 1000)
                outputs.append(
                    {
                        "boxes": np.asarray(boxes).tolist(),
                        "scores": np.asarray(scores).tolist(),
                        "window_score": score,
                    }
                )
            cpu_end = proc.cpu_times()
            row[label] = {
                "load_ms": artifact_load_ms,
                "inference_ms": timings,
                "outputs": outputs,
                "rss_after_bytes": proc.memory_info().rss,
                "cpu_seconds": cpu_end.user + cpu_end.system - cpu_start.user - cpu_start.system,
            }
        b, c = row["baseline"]["outputs"][0], row["candidate"]["outputs"][0]
        row["window_score_abs_delta"] = abs(b["window_score"] - c["window_score"])
        row["boxes_equal"] = b["boxes"] == c["boxes"]
        rows.append(row)
    report = {
        "scope": "unlabeled installed real photographs; not driving dataset or AV evaluation",
        "model": "OpenCV built-in default HOG/SVM people detector",
        "runtime": {
            "opencv": cv2.__version__,
            "distribution": md.version("opencv-python"),
            "numpy": np.__version__,
            "scikit_image": skimage.__version__,
            "python": platform.python_version(),
            "hardware": platform.machine(),
            "threads": cv2.getNumThreads(),
        },
        "transformation": "float32 to float16 storage then float32 computation; not FP16 inference",
        "model_load_ms": load_ms,
        "baseline_sha256": sha(base),
        "candidate_sha256": sha(candidate),
        "baseline_bytes": base.stat().st_size,
        "candidate_bytes": candidate.stat().st_size,
        "max_weight_abs_delta": float(
            np.max(np.abs(weights - np.load(candidate).astype(np.float32)))
        ),
        "rows": rows,
        "deployment_authorized": False,
        "release_review": "HOLD: changed artifact; no authenticated AV scenario evidence",
    }
    (out / "report.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    run(parser.parse_args().output)
