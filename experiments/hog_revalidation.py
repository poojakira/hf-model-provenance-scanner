"""Local, non-safety component revalidation experiment; never approves deployment."""

import argparse
import hashlib
import json
import platform
import time
from pathlib import Path

import cv2
import numpy as np
import psutil
import safetensors
import skimage
from safetensors.numpy import load, save

from scanner.analyzer import safetensors_scanner as analyzer
from scanner.rules import definitions


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def key_for(task, dependencies):
    return digest(encode({"task": task, "dependencies": dependencies}))


def execute(task, deps, fn, cache, reuse=False):
    key = key_for(task, deps)
    if reuse and key in cache:
        raw, expected = cache[key]
        if digest(raw) != expected:
            raise ValueError("cached receipt digest mismatch")
        receipt = json.loads(raw)
        if receipt["key"] != key or receipt["task"] != task or receipt["dependencies"] != deps:
            raise ValueError("cached receipt identity mismatch")
        return {"receipt": receipt, "digest": expected, "reused": True, "ms": 0.0, "cpu_s": 0.0}
    start = time.perf_counter()
    cpu = time.process_time()
    result = fn()
    receipt = {"key": key, "task": task, "dependencies": deps, "result": result}
    raw = encode(receipt)
    expected = digest(raw)
    cache[key] = (raw, expected)
    return {
        "receipt": receipt,
        "digest": expected,
        "reused": False,
        "ms": (time.perf_counter() - start) * 1000,
        "cpu_s": time.process_time() - cpu,
    }


def scan(raw):
    findings = analyzer.analyze_safetensors_file("weights.safetensors", raw)
    return [
        {"rule": f.rule_id, "severity": f.severity.value, "evidence": f.evidence} for f in findings
    ]


def decode(raw):
    image = cv2.imdecode(np.frombuffer(raw, np.uint8), cv2.IMREAD_COLOR)
    if image is None:
        raise ValueError("image decode failed")
    return image


def infer(raw, image_raw):
    weights = load(raw)["weights"].astype(np.float32)
    hog = cv2.HOGDescriptor()
    hog.setSVMDetector(weights)
    image = decode(image_raw)
    boxes, scores = hog.detectMultiScale(image, winStride=(8, 8), scale=1.05)
    return {"boxes": np.asarray(boxes).tolist(), "scores": np.asarray(scores).tolist()}


def suite(raw, images, common, cache, reuse=False):
    rows = []
    rows.append(
        execute("static_scan", dict(common, weights=digest(raw)), lambda: scan(raw), cache, reuse)
    )
    for name, data in images.items():
        deps = dict(common, image=digest(data))
        rows.append(
            execute(
                "decode:" + name, deps, lambda data=data: list(decode(data).shape), cache, reuse
            )
        )
        rows.append(
            execute(
                "infer:" + name,
                dict(deps, weights=digest(raw)),
                lambda data=data: infer(raw, data),
                cache,
                reuse,
            )
        )
    return rows


def summarize(rows, wall, rss):
    return {
        "executed": sum(not r["reused"] for r in rows),
        "reused": sum(r["reused"] for r in rows),
        "wall_ms": wall,
        "task_cpu_s": sum(r["cpu_s"] for r in rows),
        "rss_after_bytes": rss,
        "rows": rows,
    }


def run(out):
    out.mkdir(parents=True, exist_ok=True)
    cv2.setNumThreads(1)
    weights = cv2.HOGDescriptor_getDefaultPeopleDetector().astype(np.float32)
    baseline = save({"weights": weights})
    candidate = save({"weights": weights.astype(np.float16)})
    (out / "baseline.safetensors").write_bytes(baseline)
    (out / "candidate.safetensors").write_bytes(candidate)
    images = {
        n: (Path(skimage.__file__).parent / "data" / n).read_bytes()
        for n in ("camera.png", "astronaut.png", "motorcycle_left.png")
    }
    runtime = {
        "python": platform.python_version(),
        "machine": platform.machine(),
        "opencv": cv2.__version__,
        "numpy": np.__version__,
        "safetensors": safetensors.__version__,
        "cpu": platform.processor(),
        "threads": cv2.getNumThreads(),
    }
    common = {
        "runtime": digest(encode(runtime)),
        "experiment": digest(Path(__file__).read_bytes()),
        "analyzer": digest(Path(analyzer.__file__).read_bytes()),
        "rules": digest(Path(definitions.__file__).read_bytes()),
        "policy": digest(b"local-component-v1:no-deployment;exact-dependencies;same-process-only"),
    }
    cache = {}
    proc = psutil.Process()
    stages = {}
    for name, raw, current_cache, reuse in [
        ("baseline", baseline, cache, False),
        ("candidate_selective", candidate, cache, True),
        ("candidate_full", candidate, {}, False),
    ]:
        t = time.perf_counter()
        rows = suite(raw, images, common, current_cache, reuse)
        stages[name] = summarize(rows, (time.perf_counter() - t) * 1000, proc.memory_info().rss)
    full = stages["candidate_full"]["rows"]
    selective = stages["candidate_selective"]["rows"]
    mismatches = [
        a["receipt"]["task"]
        for a, b in zip(full, selective, strict=True)
        if a["digest"] != b["digest"]
    ]
    report = {
        "scope": "same-process component experiment; unlabeled photos, not road data",
        "runtime": runtime,
        "dependencies": common,
        "baseline_sha256": digest(baseline),
        "candidate_sha256": digest(candidate),
        "baseline_bytes": len(baseline),
        "candidate_bytes": len(candidate),
        "stages": stages,
        "oracle_mismatches": mismatches,
        "origin_authenticated": False,
        "deployment_authorized": False,
        "review": "HOLD: no authenticated automotive scenario evidence",
    }
    (out / "report.json").write_bytes(encode(report) + b"\n")
    if mismatches:
        raise RuntimeError("selective revalidation differs from full oracle")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    run(parser.parse_args().output)
