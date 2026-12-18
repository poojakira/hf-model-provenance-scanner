"""Offline research prototype: bind scenario evidence to an exact AV release.

Never controls a vehicle, executes model files, or authorizes deployment.
Caller-supplied digests and reports are not independently authenticated.
"""

import hashlib
import json
import re
from collections.abc import Mapping

COMPONENTS = frozenset(
    {
        "model_weights",
        "model_loader",
        "preprocessing",
        "planner",
        "runtime",
        "hardware_config",
        "sensor_calibration",
        "map",
        "odd",
        "scenario_suite",
        "harness",
        "acceptance_policy",
        "dataset",
    }
)
SCENARIOS = frozenset(
    {
        "degraded_visibility",
        "closed_lane",
        "traffic_controller",
        "nominal_regression",
        "sensor_degradation",
        "latency_deadline",
    }
)
HEX = re.compile(r"[0-9a-f]{64}")


def digest_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _digest(value: object) -> bool:
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def release_digest(components: Mapping[str, str]) -> str:
    if set(components) != COMPONENTS or not all(_digest(v) for v in components.values()):
        raise ValueError("Incomplete or invalid release manifest")
    return digest_bytes(
        json.dumps(dict(components), sort_keys=True, separators=(",", ":")).encode("utf-8")
    )


def assess_release(
    baseline: Mapping[str, str], candidate: Mapping[str, str], reports: list[dict]
) -> dict:
    """Require new exact-release evidence after any component changes.

    A matching report is only a structural match, never a trusted safety result.
    Unknown, missing, duplicated or failed evidence remains on hold.
    """
    old = release_digest(baseline)
    new = release_digest(candidate)
    changed = sorted(k for k in COMPONENTS if baseline[k] != candidate[k])
    reasons = []
    seen = set()
    required = {"scenario", "release_digest", "result", "report_digest"}
    for report in reports:
        if not isinstance(report, dict) or set(report) != required:
            reasons.append("invalid report schema")
            continue
        scenario = report["scenario"]
        if not isinstance(scenario, str) or scenario not in SCENARIOS:
            reasons.append("unknown scenario")
            continue
        if scenario in seen:
            reasons.append("duplicate scenario: " + scenario)
        seen.add(scenario)
        if report["release_digest"] != new:
            reasons.append("stale release evidence: " + scenario)
        if report["result"] != "PASS":
            reasons.append("non-passing evidence: " + scenario)
        if not _digest(report["report_digest"]):
            reasons.append("invalid report digest: " + scenario)
    reasons.extend("missing scenario: " + s for s in sorted(SCENARIOS - seen))
    return {
        "baseline_digest": old,
        "candidate_digest": new,
        "changed_components": changed,
        "state": "HOLD" if reasons else "STRUCTURALLY_COMPLETE_UNVERIFIED",
        "reasons": sorted(reasons),
        "deployment_authorized": False,
    }
