# Automotive release assurance (research proposal, December 16, 2026)

## Scope

This additive offline prototype links declared component digests and scenario reports to a candidate AV release. It never approves public-road deployment. It is not an ISO 26262, ISO 21448, UNECE R156 or UL 4600 compliance claim. Neither Tesla nor Waymo has supplied proprietary models, software, hardware or test reports. No company affiliation is implied.

## Motivation and public sources

- Tesla NHTSA Engineering Analysis EA26002: degraded visibility and driver warning, including changes to degradation detection software and update applicability. https://static.nhtsa.gov/odi/inv/2026/INOA-EA26002-10023.pdf
- Waymo NHTSA recall 26E086: closed freeway lanes; report November 19, acknowledgment November 23, 2026. https://static.nhtsa.gov/odi/rcl/2026/RCAK-26E086-9086.pdf
- NVIDIA Halos SAFE, December 10, 2026: scenario-based AV evaluation and traceable evidence. https://developer.nvidia.com/blog/how-to-evaluate-autonomous-vehicle-behavior-and-safety-performance-with-nvidia-halos-safe/
- NIST perception sensitivity research: https://www.nist.gov/publications/assessment-sensitivity-autonomous-vehicle-perception
- Wyoming I-80 connected vehicle pilot (historical, not a Waymo deployment): https://www.itskrs.its.dot.gov/decision-support/case-study/piloting-connected-vehicle-technology-interstate-80-wyoming

These sources motivate test categories, not claims that artifact corruption or inadequate provenance caused the incidents.

## Stage 0: current branch

Run python -m pytest tests/test_av_assurance.py -q. The module rejects incomplete component manifests and missing, duplicate, failed or stale reports. Any component digest change invalidates all prior release-bound reports. A structurally complete set remains unverified; deployment_authorized is always false. Digests supplied by callers are not authenticated, and report bytes are not retrieved or verified. No selective reuse, signature validation, scanner integration or real vehicle inference is implemented here.

## Stage 1: genuine model and harness experiments (NOT RUN)

- NVIDIA Alpamayo open model family + AlpaSim + Halos SAFE: https://www.nvidia.com/en-us/solutions/autonomous-vehicles/alpamayo/ ; https://github.com/NVlabs/alpasim ; https://github.com/NVIDIA/halos-safe . Pin licensed model revision, actual artifact digest, simulator, scenario and KPI configurations. Requires compatible GPU compute and authorized data.
- Waymax + Waymo Open Motion Dataset baseline policies: https://github.com/waymo-research/waymax . Motion-level closed-loop evaluation only; does not validate camera degradation or reproduce proprietary Waymo ADS.
- CARLA Leaderboard 2.1 + compatible public driving policy: https://leaderboard.carla.org/ . Use controlled simulated visibility, lane closures and hand-signal cases only when supported by the simulator and annotated scenario definition. Verify model license and dataset availability.
- ONNX Runtime/TensorRT: compare a licensed compatible perception model before and after supported conversion or precision changes; capture target runtime, hardware, calibration and measured latency. This is not a full driving policy validation.

Use paired scenario IDs, fixed seeds, baseline/candidate checkpoints, predefined thresholds, raw output hashes, independently reviewed metric definitions and a no-change control. Record collision/infraction rates, closed-lane entry, degradation detection and warning time, scenario completion, tail latency, confidence intervals and failed/skipped/unsupported scenarios. Do not aggregate away safety-critical failures. Simulation cannot certify real-road safety.

## Stage 2: assurance graph (proposed)

Integrate the existing static scanner's actual artifact findings with signed release manifests, authenticated harness receipts, verified report bytes, a dependency graph mapping safety claims to artifacts and test conditions, and human review. Start with full revalidation, then test selective revalidation against a full-rerun oracle. Any unknown dependency or missing evidence requires a hold. Compare missed regressions, unnecessary evaluations, compute consumption and traceability. Independent review, HIL/track/fleet evidence and organization-specific approval are required before any safety claim.

No current implementation is a substitute for established automotive safety processes or NVIDIA Halos SAFE.
