"""Verify byte binding, not origin, safety, or the truth of a metric."""

import json

from scanner.av_assurance import assess_release, digest_bytes


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def assess_bound_reports(baseline, candidate, reports, raw_by_digest):
    """Require actual raw report bytes matching each declared digest and identity."""
    decision = assess_release(baseline, candidate, reports)
    failures = []
    for row in reports:
        if not isinstance(row, dict):
            continue
        digest = row.get("report_digest")
        if not isinstance(digest, str):
            failures.append("invalid digest reference")
            continue
        raw = raw_by_digest.get(digest)
        if not isinstance(raw, bytes) or digest_bytes(raw) != digest:
            failures.append("missing or mismatched report bytes: " + digest)
            continue
        try:
            body = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
            if not isinstance(body, dict) or any(
                key not in body or body[key] != row.get(key)
                for key in ("scenario", "release_digest", "result")
            ):
                raise ValueError("report identity mismatch")
        except (ValueError, RecursionError):
            failures.append("invalid or inconsistent report payload: " + digest)
    if failures:
        decision["state"] = "HOLD"
        decision["reasons"] = sorted(decision["reasons"] + failures)
    decision["report_integrity_errors"] = failures
    decision["origin_authenticated"] = False
    return decision
