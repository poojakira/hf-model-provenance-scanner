import pytest

from scanner.av_assurance import COMPONENTS, SCENARIOS, assess_release, digest_bytes, release_digest


def manifest():
    return {key: digest_bytes(key.encode()) for key in COMPONENTS}


def reports(bundle):
    return [
        {
            "scenario": name,
            "release_digest": release_digest(bundle),
            "result": "PASS",
            "report_digest": digest_bytes(name.encode()),
        }
        for name in sorted(SCENARIOS)
    ]


def test_complete_is_never_deployment_approval():
    base = manifest()
    result = assess_release(base, base, reports(base))
    assert result["state"] == "STRUCTURALLY_COMPLETE_UNVERIFIED"
    assert result["deployment_authorized"] is False


@pytest.mark.parametrize("component", sorted(COMPONENTS))
def test_every_component_change_invalidates_prior_reports(component):
    base = manifest()
    updated = dict(base)
    updated[component] = digest_bytes(b"changed")
    result = assess_release(base, updated, reports(base))
    assert result["state"] == "HOLD"
    assert result["changed_components"] == [component]


def test_missing_duplicate_failed_report():
    base = manifest()
    rows = reports(base)
    rows[0]["result"] = "FAIL"
    rows.pop()
    rows.append(rows[0])
    result = assess_release(base, base, rows)
    assert result["state"] == "HOLD"
    assert any("duplicate" in reason for reason in result["reasons"])
    assert any("missing" in reason for reason in result["reasons"])
    assert any("non-passing" in reason for reason in result["reasons"])


def test_incomplete_manifest_rejected():
    base = manifest()
    base.pop("hardware_config")
    with pytest.raises(ValueError):
        release_digest(base)


def test_unknown_scenario_rejected():
    base = manifest()
    rows = reports(base)
    rows[0]["scenario"] = "unrecognized"
    assert assess_release(base, base, rows)["state"] == "HOLD"
