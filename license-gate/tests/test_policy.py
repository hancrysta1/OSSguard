from ossguard_license_gate.policy import DEFAULT_POLICY, analyze


def _sbom(packages):
    return {"packages": packages}


def test_all_permissive_passes():
    result = analyze(_sbom([
        {"name": "a", "licenseConcluded": "MIT"},
        {"name": "b", "licenseConcluded": "Apache-2.0"},
    ]))
    assert result["policy_verdict"]["result"] == "PASS"


def test_review_required_license_flags_review():
    result = analyze(_sbom([{"name": "c", "licenseConcluded": "GPL-3.0-only"}]))
    verdict = result["policy_verdict"]
    assert verdict["result"] == "REVIEW"
    assert verdict["review_required"][0]["license"] == "GPL-3.0-only"


def test_banned_license_blocks():
    result = analyze(_sbom([{"name": "d", "licenseConcluded": "AGPL-3.0-only"}]))
    verdict = result["policy_verdict"]
    assert verdict["result"] == "BLOCK"
    assert verdict["banned"][0]["packages"] == ["d"]


def test_unassessed_license_flags_review():
    result = analyze(_sbom([{"name": "e", "licenseConcluded": "NOASSERTION"}]))
    verdict = result["policy_verdict"]
    assert verdict["result"] == "REVIEW"
    assert verdict["unassessed_license_packages"] == ["e"]


def test_custom_policy_overrides_default():
    custom_policy = {"banned": ["MIT"], "review_required": []}
    result = analyze(_sbom([{"name": "f", "licenseConcluded": "MIT"}]), policy=custom_policy)
    assert result["policy_verdict"]["result"] == "BLOCK"


def test_default_policy_is_builtin_constant():
    assert "AGPL-3.0-only" in DEFAULT_POLICY["banned"]
