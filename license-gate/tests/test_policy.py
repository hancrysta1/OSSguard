from datetime import date, timedelta

from ossguard_license_gate.policy import DEFAULT_POLICY, analyze, apply_policy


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


def test_no_exceptions_banned_license_still_blocks():
    policy = {"banned": ["AGPL-3.0-only"], "review_required": [], "exceptions": []}
    verdict = apply_policy({"AGPL-3.0-only": ["pkg-a"]}, [], policy)

    assert verdict["result"] == "BLOCK"
    assert verdict["banned"] == [{"license": "AGPL-3.0-only", "packages": ["pkg-a"]}]
    assert verdict["exempted"] == []


def test_valid_exception_exempts_package_from_block():
    tomorrow = (date.today() + timedelta(days=1)).isoformat()
    policy = {
        "banned": ["AGPL-3.0-only"],
        "review_required": [],
        "exceptions": [
            {
                "package": "pkg-a",
                "license": "AGPL-3.0-only",
                "reason": "법무팀 임시 승인",
                "approved_by": "legal-team",
                "expires": tomorrow,
            }
        ],
    }
    verdict = apply_policy({"AGPL-3.0-only": ["pkg-a"]}, [], policy)

    assert verdict["result"] == "PASS"
    assert verdict["banned"] == []
    assert verdict["exempted"] == [
        {
            "package": "pkg-a",
            "license": "AGPL-3.0-only",
            "reason": "법무팀 임시 승인",
            "approved_by": "legal-team",
            "expires": tomorrow,
        }
    ]


def test_expired_exception_does_not_exempt():
    yesterday = (date.today() - timedelta(days=1)).isoformat()
    policy = {
        "banned": ["AGPL-3.0-only"],
        "review_required": [],
        "exceptions": [
            {
                "package": "pkg-a",
                "license": "AGPL-3.0-only",
                "reason": "만료된 승인",
                "approved_by": "legal-team",
                "expires": yesterday,
            }
        ],
    }
    verdict = apply_policy({"AGPL-3.0-only": ["pkg-a"]}, [], policy)

    assert verdict["result"] == "BLOCK"
    assert verdict["banned"] == [{"license": "AGPL-3.0-only", "packages": ["pkg-a"]}]
    assert verdict["exempted"] == []
