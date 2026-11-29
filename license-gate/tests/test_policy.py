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
    assert verdict["unassessed_license_count"] == 1


def test_unassessed_license_count_is_not_truncated_like_the_display_list():
    # unassessed_license_packages는 표시용으로 20개까지만 자른다 — review_count
    # 집계는 이 잘린 길이가 아니라 unassessed_license_count(전체 개수)를 써야 한다.
    packages = [{"name": f"pkg-{i}", "licenseConcluded": "NOASSERTION"} for i in range(25)]
    verdict = analyze(_sbom(packages))["policy_verdict"]
    assert len(verdict["unassessed_license_packages"]) == 20
    assert verdict["unassessed_license_count"] == 25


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
    # 14일(_EXPIRING_SOON_DAYS) 안쪽이면 "곧 만료" 경고로 REVIEW가 되므로, 그 범위
    # 밖(30일)으로 둬서 "유효하고 당장 만료 걱정도 없는" 깨끗한 케이스를 검증한다.
    comfortably_valid = (date.today() + timedelta(days=30)).isoformat()
    policy = {
        "banned": ["AGPL-3.0-only"],
        "review_required": [],
        "exceptions": [
            {
                "package": "pkg-a",
                "license": "AGPL-3.0-only",
                "reason": "법무팀 임시 승인",
                "approved_by": "legal-team",
                "expires": comfortably_valid,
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
            "expires": comfortably_valid,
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


def test_exception_without_expires_is_invalid_not_permanent():
    # "만료일이 없는 예외는 영구적인 구멍이 된다"(docs/security/cicd-sca-insights.md
    # 아이디어 2) — reason/approved_by는 있어도 expires가 없으면 적용되지 않는다.
    policy = {
        "banned": ["AGPL-3.0-only"],
        "review_required": [],
        "exceptions": [
            {"package": "pkg-a", "license": "AGPL-3.0-only", "reason": "영구 승인이라고 적어둔 예외", "approved_by": "x"}
        ],
    }
    verdict = apply_policy({"AGPL-3.0-only": ["pkg-a"]}, [], policy)

    assert verdict["result"] == "BLOCK"  # 예외가 적용 안 됐으니 그대로 차단
    assert len(verdict["invalid_exceptions"]) == 1
    assert "expires" in verdict["invalid_exceptions"][0]["invalid_reason"]


def test_exception_without_reason_is_invalid():
    tomorrow = (date.today() + timedelta(days=1)).isoformat()
    policy = {
        "banned": ["AGPL-3.0-only"],
        "review_required": [],
        "exceptions": [{"package": "pkg-a", "license": "AGPL-3.0-only", "reason": "", "expires": tomorrow}],
    }
    verdict = apply_policy({"AGPL-3.0-only": ["pkg-a"]}, [], policy)

    assert verdict["result"] == "BLOCK"
    assert len(verdict["invalid_exceptions"]) == 1
    assert "reason" in verdict["invalid_exceptions"][0]["invalid_reason"]


def test_exception_expiring_too_far_in_future_is_invalid():
    # "만료일을 습관적으로 1년 뒤로 적는 문화"를 막는 상한(90일, 아이디어 2).
    far_future = (date.today() + timedelta(days=400)).isoformat()
    policy = {
        "banned": ["AGPL-3.0-only"],
        "review_required": [],
        "exceptions": [
            {"package": "pkg-a", "license": "AGPL-3.0-only", "reason": "장기 승인", "expires": far_future}
        ],
    }
    verdict = apply_policy({"AGPL-3.0-only": ["pkg-a"]}, [], policy)

    assert verdict["result"] == "BLOCK"
    assert len(verdict["invalid_exceptions"]) == 1
    assert "90일" in verdict["invalid_exceptions"][0]["invalid_reason"]


def test_exception_expiring_soon_still_applies_but_warns():
    soon = (date.today() + timedelta(days=5)).isoformat()
    policy = {
        "banned": ["AGPL-3.0-only"],
        "review_required": [],
        "exceptions": [
            {"package": "pkg-a", "license": "AGPL-3.0-only", "reason": "임시 승인", "expires": soon}
        ],
    }
    verdict = apply_policy({"AGPL-3.0-only": ["pkg-a"]}, [], policy)

    # 아직 유효해서 BLOCK은 아니지만, 곧 만료되니 조용히 넘어가지 않고 REVIEW로 띄운다.
    assert verdict["result"] == "REVIEW"
    assert verdict["banned"] == []
    assert len(verdict["exceptions_expiring_soon"]) == 1
    assert verdict["exceptions_expiring_soon"][0]["days_left"] == 5
