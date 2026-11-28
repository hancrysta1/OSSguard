from datetime import date, timedelta

from app.services.ai import license_checker


def _patch_policy(monkeypatch, policy: dict):
    license_checker._load_policy.cache_clear()
    monkeypatch.setattr(
        license_checker,
        "_load_policy",
        lambda: {
            "banned": set(policy.get("banned") or []),
            "review_required": set(policy.get("review_required") or []),
            "exceptions": policy.get("exceptions") or [],
        },
    )


def test_no_exceptions_banned_license_still_blocks(monkeypatch):
    _patch_policy(monkeypatch, {"banned": ["AGPL-3.0-only"], "review_required": []})

    verdict = license_checker.apply_license_policy({"AGPL-3.0-only": ["pkg-a"]}, [])

    assert verdict["result"] == "BLOCK"
    assert verdict["banned"] == [{"license": "AGPL-3.0-only", "packages": ["pkg-a"]}]
    assert verdict["exempted"] == []


def test_valid_exception_exempts_package_from_block(monkeypatch):
    # 14일(_EXPIRING_SOON_DAYS) 안쪽이면 "곧 만료" 경고로 REVIEW가 되므로, 그 범위
    # 밖(30일)으로 둬서 "유효하고 당장 만료 걱정도 없는" 케이스를 검증한다.
    comfortably_valid = (date.today() + timedelta(days=30)).isoformat()
    _patch_policy(
        monkeypatch,
        {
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
        },
    )

    verdict = license_checker.apply_license_policy({"AGPL-3.0-only": ["pkg-a"]}, [])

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


def test_exception_without_expires_is_invalid_not_permanent(monkeypatch):
    # "만료일이 없는 예외는 영구적인 구멍이 된다"(docs/security/cicd-sca-insights.md
    # 아이디어 2) — license-gate(ossguard_license_gate.policy)와 같은 규율.
    _patch_policy(
        monkeypatch,
        {
            "banned": ["AGPL-3.0-only"],
            "review_required": [],
            "exceptions": [{"package": "pkg-a", "license": "AGPL-3.0-only", "reason": "영구 승인이라고 적어둔 예외"}],
        },
    )

    verdict = license_checker.apply_license_policy({"AGPL-3.0-only": ["pkg-a"]}, [])

    assert verdict["result"] == "BLOCK"
    assert len(verdict["invalid_exceptions"]) == 1
    assert "expires" in verdict["invalid_exceptions"][0]["invalid_reason"]


def test_expired_exception_does_not_exempt(monkeypatch):
    yesterday = (date.today() - timedelta(days=1)).isoformat()
    _patch_policy(
        monkeypatch,
        {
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
        },
    )

    verdict = license_checker.apply_license_policy({"AGPL-3.0-only": ["pkg-a"]}, [])

    assert verdict["result"] == "BLOCK"
    assert verdict["banned"] == [{"license": "AGPL-3.0-only", "packages": ["pkg-a"]}]
    assert verdict["exempted"] == []


def test_exception_only_covers_matching_package(monkeypatch):
    comfortably_valid = (date.today() + timedelta(days=30)).isoformat()
    _patch_policy(
        monkeypatch,
        {
            "banned": ["AGPL-3.0-only"],
            "review_required": [],
            "exceptions": [
                {"package": "pkg-a", "license": "AGPL-3.0-only", "reason": "x", "approved_by": "y", "expires": comfortably_valid}
            ],
        },
    )

    verdict = license_checker.apply_license_policy(
        {"AGPL-3.0-only": ["pkg-a", "pkg-b"]}, []
    )

    # pkg-a는 예외가 있지만 pkg-b는 없으니, pkg-b 하나 때문에라도 여전히 BLOCK —
    # 예외가 "banned 라이선스 전체"가 아니라 패키지 단위로만 적용된다는 걸 보장한다.
    assert verdict["result"] == "BLOCK"
    assert verdict["banned"] == [{"license": "AGPL-3.0-only", "packages": ["pkg-b"]}]
    assert verdict["exempted"] == [
        {"package": "pkg-a", "license": "AGPL-3.0-only", "reason": "x", "approved_by": "y", "expires": comfortably_valid}
    ]


def test_build_recommendations_surfaces_invalid_and_expiring_exceptions():
    # AI 추천 문구에도 "무효한 예외"/"곧 만료" 신호가 그대로 보여야 한다 — 게이트
    # 로직만 고치고 사용자에게 보이는 설명을 안 고치면 혼란이 그대로 남는다.
    policy_verdict = {
        "banned": [],
        "exempted": [],
        "invalid_exceptions": [
            {"package": "pkg-a", "license": "GPL-3.0-only", "invalid_reason": "reason이 비어 있음"}
        ],
        "exceptions_expiring_soon": [
            {"package": "pkg-b", "license": "MPL-2.0", "days_left": 3}
        ],
    }
    recs = license_checker._build_recommendations({}, [], [], set(), policy_verdict)

    assert any("pkg-a" in r and "무효" in r for r in recs)
    assert any("pkg-b" in r and "3일" in r for r in recs)
