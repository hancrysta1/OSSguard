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
    tomorrow = (date.today() + timedelta(days=1)).isoformat()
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
                    "expires": tomorrow,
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
            "expires": tomorrow,
        }
    ]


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
    _patch_policy(
        monkeypatch,
        {
            "banned": ["AGPL-3.0-only"],
            "review_required": [],
            "exceptions": [
                {"package": "pkg-a", "license": "AGPL-3.0-only", "reason": "x", "approved_by": "y"}
            ],
        },
    )

    verdict = license_checker.apply_license_policy(
        {"AGPL-3.0-only": ["pkg-a", "pkg-b"]}, []
    )

    assert verdict["result"] == "BLOCK"
    assert verdict["banned"] == [{"license": "AGPL-3.0-only", "packages": ["pkg-b"]}]
    assert verdict["exempted"] == [
        {"package": "pkg-a", "license": "AGPL-3.0-only", "reason": "x", "approved_by": "y", "expires": None}
    ]
