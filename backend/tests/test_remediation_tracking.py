"""remediation_tracking.py — 발견→조치 추적(신규/해결/진행 중+경과일) 검증."""

from datetime import datetime, timedelta

from app.services.remediation_tracking import (
    build_remediation_report,
    compute_days_open,
    diff_findings,
    extract_finding_keys,
)


def test_extract_finding_keys_covers_banned_review_and_invalid_exceptions():
    raw_result = {
        "banned": [{"license": "AGPL-3.0-only", "packages": ["pkg-a"]}],
        "review_required": [{"license": "GPL-3.0-only", "packages": ["pkg-b"]}],
        "invalid_exceptions": [{"package": "pkg-c", "license": "MPL-2.0", "invalid_reason": "x"}],
    }
    keys = extract_finding_keys(raw_result)
    assert keys == {
        "banned:AGPL-3.0-only:pkg-a",
        "review:GPL-3.0-only:pkg-b",
        "invalid_exception:pkg-c:MPL-2.0",
    }


def test_extract_finding_keys_covers_typosquat_findings():
    raw_result = {"findings": [{"file": "requirements.txt", "package": "requosts", "official_package": "requests"}]}
    keys = extract_finding_keys(raw_result)
    assert keys == {"typosquat:requirements.txt:requosts"}


def test_diff_findings_first_scan_is_all_new():
    diff = diff_findings(None, {"a", "b"})
    assert diff == {"new": ["a", "b"], "resolved": [], "carried_over": []}


def test_diff_findings_classifies_new_resolved_carried_over():
    diff = diff_findings(previous_keys={"a", "b"}, current_keys={"b", "c"})
    assert diff["new"] == ["c"]
    assert diff["resolved"] == ["a"]
    assert diff["carried_over"] == ["b"]


def test_compute_days_open_counts_consecutive_appearances_only():
    now = datetime(2026, 11, 29)
    snapshots_desc = [
        {"ran_at": datetime(2026, 11, 29), "finding_keys": {"x"}},
        {"ran_at": datetime(2026, 11, 20), "finding_keys": {"x"}},
        {"ran_at": datetime(2026, 11, 10), "finding_keys": set()},  # 그때는 없었음 — 여기서 끊김
        {"ran_at": datetime(2026, 11, 1), "finding_keys": {"x"}},
    ]
    # 11/10에 없었다가 11/20에 다시 생겼으니, "처음 생긴" 기준은 11/20 — 11/1까지 거슬러
    # 올라가면 안 됨(한 번 사라졌다 재발한 걸 "한 번도 안 고친 것"처럼 보이면 안 됨).
    assert compute_days_open(snapshots_desc, "x", now) == 9


def test_compute_days_open_returns_none_if_not_in_latest():
    now = datetime(2026, 11, 29)
    snapshots_desc = [{"ran_at": datetime(2026, 11, 29), "finding_keys": set()}]
    assert compute_days_open(snapshots_desc, "x", now) is None


def test_build_remediation_report_end_to_end():
    now = datetime(2026, 11, 29)
    snapshots_desc = [
        {
            "ran_at": datetime(2026, 11, 29),
            "raw_result": {"banned": [{"license": "AGPL-3.0-only", "packages": ["pkg-a", "pkg-new"]}]},
        },
        {
            "ran_at": datetime(2026, 11, 20),
            "raw_result": {
                "banned": [{"license": "AGPL-3.0-only", "packages": ["pkg-a", "pkg-fixed"]}],
            },
        },
    ]
    report = build_remediation_report(snapshots_desc, now)
    assert report["new"] == ["banned:AGPL-3.0-only:pkg-new"]
    assert report["resolved"] == ["banned:AGPL-3.0-only:pkg-fixed"]
    assert report["still_open"] == [{"finding": "banned:AGPL-3.0-only:pkg-a", "days_open": 9}]


def test_build_remediation_report_handles_single_snapshot():
    now = datetime(2026, 11, 29)
    snapshots_desc = [{"ran_at": now, "raw_result": {"banned": [{"license": "X", "packages": ["p"]}]}}]
    report = build_remediation_report(snapshots_desc, now)
    assert report["new"] == ["banned:X:p"]
    assert report["resolved"] == []
    assert report["still_open"] == []


def test_build_remediation_report_handles_no_snapshots():
    report = build_remediation_report([], datetime(2026, 11, 29))
    assert report == {"new": [], "resolved": [], "still_open": []}
