"""스캔은 "발견"에서 끝나고, 트래킹은 "그 발견이 조치됐는지"까지 본다 — SCA가 보통
스캔만 하고 끝나는 공백을 메우는 기능(docs/security/cicd-sca-insights.md 참고).

같은 레포 + 같은 체크 종류(`check_name`)의 연속된 스냅샷을 비교해, 최신 스캔 기준으로
문제를 세 그룹으로 나눈다: 이번에 새로 생긴 것(new), 이번엔 없어진 것(resolved),
지난번에도 있었고 이번에도 있는 것(carried_over — 아직 안 고쳐짐). carried_over는
"며칠째 안 고쳐졌는지"까지 계산한다.
"""

from __future__ import annotations

from datetime import datetime


def extract_finding_keys(raw_result: dict) -> set[str]:
    """license-gate/typosquat-guard의 결과 dict에서 "아직 조치가 필요한 문제"만
    문자열 키 집합으로 뽑는다.

    `unassessed_license_packages`(라이선스 미판별 패키지)는 일부러 안 뽑는다 —
    표시용으로 20개까지만 잘린 목록이라(policy.py 참고), 실제로는 그 집합이 안
    바뀌었어도 어느 20개가 나오는지가 스캔마다 달라지면 "새로 생긴 문제"로
    잘못 보일 수 있다. 완전한(안 잘린) 목록을 트래킹 대상으로 추가하려면
    report.py가 전체 목록을 보고하도록 먼저 바꿔야 한다 — 지금은 믿을 수 없는
    신호를 트래킹하지 않는 쪽을 선택."""
    keys: set[str] = set()

    for entry in raw_result.get("banned", []) or []:
        lic = entry.get("license", "")
        for pkg in entry.get("packages", []) or []:
            keys.add(f"banned:{lic}:{pkg}")

    for entry in raw_result.get("review_required", []) or []:
        lic = entry.get("license", "")
        for pkg in entry.get("packages", []) or []:
            keys.add(f"review:{lic}:{pkg}")

    for exc in raw_result.get("invalid_exceptions", []) or []:
        keys.add(f"invalid_exception:{exc.get('package')}:{exc.get('license')}")

    # typosquat-guard의 findings — license-gate의 "banned"와 키 이름이 겹치지 않게
    # "typosquat:" 접두사를 붙인다(typosquat-guard는 report.py에서 findings를
    # "banned" 자리에도 같이 싣지만, 여기서는 원본 findings 필드를 우선 사용).
    for finding in raw_result.get("findings", []) or []:
        keys.add(f"typosquat:{finding.get('file')}:{finding.get('package')}")

    return keys


def diff_findings(previous_keys: set[str] | None, current_keys: set[str]) -> dict:
    """previous_keys가 None이면(그 레포+체크의 첫 스캔) 전부 new로 본다 — 비교할
    과거가 없는데 "계속 남았다"고 말할 수 없다."""
    if previous_keys is None:
        return {"new": sorted(current_keys), "resolved": [], "carried_over": []}
    return {
        "new": sorted(current_keys - previous_keys),
        "resolved": sorted(previous_keys - current_keys),
        "carried_over": sorted(current_keys & previous_keys),
    }


def compute_days_open(snapshots_desc: list[dict], finding_key: str, now: datetime) -> int | None:
    """snapshots_desc: 최신순으로 정렬된 [{"ran_at": datetime, "finding_keys": set}].
    해당 finding_key가 **끊김 없이 연속으로** 등장한 가장 오래된 스캔까지의 일수를
    센다 — 중간에 한 번이라도 사라졌다가 다시 나타나면 "다시 생긴 것"으로 보고
    거기서부터 다시 센다(한 번 고쳤다가 재발한 걸 "한 번도 안 고친 것"처럼 보이게
    하지 않기 위함)."""
    first_seen_at = None
    for snap in snapshots_desc:
        if finding_key in snap["finding_keys"]:
            first_seen_at = snap["ran_at"]
        else:
            break
    if first_seen_at is None:
        return None
    return (now - first_seen_at).days


def build_remediation_report(snapshots_desc: list[dict], now: datetime) -> dict:
    """snapshots_desc: 한 레포+체크 종류에 대해 ran_at 내림차순으로 정렬된
    [{"ran_at": datetime, "raw_result": dict}] 목록. 최신 스냅샷 기준 신규/해결/
    진행 중(+경과일) 문제를 돌려준다."""
    finding_sets = [{"ran_at": s["ran_at"], "finding_keys": extract_finding_keys(s["raw_result"])} for s in snapshots_desc]

    if not finding_sets:
        return {"new": [], "resolved": [], "still_open": []}

    latest_keys = finding_sets[0]["finding_keys"]
    previous_keys = finding_sets[1]["finding_keys"] if len(finding_sets) > 1 else None
    diff = diff_findings(previous_keys, latest_keys)

    still_open = [
        {"finding": key, "days_open": compute_days_open(finding_sets, key, now)} for key in diff["carried_over"]
    ]
    return {"new": diff["new"], "resolved": diff["resolved"], "still_open": still_open}
