"""SBOM(SPDX JSON) 패키지의 라이선스를 반입 정책과 대조해 PASS/REVIEW/BLOCK을 판정한다.

OSSGuard 백엔드(license_checker.py)의 핵심 판정 로직을 그대로 옮겨왔지만, FastAPI/DB/Ollama
등 어떤 내부 모듈에도 의존하지 않는다 — 이 파일 하나만으로 동작한다. 그래서 OSSGuard가
아닌 다른 프로젝트에서도 pip install만으로 그대로 가져다 쓸 수 있다.
"""

from __future__ import annotations

from datetime import date

# "permissive"는 뭐든 결합 가능, "copyleft"는 파생물도 같은 라이선스를 요구한다.
LICENSE_CATEGORIES = {
    "MIT": "permissive",
    "Apache-2.0": "permissive",
    "BSD-2-Clause": "permissive",
    "BSD-3-Clause": "permissive",
    "ISC": "permissive",
    "Unlicense": "permissive",
    "CC0-1.0": "permissive",
    "0BSD": "permissive",
    "GPL-2.0-only": "strong_copyleft",
    "GPL-2.0-or-later": "strong_copyleft",
    "GPL-3.0-only": "strong_copyleft",
    "GPL-3.0-or-later": "strong_copyleft",
    "AGPL-3.0-only": "strong_copyleft",
    "AGPL-3.0-or-later": "strong_copyleft",
    "LGPL-2.1-only": "weak_copyleft",
    "LGPL-2.1-or-later": "weak_copyleft",
    "LGPL-3.0-only": "weak_copyleft",
    "LGPL-3.0-or-later": "weak_copyleft",
    "MPL-2.0": "weak_copyleft",
    "EPL-2.0": "weak_copyleft",
}

DEFAULT_POLICY = {
    "banned": ["AGPL-3.0-only", "AGPL-3.0-or-later", "SSPL-1.0"],
    "review_required": [
        "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later",
        "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later",
        "MPL-2.0", "EPL-2.0",
    ],
    # 반입 금지 예외(waiver) — {package, license("any" 가능), reason, approved_by, expires(선택)}.
    # 백엔드(license_checker.py)와 동일한 감사 가능한 예외 경로. 기본은 없음.
    "exceptions": [],
}

_ALIASES = {
    "MIT License": "MIT",
    "Apache License 2.0": "Apache-2.0",
    "BSD License": "BSD-3-Clause",
    "GNU General Public License v3": "GPL-3.0-only",
    "GNU General Public License v2": "GPL-2.0-only",
    "LGPL": "LGPL-2.1-or-later",
    "MPL": "MPL-2.0",
}


def normalize_license(license_id: str) -> str:
    normalized = license_id.strip()
    if " AND " in normalized or " OR " in normalized:
        # SPDX 표현식이면 가장 제한적인(첫) 항목을 대표로 쓴다.
        parts = normalized.replace(" AND ", "|").replace(" OR ", "|").split("|")
        return parts[0].strip()
    return _ALIASES.get(normalized, normalized)


def extract_license_map(sbom_data: dict) -> tuple[dict[str, list[str]], list[str]]:
    """SBOM에서 {정규화된 라이선스 -> [패키지명]} 과 라이선스 미상 패키지 목록을 뽑는다."""
    license_map: dict[str, list[str]] = {}
    unknown: list[str] = []

    for pkg in sbom_data.get("packages", []):
        name = pkg.get("name", pkg.get("package_name", "unknown"))
        license_id = pkg.get("licenseConcluded", pkg.get("license", "NOASSERTION"))

        if not license_id or license_id in ("NOASSERTION", "Unknown", "NONE", ""):
            unknown.append(name)
            continue

        normalized = normalize_license(license_id)
        license_map.setdefault(normalized, []).append(name)

    return license_map, unknown


def detect_conflicts(license_map: dict[str, list[str]]) -> list[dict]:
    conflicts = []
    licenses = list(license_map.keys())

    for i in range(len(licenses)):
        for j in range(i + 1, len(licenses)):
            lic_a, lic_b = licenses[i], licenses[j]

            if ("GPL" in lic_a and "AGPL" in lic_b) or ("AGPL" in lic_a and "GPL" in lic_b):
                conflicts.append({
                    "license_a": lic_a, "license_b": lic_b,
                    "packages_a": license_map[lic_a][:5], "packages_b": license_map[lic_b][:5],
                    "severity": "HIGH",
                    "description": f"{lic_a}와 {lic_b}는 호환되지 않을 수 있습니다",
                })

            if "GPL-2.0" in lic_a and "GPL-3.0" in lic_b:
                conflicts.append({
                    "license_a": lic_a, "license_b": lic_b,
                    "packages_a": license_map[lic_a][:5], "packages_b": license_map[lic_b][:5],
                    "severity": "MEDIUM",
                    "description": "GPL-2.0-only와 GPL-3.0은 단방향 호환만 가능합니다",
                })

    return conflicts


# 예외(waiver)에 규율을 강제한다 — "오탐이나 위험 수용 건은 사유와 만료일을 함께
# 적어야 하고, 만료일이 없는 예외는 영구적인 구멍이 된다"는 원칙(docs/security/
# cicd-sca-insights.md 아이디어 2). 상한을 안 두면 "만료일을 습관적으로 1년 뒤로
# 적는 문화"가 생길 수 있어 최대 기간도 강제한다.
_MAX_EXCEPTION_DAYS = 90
_EXPIRING_SOON_DAYS = 14


def _validate_exceptions(exceptions: list[dict], today: date) -> tuple[list[dict], list[dict], list[dict]]:
    """예외를 (활성, 곧 만료, 무효) 세 그룹으로 나눈다.

    조용히 무시하지 않는다 — "예외를 걸어뒀는데 왜 안 먹히지"를 나중에 디버깅하기
    어렵게 만드는 게 가장 나쁜 실패 모드다. 무효 사유는 invalid_reason에 그대로 남긴다.
    """
    active, expiring_soon, invalid = [], [], []
    for exc in exceptions:
        if not str(exc.get("reason", "")).strip():
            invalid.append({**exc, "invalid_reason": "reason이 비어 있음 — 사유 없는 예외는 허용하지 않음"})
            continue

        expires_raw = exc.get("expires")
        if not expires_raw:
            invalid.append({**exc, "invalid_reason": "expires가 없음 — 영구 예외는 허용하지 않음"})
            continue

        try:
            expires_date = date.fromisoformat(str(expires_raw))
        except ValueError:
            invalid.append({**exc, "invalid_reason": f"expires 날짜 형식이 잘못됨: {expires_raw}"})
            continue

        if expires_date < today:
            continue  # 만료됨 — 활성도 무효도 아닌, 그냥 더 이상 적용되지 않는 상태

        days_left = (expires_date - today).days
        if days_left > _MAX_EXCEPTION_DAYS:
            invalid.append(
                {**exc, "invalid_reason": f"expires가 오늘부터 {_MAX_EXCEPTION_DAYS}일보다 멀리 설정됨(현재 {days_left}일)"}
            )
            continue

        if days_left <= _EXPIRING_SOON_DAYS:
            expiring_soon.append({**exc, "days_left": days_left})
        active.append(exc)

    return active, expiring_soon, invalid


def _find_exception(active_exceptions: list[dict], package: str, license_id: str) -> dict | None:
    for exc in active_exceptions:
        if exc.get("package") != package:
            continue
        exc_license = exc.get("license", "any")
        if exc_license == "any" or exc_license == license_id:
            return exc
    return None


def apply_policy(license_map: dict[str, list[str]], unknown_licenses: list[str], policy: dict) -> dict:
    """PASS / REVIEW / BLOCK 판정. policy는 {"banned": [...], "review_required": [...], "exceptions": [...]}.

    banned 라이선스라도 유효한(만료 안 된) exceptions 기록이 있으면 그 패키지만 exempted로
    빠지고 BLOCK을 강제하지 않는다 — OSSGuard 백엔드와 동일한 감사 가능한 예외 경로.
    """
    banned_set = set(policy.get("banned") or [])
    review_set = set(policy.get("review_required") or [])
    active_exceptions, expiring_soon, invalid_exceptions = _validate_exceptions(
        policy.get("exceptions") or [], date.today()
    )

    banned = []
    exempted = []
    for lic, pkgs in license_map.items():
        if lic not in banned_set:
            continue
        still_banned = []
        for pkg in pkgs:
            exc = _find_exception(active_exceptions, pkg, lic)
            if exc:
                exempted.append({
                    "package": pkg,
                    "license": lic,
                    "reason": exc.get("reason", ""),
                    "approved_by": exc.get("approved_by", ""),
                    "expires": exc.get("expires"),
                })
            else:
                still_banned.append(pkg)
        if still_banned:
            banned.append({"license": lic, "packages": still_banned})

    review = [{"license": lic, "packages": pkgs} for lic, pkgs in license_map.items() if lic in review_set]

    # 무효한 예외(사유 없음/만료일 없음/상한 초과)나 곧 만료되는 예외도 그 자체로
    # REVIEW 대상이다 — 잘못 쓴 예외가 조용히 아무 일도 안 하고 넘어가면, 나중에
    # 갑자기 BLOCK이 떠서야 문제를 알게 된다. 미리 보이게 한다.
    if banned:
        result = "BLOCK"
    elif review or unknown_licenses or invalid_exceptions or expiring_soon:
        result = "REVIEW"
    else:
        result = "PASS"

    return {
        "result": result,
        "banned": banned,
        "review_required": review,
        "invalid_exceptions": invalid_exceptions,
        "exceptions_expiring_soon": expiring_soon,
        "unassessed_license_packages": unknown_licenses[:20],
        # 위는 표시용으로 20개까지만 자른 목록이라, review_count처럼 "몇 건이길래
        # REVIEW가 됐는지" 세는 쪽에선 이 전체 개수를 써야 한다 — 20건 넘으면
        # len(unassessed_license_packages)만으로는 과소 집계된다.
        "unassessed_license_count": len(unknown_licenses),
        "exempted": exempted,
    }


def analyze(sbom_data: dict, policy: dict | None = None) -> dict:
    """SBOM 전체를 분석해 호환성 상태 + 반입 정책 판정을 함께 반환한다."""
    policy = policy or DEFAULT_POLICY
    license_map, unknown = extract_license_map(sbom_data)
    conflicts = detect_conflicts(license_map)

    categories = {LICENSE_CATEGORIES.get(lic, "unknown") for lic in license_map}
    if conflicts:
        status = "conflict"
    elif "strong_copyleft" in categories or unknown:
        status = "warning"
    else:
        status = "compatible"

    return {
        "status": status,
        "total_packages": len(sbom_data.get("packages", [])),
        "licenses_found": {lic: len(pkgs) for lic, pkgs in license_map.items()},
        "unknown_license_packages": unknown[:20],
        "unknown_count": len(unknown),
        "categories": sorted(categories),
        "conflicts": conflicts,
        "policy_verdict": apply_policy(license_map, unknown, policy),
    }
