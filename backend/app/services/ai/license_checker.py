"""AI-powered license compatibility analysis for SBOM packages."""

import json
from datetime import date
from functools import lru_cache
import yaml
from app.config import settings
from app.utils.logging import get_logger

log = get_logger(__name__)

# License compatibility matrix (simplified)
# "permissive" can combine with anything
# "copyleft" requires derivative works to use same license
# "proprietary" conflicts with copyleft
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

# Known conflicts: (category_a, category_b) -> conflict description
CONFLICT_RULES = [
    (
        "strong_copyleft", "strong_copyleft",
        lambda a, b: a != b,  # GPL-2.0 + GPL-3.0 = conflict
        "GPL 버전이 서로 다른 라이선스는 호환되지 않을 수 있습니다",
    ),
]


@lru_cache(maxsize=1)
def _load_policy() -> dict:
    """오픈소스 반입 정책(license_policy.yaml)을 로드한다. 파일이 없으면 전부 PASS로 완화."""
    try:
        with open(settings.LICENSE_POLICY_PATH, "r", encoding="utf-8") as f:
            policy = yaml.safe_load(f) or {}
    except FileNotFoundError:
        log.warning("license_policy_not_found", path=settings.LICENSE_POLICY_PATH)
        policy = {}
    return {
        "banned": set(policy.get("banned") or []),
        "review_required": set(policy.get("review_required") or []),
        "exceptions": policy.get("exceptions") or [],
    }


# license-gate(ossguard_license_gate.policy)와 같은 규율을 강제한다 — "사유와
# 만료일이 없는 예외는 영구적인 구멍이 된다"는 원칙(docs/security/cicd-sca-insights.md
# 아이디어 2). 이 둘은 서로 import하지 않는 별개 구현이라(license-gate는 OSSGuard
# 내부 모듈에 의존하면 안 됨) 같은 수정을 양쪽에 각각 반영해야 한다.
_MAX_EXCEPTION_DAYS = 90
_EXPIRING_SOON_DAYS = 14


def _validate_exceptions(exceptions: list, today: date) -> tuple[list, list, list]:
    """예외를 (활성, 곧 만료, 무효) 세 그룹으로 나눈다 — 조용히 무시하지 않는다."""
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
            continue  # 만료됨 — 다시 BLOCK 대상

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


def _find_exception(active_exceptions: list, package: str, license_id: str) -> dict | None:
    for exc in active_exceptions:
        if exc.get("package") != package:
            continue
        exc_license = exc.get("license", "any")
        if exc_license == "any" or exc_license == license_id:
            return exc
    return None


def apply_license_policy(license_map: dict, unknown_licenses: list) -> dict:
    """라이선스 목록을 반입 정책과 대조해 PASS/REVIEW/BLOCK을 판정한다.

    license_map: {정규화된 라이선스명 -> [패키지명, ...]}
    unknown_licenses: 라이선스 정보가 비어있거나(NOASSERTION) 확인되지 않은 패키지명 목록

    banned 라이선스라도 license_policy.yaml의 exceptions에 유효한(만료 안 된) 승인 기록이
    있으면 그 패키지만 exempted로 빠지고 BLOCK을 강제하지 않는다 — "몰래 banned 목록에서
    지우기" 대신 누가/왜 승인했는지가 남는 감사 가능한 예외 경로.
    """
    policy = _load_policy()
    active_exceptions, expiring_soon, invalid_exceptions = _validate_exceptions(policy["exceptions"], date.today())

    banned = []
    exempted = []
    for lic, pkgs in license_map.items():
        if lic not in policy["banned"]:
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

    review = [
        {"license": lic, "packages": pkgs}
        for lic, pkgs in license_map.items()
        if lic in policy["review_required"]
    ]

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
        "exempted": exempted,
    }


def analyze_license_compatibility(analysis_data: dict) -> dict:
    """Analyze license compatibility across all SBOM packages.

    Returns:
    - overall_status: "compatible", "warning", "conflict"
    - licenses_found: dict of license -> count
    - conflicts: list of detected conflicts
    - recommendations: list of actions
    """
    packages = analysis_data.get("packages", [])

    # Extract licenses
    license_map = {}  # license_name -> [package_names]
    unknown_licenses = []

    for pkg in packages:
        name = pkg.get("name", pkg.get("package_name", "unknown"))
        license_id = pkg.get("licenseConcluded", pkg.get("license", "NOASSERTION"))

        if not license_id or license_id in ("NOASSERTION", "Unknown", "NONE", ""):
            unknown_licenses.append(name)
            continue

        # Normalize
        normalized = _normalize_license(license_id)
        if normalized not in license_map:
            license_map[normalized] = []
        license_map[normalized].append(name)

    # Detect conflicts
    conflicts = _detect_conflicts(license_map)

    # Categorize
    categories_found = set()
    for lic in license_map:
        cat = LICENSE_CATEGORIES.get(lic, "unknown")
        categories_found.add(cat)

    # Determine overall status
    if conflicts:
        status = "conflict"
    elif "strong_copyleft" in categories_found:
        status = "warning"
    elif unknown_licenses:
        status = "warning"
    else:
        status = "compatible"

    # 오픈소스 반입 정책(allow/review/block) 판정 — BLOCK 전용 권고를 만들려면 recommendations보다 먼저 필요
    policy_verdict = apply_license_policy(license_map, unknown_licenses)

    # Build recommendations
    recommendations = _build_recommendations(license_map, unknown_licenses, conflicts, categories_found, policy_verdict)

    return {
        "status": status,
        "total_packages": len(packages),
        "licenses_found": {lic: len(pkgs) for lic, pkgs in license_map.items()},
        "unknown_license_packages": unknown_licenses[:20],
        "unknown_count": len(unknown_licenses),
        "categories": sorted(categories_found),
        "conflicts": conflicts,
        "recommendations": recommendations,
        "policy_verdict": policy_verdict,
    }


async def analyze_license_with_ai(analysis_data: dict) -> dict:
    """Enhanced license analysis with AI explanations."""
    base_result = analyze_license_compatibility(analysis_data)

    try:
        import ollama

        prompt = f"""당신은 오픈소스 라이선스 전문가입니다.

다음 오픈소스 프로젝트의 라이선스 분석 결과를 검토하고, 한국어로 실무적인 조언을 해주세요.

발견된 라이선스: {json.dumps(base_result['licenses_found'], ensure_ascii=False)}
카테고리: {base_result['categories']}
충돌: {json.dumps(base_result['conflicts'], ensure_ascii=False) if base_result['conflicts'] else '없음'}
라이선스 미상 패키지: {base_result['unknown_count']}개

다음을 포함해주세요:
1. 전체 라이선스 호환성 평가 (2문장)
2. 주의해야 할 점 (있다면)
3. 상업적 사용 시 고려사항

간결하게 답변해주세요."""

        # timeout 없으면 Ollama가 응답 없이 멈출 때 무한정 블로킹된다(TROUBLESHOOTING.md
        # 2026-11-27). settings.OLLAMA_HOST도 모듈 레벨 ollama.chat()은 무시하던 걸 같이 고친다.
        client = ollama.Client(host=settings.OLLAMA_HOST, timeout=settings.OLLAMA_TIMEOUT_SECONDS)
        response = client.chat(
            model=settings.OLLAMA_MODEL,
            messages=[{"role": "user", "content": prompt}],
            options={"temperature": 0.3, "num_predict": 512},
        )
        base_result["ai_analysis"] = response["message"]["content"]

    except Exception as e:
        log.warning("license_ai_failed", error=str(e))
        base_result["ai_analysis"] = _template_license_summary(base_result)

    return base_result


def _normalize_license(license_id: str) -> str:
    """Normalize license identifier."""
    # Strip common prefixes/suffixes
    normalized = license_id.strip()

    # Handle SPDX expressions
    if " AND " in normalized or " OR " in normalized:
        # Take the most restrictive
        parts = normalized.replace(" AND ", "|").replace(" OR ", "|").split("|")
        return parts[0].strip()

    # Common aliases
    aliases = {
        "MIT License": "MIT",
        "Apache License 2.0": "Apache-2.0",
        "BSD License": "BSD-3-Clause",
        "GNU General Public License v3": "GPL-3.0-only",
        "GNU General Public License v2": "GPL-2.0-only",
        "LGPL": "LGPL-2.1-or-later",
        "MPL": "MPL-2.0",
    }
    return aliases.get(normalized, normalized)


def _detect_conflicts(license_map: dict) -> list[dict]:
    """Detect license compatibility conflicts."""
    conflicts = []
    licenses = list(license_map.keys())

    for i in range(len(licenses)):
        for j in range(i + 1, len(licenses)):
            lic_a, lic_b = licenses[i], licenses[j]
            cat_a = LICENSE_CATEGORIES.get(lic_a, "unknown")
            cat_b = LICENSE_CATEGORIES.get(lic_b, "unknown")

            # GPL + AGPL conflict
            if ("GPL" in lic_a and "AGPL" in lic_b) or ("AGPL" in lic_a and "GPL" in lic_b):
                conflicts.append({
                    "license_a": lic_a,
                    "license_b": lic_b,
                    "packages_a": license_map[lic_a][:5],
                    "packages_b": license_map[lic_b][:5],
                    "severity": "HIGH",
                    "description": f"{lic_a}와 {lic_b}는 호환되지 않을 수 있습니다",
                })

            # GPL-2.0 + GPL-3.0 (one-way compatibility only)
            if "GPL-2.0" in lic_a and "GPL-3.0" in lic_b:
                conflicts.append({
                    "license_a": lic_a,
                    "license_b": lic_b,
                    "packages_a": license_map[lic_a][:5],
                    "packages_b": license_map[lic_b][:5],
                    "severity": "MEDIUM",
                    "description": "GPL-2.0-only와 GPL-3.0은 단방향 호환만 가능합니다",
                })

    return conflicts


def _build_recommendations(license_map, unknown_licenses, conflicts, categories, policy_verdict=None):
    """Generate actionable recommendations."""
    recs = []

    if policy_verdict and policy_verdict.get("exempted"):
        for exc in policy_verdict["exempted"]:
            expires_note = f", 만료: {exc['expires']}" if exc.get("expires") else ""
            recs.append(
                f"{exc['license']} ({exc['package']})는 예외 승인됨 — "
                f"사유: {exc.get('reason', '')}, 승인자: {exc.get('approved_by', '')}{expires_note}"
            )

    if policy_verdict and policy_verdict.get("exceptions_expiring_soon"):
        for exc in policy_verdict["exceptions_expiring_soon"]:
            recs.append(
                f"{exc.get('license')} ({exc.get('package')}) 예외가 {exc.get('days_left')}일 후 만료됩니다 — "
                "만료되면 다시 BLOCK 대상이 되니 미리 갱신하거나 대안을 준비하세요."
            )

    if policy_verdict and policy_verdict.get("invalid_exceptions"):
        for exc in policy_verdict["invalid_exceptions"]:
            recs.append(
                f"{exc.get('license')} ({exc.get('package')})에 등록된 예외가 무효합니다 — "
                f"{exc.get('invalid_reason')}. 수정하지 않으면 이 예외는 적용되지 않습니다."
            )

    if policy_verdict and policy_verdict["banned"]:
        banned_desc = "; ".join(
            f"{entry['license']}({', '.join(entry['packages'])})" for entry in policy_verdict["banned"]
        )
        recs.append(
            f"반입 금지 라이선스가 있어 머지가 차단됩니다: {banned_desc}. "
            "해당 패키지를 제거하거나 다른 라이선스의 대체 패키지로 교체하세요. "
            "정말 필요한 경우라면 license_policy.yaml 정책을 재검토하고 그 근거를 PR 설명에 남기세요."
        )

    if conflicts:
        recs.append("라이선스 충돌이 발견되었습니다. 법무팀 검토가 필요합니다.")

    if "strong_copyleft" in categories:
        copyleft_licenses = [
            lic for lic in license_map if LICENSE_CATEGORIES.get(lic) == "strong_copyleft"
        ]
        recs.append(
            f"GPL 계열 라이선스({', '.join(copyleft_licenses)}) 사용 중입니다. "
            "소스 코드 공개 의무가 발생할 수 있습니다."
        )

    if len(unknown_licenses) > 0:
        recs.append(
            f"{len(unknown_licenses)}개 패키지의 라이선스가 확인되지 않았습니다. "
            "수동 확인이 필요합니다."
        )

    if not recs:
        recs.append("모든 패키지의 라이선스가 호환됩니다.")

    return recs


def _template_license_summary(result: dict) -> str:
    """Fallback template summary when AI is unavailable."""
    status = result["status"]
    if status == "conflict":
        return "라이선스 충돌이 감지되었습니다. 상세 내용을 확인하고 법무팀과 검토하세요."
    elif status == "warning":
        return "일부 라이선스에 주의가 필요합니다. Copyleft 라이선스 사용 시 소스 공개 의무를 확인하세요."
    return "모든 라이선스가 호환됩니다. 상업적 사용에도 문제가 없습니다."
