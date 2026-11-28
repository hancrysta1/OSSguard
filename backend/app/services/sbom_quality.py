"""SBOM 자체의 품질(완전성)을 평가한다 — "SBOM이 있다/없다"가 아니라 "그 SBOM이
얼마나 믿을 만한가"를 본다(docs/security/sbom-vex-insights.md 참고).

2026-07-29 CISA가 NSA·FBI·국제 파트너와 함께 2021 NTIA 최소 요소 가이드를 대체해
발표한 2026 최소 요소 중, 패키지 단위로 실측 가능한 것(라이선스/버전/식별자/체크섬)의
충족률을 집계한다. 가중치는 일부러 안 둔다 — 가중치를 임의로 매기면 그 근거를 대기
어렵고, "항목별로 뭐가 빠졌는지"를 그대로 보여주는 게 지금 단계에선 더 정직하다.
"""

from __future__ import annotations


def _has_version(pkg: dict) -> bool:
    v = pkg.get("versionInfo")
    return bool(v) and v != "NOASSERTION"


def _has_license(pkg: dict) -> bool:
    lic = pkg.get("licenseConcluded")
    return bool(lic) and lic != "NOASSERTION"


def _has_purl(pkg: dict) -> bool:
    return any(ref.get("referenceType") == "purl" for ref in pkg.get("externalRefs", []))


def _has_checksum(pkg: dict) -> bool:
    return bool(pkg.get("checksums"))


def _has_supplier(pkg: dict) -> bool:
    sup = pkg.get("supplier")
    return bool(sup) and sup != "NOASSERTION"


_FIELD_CHECKS = {
    "버전 명시": _has_version,
    "라이선스 판별": _has_license,
    "PURL(패키지 식별자) 포함": _has_purl,
    "체크섬 포함": _has_checksum,
    "공급자 명시": _has_supplier,
}


def _document_metadata(sbom_data: dict) -> dict:
    """CISA 2026 최소 요소 중 "문서 전체" 레벨 필드. Syft가 이미 채워주는 건 그대로
    꺼내 보여주고, 아직 구현 안 한 것(서명)은 거짓으로 꾸미지 않고 null + 이유를 남긴다 —
    "있는 것처럼 보이는 가짜 신뢰 표시"가 실제 서명 검증보다 더 위험하다고 판단했다."""
    creation_info = sbom_data.get("creationInfo", {})
    creators = creation_info.get("creators", [])
    tool = next((c for c in creators if c.startswith("Tool:")), None)

    return {
        "sbom_format": sbom_data.get("spdxVersion"),  # 데이터 포맷 이름+버전
        "generated_at": creation_info.get("created"),
        "tool": tool.replace("Tool: ", "") if tool else None,  # 생성 도구 이름+버전
        # OSSGuard는 항상 소스/패키지 디렉터리를 정적으로 스캔한다 — 빌드 전/런타임
        # 산출물이 아니라는 "생성 맥락"을 명시적으로 라벨링한다.
        "generation_context": "source",
        "author_signature": None,  # 미구현 — docs/security/sbom-vex-insights.md "구현 안 한 것" 참고
    }


def score_sbom_quality(sbom_data: dict) -> dict:
    """반환값 field_coverage는 {항목명: 0~1 사이 충족률}. total_packages가 0이면
    빈 dict를 돌려준다 — 분모가 0인 비율을 억지로 계산하지 않는다."""
    packages = sbom_data.get("packages", [])
    total = len(packages)

    field_coverage = (
        {label: round(sum(1 for p in packages if check(p)) / total, 4) for label, check in _FIELD_CHECKS.items()}
        if total
        else {}
    )

    return {
        "total_packages": total,
        "field_coverage": field_coverage,
        "document_metadata": _document_metadata(sbom_data),
    }
