"""score_sbom_quality() — 필드 충족률 집계 + CISA 2026 문서 메타데이터 노출 검증."""

from app.services.sbom_quality import score_sbom_quality


def _sbom(packages: list[dict], **doc_fields) -> dict:
    return {
        "spdxVersion": "SPDX-2.3",
        "creationInfo": {"created": "2026-11-28T00:00:00Z", "creators": ["Tool: syft-1.57.2"]},
        "packages": packages,
        **doc_fields,
    }


def test_empty_sbom_has_zero_coverage_not_divide_by_zero():
    result = score_sbom_quality(_sbom([]))
    assert result["total_packages"] == 0
    assert result["field_coverage"] == {}


def test_fully_complete_package_scores_100_percent_on_every_field():
    pkg = {
        "versionInfo": "1.0.0",
        "licenseConcluded": "MIT",
        "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/x@1.0.0"}],
        "checksums": [{"algorithm": "SHA256", "checksumValue": "abc"}],
        "supplier": "Organization: Example",
    }
    result = score_sbom_quality(_sbom([pkg]))
    assert result["total_packages"] == 1
    assert all(v == 1.0 for v in result["field_coverage"].values())


def test_noassertion_fields_count_as_missing_not_present():
    # Syft가 못 알아낸 값은 빈 문자열이 아니라 리터럴 "NOASSERTION"으로 채운다 —
    # 이걸 "값이 있다"고 세면 충족률이 거짓으로 높게 나온다.
    pkg = {"versionInfo": "NOASSERTION", "licenseConcluded": "NOASSERTION", "supplier": "NOASSERTION"}
    result = score_sbom_quality(_sbom([pkg]))
    assert result["field_coverage"]["버전 명시"] == 0.0
    assert result["field_coverage"]["라이선스 판별"] == 0.0
    assert result["field_coverage"]["공급자 명시"] == 0.0


def test_mixed_packages_give_partial_coverage_ratio():
    complete = {"versionInfo": "1.0.0"}
    incomplete = {"versionInfo": "NOASSERTION"}
    result = score_sbom_quality(_sbom([complete, incomplete]))
    assert result["field_coverage"]["버전 명시"] == 0.5


def test_document_metadata_exposes_format_tool_and_generation_context():
    result = score_sbom_quality(_sbom([]))
    meta = result["document_metadata"]
    assert meta["sbom_format"] == "SPDX-2.3"
    assert meta["tool"] == "syft-1.57.2"
    assert meta["generation_context"] == "source"


def test_document_metadata_does_not_fake_a_signature():
    # 실제로 암호 서명을 구현하지 않았으면 거짓으로 값을 채우지 않는다 — 가짜 신뢰
    # 표시가 실제 서명 검증 부재보다 더 위험하다는 판단(docs/security/sbom-vex-insights.md).
    result = score_sbom_quality(_sbom([]))
    assert result["document_metadata"]["author_signature"] is None
