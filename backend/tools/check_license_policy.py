#!/usr/bin/env python3
"""SBOM(SPDX JSON)의 패키지 라이선스를 반입 정책(license_policy.yaml)과 대조한다.

서비스의 라이선스 분석과 같은 함수
`app.services.ai.license_checker.analyze_license_compatibility()`를 그대로 호출한다.
CI에서 돌려, 반입 금지 라이선스가 포함된 변경은 머지되기 전에 막는 용도다.

사용법:
    syft dir:. -o spdx-json > sbom.json
    python tools/check_license_policy.py ../sbom.json

종료 코드:
    0  BLOCK 대상 없음 (PASS 또는 REVIEW)
    1  BLOCK 대상 발견 (머지 차단)
    2  파일을 읽지 못함
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.services.ai.license_checker import analyze_license_compatibility  # noqa: E402


def main() -> int:
    if len(sys.argv) != 2:
        print("사용법: check_license_policy.py <sbom.json>", file=sys.stderr)
        return 2

    try:
        with open(sys.argv[1], encoding="utf-8") as f:
            sbom_data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        print(f"[오류] {sys.argv[1]}: {e}", file=sys.stderr)
        return 2

    result = analyze_license_compatibility(sbom_data)
    verdict = result["policy_verdict"]
    print(f"총 {result['total_packages']}개 패키지 검사 — 판정: {verdict['result']}")

    if verdict["result"] != "BLOCK":
        if verdict["review_required"]:
            print(f"검토 필요 라이선스 {len(verdict['review_required'])}건 (머지 차단 아님):")
            for entry in verdict["review_required"]:
                print(f"  {entry['license']}: {', '.join(entry['packages'])}")
        return 0

    print(f"\n반입 금지 라이선스 {len(verdict['banned'])}건 발견 — 머지 차단")
    for entry in verdict["banned"]:
        print(f"  {entry['license']}: {', '.join(entry['packages'])}")
    print("\n정상 사용이라면 backend/license_policy.yaml 정책을 재검토하고 그 근거를 PR 설명에 남기세요.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
