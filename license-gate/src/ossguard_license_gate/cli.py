#!/usr/bin/env python3
"""ossguard-license-gate — SBOM의 라이선스를 반입 정책과 대조해 CI 머지를 게이트한다.

어떤 프로젝트든 Syft로 SBOM만 생성할 수 있으면 그대로 쓸 수 있다 (OSSGuard 종속 없음).

사용법:
    syft dir:. -o spdx-json > sbom.json
    ossguard-license-gate sbom.json
    ossguard-license-gate sbom.json --policy my-policy.yaml

OSSGUARD_REPORT_URL / OSSGUARD_REPORT_TOKEN 환경변수가 있으면 결과를 그 URL로도 보고한다.
토큰이 `ps`/로그에 남지 않도록 CLI 플래그가 아닌 환경변수로만 받는다.

종료 코드:
    0  BLOCK 대상 없음 (PASS 또는 REVIEW)
    1  BLOCK 대상 발견 (머지 차단)
    2  입력 파일을 읽지 못함
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .policy import DEFAULT_POLICY, analyze
from .report import report_snapshot


def _load_policy_file(path: str | None) -> dict:
    if not path:
        return DEFAULT_POLICY
    import yaml

    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f) or DEFAULT_POLICY


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SBOM 라이선스 반입 정책 게이트")
    parser.add_argument("sbom", help="Syft SPDX-JSON SBOM 파일 경로")
    parser.add_argument("--policy", default=None, help="정책 YAML 파일 경로 (기본: 내장 기본 정책)")
    args = parser.parse_args(argv)

    try:
        with open(args.sbom, encoding="utf-8") as f:
            sbom_data = json.load(f)
        policy = _load_policy_file(args.policy)
    except (OSError, json.JSONDecodeError) as e:
        print(f"[오류] {e}", file=sys.stderr)
        return 2

    result = analyze(sbom_data, policy)
    verdict = result["policy_verdict"]
    print(f"총 {result['total_packages']}개 패키지 검사 — 판정: {verdict['result']}")

    report_snapshot(
        verdict,
        os.environ.get("OSSGUARD_REPORT_URL"),
        os.environ.get("OSSGUARD_REPORT_TOKEN"),
        tool_version=__version__,
    )

    if verdict["invalid_exceptions"]:
        print(f"\n[경고] 무효한 예외 {len(verdict['invalid_exceptions'])}건 — 적용되지 않음:")
        for exc in verdict["invalid_exceptions"]:
            print(f"  {exc.get('package')}: {exc.get('invalid_reason')}")

    if verdict["exceptions_expiring_soon"]:
        print(f"\n[경고] 곧 만료되는 예외 {len(verdict['exceptions_expiring_soon'])}건:")
        for exc in verdict["exceptions_expiring_soon"]:
            print(f"  {exc.get('package')} ({exc.get('license')}): {exc.get('days_left')}일 후 만료 — 미리 갱신하세요")

    if verdict["result"] != "BLOCK":
        if verdict["review_required"]:
            print(f"검토 필요 라이선스 {len(verdict['review_required'])}건 (머지 차단 아님):")
            for entry in verdict["review_required"]:
                print(f"  {entry['license']}: {', '.join(entry['packages'])}")
        return 0

    print(f"\n반입 금지 라이선스 {len(verdict['banned'])}건 발견 — 머지 차단")
    for entry in verdict["banned"]:
        print(f"  {entry['license']}: {', '.join(entry['packages'])}")
    print("\n정상 사용이라면 정책 파일을 재검토하고 그 근거를 PR 설명에 남기세요.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
