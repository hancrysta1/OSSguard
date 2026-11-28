#!/usr/bin/env python3
"""ossguard-typosquat-guard — 의존성 파일의 패키지명이 타이포스쿼팅 의심인지 검사해 CI 머지를 게이트한다.

requirements.txt / pyproject.toml / package.json / pom.xml / build.gradle[.kts] /
*.csproj / packages.config 중 어떤 조합이든 그대로 넘기면 된다(OSSGuard 종속 없음).
파일명으로 생태계를 판단해서 PyPI/npm·NuGet의 평평한 이름과 Maven의
groupId:artifactId 좌표를 각각 맞는 탐지기로 검사한다.

사용법:
    ossguard-typosquat-guard requirements.txt
    ossguard-typosquat-guard pyproject.toml package.json pom.xml MyApp.csproj
    ossguard-typosquat-guard --allow my-pkg --allow other-pkg requirements.txt

OSSGUARD_REPORT_URL / OSSGUARD_REPORT_TOKEN 환경변수가 있으면 결과를 그 URL로도 보고한다.
토큰이 `ps`/로그에 남지 않도록 CLI 플래그가 아닌 환경변수로만 받는다.

종료 코드:
    0  의심 패키지 없음
    1  의심 패키지 발견 (머지 차단)
    2  입력 파일을 읽지 못함
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .detector import detect_typosquatting
from .maven import detect_maven_typosquatting
from .nuget import detect_nuget_typosquatting
from .parsers import TOMLDecodeError, XMLParseError, collect_dependencies
from .report import report_snapshot

_DETECTORS = {
    "maven": detect_maven_typosquatting,
    "nuget": detect_nuget_typosquatting,
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="의존성 타이포스쿼팅 게이트")
    parser.add_argument(
        "files", nargs="+",
        help="requirements.txt / pyproject.toml / package.json / pom.xml / build.gradle[.kts]",
    )
    parser.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="NAME",
        help="의심으로 잡혔지만 정상임이 확인된 패키지/좌표 (반복 지정 가능)",
    )
    args = parser.parse_args(argv)

    allowed = {name.lower() for name in args.allow}
    findings: list[dict] = []
    total = 0

    for path in args.files:
        try:
            ecosystem, packages = collect_dependencies(path)
        except (OSError, ValueError, json.JSONDecodeError, TOMLDecodeError, XMLParseError) as e:
            print(f"[오류] {path}: {e}", file=sys.stderr)
            return 2

        total += len(packages)
        print(f"{path} — 패키지 {len(packages)}개 검사")

        detect = _DETECTORS.get(ecosystem, detect_typosquatting)
        for name in packages:
            if name.lower() in allowed:
                continue
            is_typo, official = detect(name)
            if is_typo:
                findings.append({"file": path, "package": name, "official_package": official})

    result = {"total_packages": total, "findings": findings}
    report_snapshot(
        result,
        os.environ.get("OSSGUARD_REPORT_URL"),
        os.environ.get("OSSGUARD_REPORT_TOKEN"),
        tool_version=__version__,
    )

    print()
    if not findings:
        print(f"의심 패키지 없음 (총 {total}개 검사)")
        return 0

    print(f"타이포스쿼팅 의심 패키지 {len(findings)}건 — 의존성을 확인하세요")
    for entry in findings:
        print(f"  {entry['file']}: '{entry['package']}' → 정식 패키지 '{entry['official_package']}'와(과) 이름이 비슷합니다")
    print()
    print("정상 패키지라면 --allow 로 제외하고, 그 근거를 PR 설명에 남기세요.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
