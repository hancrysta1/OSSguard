"""requirements.txt / pyproject.toml / package.json / pom.xml / build.gradle[.kts]에서
패키지(또는 Maven 좌표) 식별자만 뽑아낸다.

CI 게이트(cli.py)가 버전 스펙·extras·마커까지 섞인 의존성 선언에서 이름만 추려
detector.py/maven.py에 넘기기 위한 전처리 단계다.
"""

from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.9-3.10
    import tomli as tomllib  # type: ignore[no-redef]

TOMLDecodeError = tomllib.TOMLDecodeError
XMLParseError = ET.ParseError

# `requests==2.26.0`, `celery[redis]>=5.4.0`, `httpx ; python_version>'3.9'` 등에서 이름만 남긴다.
_REQUIREMENT_NAME = re.compile(r"^[A-Za-z0-9._-]+")


def parse_requirements(path: str) -> list[str]:
    names = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            match = _REQUIREMENT_NAME.match(line)
            if match:
                names.append(match.group(0))
    return names


def parse_pyproject(path: str) -> list[str]:
    with open(path, "rb") as f:
        data = tomllib.load(f)

    project = data.get("project", {})
    specs = list(project.get("dependencies", []))
    for extra_deps in project.get("optional-dependencies", {}).values():
        specs.extend(extra_deps)

    names = []
    for spec in specs:
        match = _REQUIREMENT_NAME.match(spec.strip())
        if match:
            names.append(match.group(0))
    return names


def parse_package_json(path: str) -> list[str]:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    names = list(data.get("dependencies", {}))
    names.extend(data.get("devDependencies", {}))
    return names


def _local_tag(tag: str) -> str:
    """`{http://maven.apache.org/POM/4.0.0}dependency` 같은 네임스페이스 태그에서
    로컬 이름만 남긴다 — pom.xml이 기본 네임스페이스를 선언하든 안 하든 동작하게."""
    return tag.rsplit("}", 1)[-1]


def parse_pom(path: str) -> list[str]:
    """pom.xml의 `<dependency>`와 `<plugin>` 좌표를 `groupId:artifactId`로 뽑는다.

    버전은 보지 않는다(`${spring.version}` 같은 속성 치환이 groupId/artifactId에는
    거의 쓰이지 않아 굳이 풀 필요가 없다). `<plugin>`도 포함하는 이유는 빌드 플러그인도
    빌드 시점에 실행되는 공급망 공격 표면이기 때문이다(라이브러리 의존성과 동일한 위험).
    """
    tree = ET.parse(path)
    coordinates = []
    for el in tree.getroot().iter():
        if _local_tag(el.tag) not in ("dependency", "plugin"):
            continue
        group_id = artifact_id = None
        for child in el:
            name = _local_tag(child.tag)
            if name == "groupId":
                group_id = (child.text or "").strip()
            elif name == "artifactId":
                artifact_id = (child.text or "").strip()
        if group_id and artifact_id:
            coordinates.append(f"{group_id}:{artifact_id}")
    return coordinates


# 'org.springframework:spring-core:5.3.0' 처럼 콜론 3개짜리 문자열 리터럴 — Groovy/Kotlin
# DSL 양쪽에서 가장 흔한 표기법. 설정 이름(implementation/api/testImplementation/...)은
# 무엇이든 상관없이, 좌표 리터럴 자체만 본다.
_GRADLE_COORDINATE_LITERAL = re.compile(r"""['"]([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+):[^'"]+['"]""")
# 버전을 변수로 이어붙이는 경우 — 'org.apache.tomcat:tomcat-catalina:' + tomcatVersion
# (실제 SCADA-LTS의 build.gradle에서 발견). 문자열이 콜론으로 끝나고 바로 닫히면
# 뒤에 `+ 변수`가 붙는다는 뜻이라, groupId:artifactId까지만 뽑고 버전은 포기한다.
_GRADLE_COORDINATE_LITERAL_NO_VERSION = re.compile(r"""['"]([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+):['"]\s*\+""")
# 옛 스타일 맵 표기: api group: 'com.google.guava', name: 'guava', version: '30.0'
# — 보통 한 줄에 같이 쓰므로 줄 단위로 찾는다(여러 줄에 걸치면 못 잡는다).
_GRADLE_GROUP_NAME_MAP = re.compile(r"""group\s*:\s*['"]([^'"]+)['"].*?name\s*:\s*['"]([^'"]+)['"]""")


def parse_gradle(path: str) -> list[str]:
    """build.gradle/build.gradle.kts에서 Maven 좌표를 뽑는다.

    Gradle은 완전한 프로그래밍 언어(Groovy/Kotlin)라 진짜 파서가 아니라 정규식으로
    실제 흔히 쓰이는 표기법만 잡는다. 완전히 변수로 조립되는 좌표
    (`"$group:$artifact:$version"` 같은 보간)는 여전히 못 잡는다 — 정적 분석의
    근본적인 한계(README에 명시).
    """
    with open(path, encoding="utf-8") as f:
        text = f.read()

    coordinates = [f"{m.group(1)}:{m.group(2)}" for m in _GRADLE_COORDINATE_LITERAL.finditer(text)]
    coordinates += [
        f"{m.group(1)}:{m.group(2)}" for m in _GRADLE_COORDINATE_LITERAL_NO_VERSION.finditer(text)
    ]
    for line in text.splitlines():
        match = _GRADLE_GROUP_NAME_MAP.search(line)
        if match:
            coordinates.append(f"{match.group(1)}:{match.group(2)}")
    return coordinates


def parse_csproj(path: str) -> list[str]:
    """.csproj의 `<PackageReference Include="...">`에서 NuGet 패키지 ID를 뽑는다.

    `<Reference Include="...">`(로컬 DLL, `HintPath`만 있고 NuGet 버전이 없음)는
    NuGet 패키지가 아니라서 제외하고 `PackageReference`만 본다. `Include` 대신
    `Update`로 버전만 재지정하는 경우도 있어 둘 다 확인한다.
    """
    tree = ET.parse(path)
    names = []
    for el in tree.getroot().iter():
        if _local_tag(el.tag) != "PackageReference":
            continue
        package_id = el.get("Include") or el.get("Update")
        if package_id:
            names.append(package_id)
    return names


def parse_packages_config(path: str) -> list[str]:
    """레거시 NuGet `packages.config`(`<package id="..." version="..."/>`)에서
    패키지 ID를 뽑는다. .csproj가 `PackageReference` 방식으로 넘어오기 전(.NET
    Framework 시절) 프로젝트에서 여전히 쓰인다."""
    tree = ET.parse(path)
    names = []
    for el in tree.getroot().iter():
        if _local_tag(el.tag) != "package":
            continue
        package_id = el.get("id")
        if package_id:
            names.append(package_id)
    return names


def collect_packages(path: str) -> list[str]:
    basename = os.path.basename(path)
    if basename == "package.json":
        return parse_package_json(path)
    if basename == "pyproject.toml":
        return parse_pyproject(path)
    if basename.startswith("requirements") and basename.endswith(".txt"):
        return parse_requirements(path)
    raise ValueError(f"지원하지 않는 의존성 파일: {basename}")


def collect_dependencies(path: str) -> tuple[str, list[str]]:
    """경로를 보고 생태계를 판단해 (ecosystem, 식별자 목록)을 돌려준다.

    ecosystem은 "pypi_npm"(평평한 패키지 이름), "maven"(groupId:artifactId 좌표),
    "nuget"(평평한 NuGet 패키지 ID) 중 하나 — cli.py가 이 값으로 어느
    detect_*_typosquatting()을 쓸지 고른다.
    """
    basename = os.path.basename(path)
    if basename == "pom.xml":
        return "maven", parse_pom(path)
    if basename.endswith(".gradle") or basename.endswith(".gradle.kts"):
        return "maven", parse_gradle(path)
    if basename.endswith(".csproj"):
        return "nuget", parse_csproj(path)
    if basename == "packages.config":
        return "nuget", parse_packages_config(path)
    return "pypi_npm", collect_packages(path)
