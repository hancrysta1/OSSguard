"""requirements.txt / pyproject.toml / package.json에서 패키지 이름만 뽑아낸다.

CI 게이트(cli.py)가 버전 스펙·extras·마커까지 섞인 의존성 선언에서 이름만 추려
detector.py에 넘기기 위한 전처리 단계다.
"""

from __future__ import annotations

import json
import os
import re

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.9-3.10
    import tomli as tomllib  # type: ignore[no-redef]

TOMLDecodeError = tomllib.TOMLDecodeError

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


def collect_packages(path: str) -> list[str]:
    basename = os.path.basename(path)
    if basename == "package.json":
        return parse_package_json(path)
    if basename == "pyproject.toml":
        return parse_pyproject(path)
    if basename.startswith("requirements") and basename.endswith(".txt"):
        return parse_requirements(path)
    raise ValueError(f"지원하지 않는 의존성 파일: {basename}")
