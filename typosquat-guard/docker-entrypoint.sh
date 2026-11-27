#!/bin/sh
# 마운트된 프로젝트에서 의존성 파일을 찾아 바로 ossguard-typosquat-guard에 넘긴다.
# 어떤 프레임워크인지 몰라도 되게, 흔한 의존성 파일 3종(requirements*.txt / pyproject.toml /
# package.json)을 자동으로 찾는다 — Spring(Maven/Gradle)처럼 이 3종이 없는 프로젝트는
# 이 도구가 아는 패키지 이름(PyPI/npm) 자체가 없어 자동 탐색으로도 못 찾는다(README 참고).
set -e

TARGET="${OSSGUARD_SCAN_TARGET:-/workspace}"

if [ -n "$OSSGUARD_SCAN_FILES" ]; then
  # 공백으로 구분된 파일 목록을 수동으로 지정한 경우 — 자동 탐색을 건너뛴다.
  # shellcheck disable=SC2086
  set -- $OSSGUARD_SCAN_FILES
else
  set --
  for f in $(find "$TARGET" -maxdepth 3 -type f \
      \( -name "requirements*.txt" -o -name "pyproject.toml" -o -name "package.json" \) \
      -not -path "*/node_modules/*" -not -path "*/.venv/*" 2>/dev/null); do
    set -- "$@" "$f"
  done
fi

if [ "$#" -eq 0 ]; then
  echo "[오류] 검사할 의존성 파일을 찾지 못했습니다 ($TARGET 아래 requirements*.txt / pyproject.toml / package.json 없음)" >&2
  echo "[안내] Maven/Gradle(pom.xml, build.gradle) 등 다른 생태계는 아직 지원하지 않습니다." >&2
  exit 2
fi

ALLOW_ARGS=""
if [ -n "$OSSGUARD_ALLOW" ]; then
  # shellcheck disable=SC2086
  for name in $OSSGUARD_ALLOW; do
    ALLOW_ARGS="$ALLOW_ARGS --allow $name"
  done
fi

# shellcheck disable=SC2086
exec ossguard-typosquat-guard $ALLOW_ARGS "$@"
