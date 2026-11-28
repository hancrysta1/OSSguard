#!/bin/sh
# 마운트된 프로젝트에서 의존성 파일을 찾아 바로 ossguard-typosquat-guard에 넘긴다.
# 어떤 프레임워크인지 몰라도 되게, 흔한 의존성 파일(requirements*.txt / pyproject.toml /
# package.json / pom.xml / build.gradle[.kts] / *.csproj / packages.config)을 자동으로
# 찾는다.
set -e

TARGET="${OSSGUARD_SCAN_TARGET:-/workspace}"

if [ -n "$OSSGUARD_SCAN_FILES" ]; then
  # 공백으로 구분된 파일 목록을 수동으로 지정한 경우 — 자동 탐색을 건너뛴다.
  # shellcheck disable=SC2086
  set -- $OSSGUARD_SCAN_FILES
else
  set --
  for f in $(find "$TARGET" -maxdepth 3 -type f \
      \( -name "requirements*.txt" -o -name "pyproject.toml" -o -name "package.json" \
         -o -name "pom.xml" -o -name "build.gradle" -o -name "build.gradle.kts" \
         -o -name "*.csproj" -o -name "packages.config" \) \
      -not -path "*/node_modules/*" -not -path "*/.venv/*" -not -path "*/target/*" \
      -not -path "*/.gradle/*" -not -path "*/build/*" \
      -not -path "*/bin/*" -not -path "*/obj/*" 2>/dev/null); do
    set -- "$@" "$f"
  done
fi

if [ "$#" -eq 0 ]; then
  echo "[오류] 검사할 의존성 파일을 찾지 못했습니다 ($TARGET 아래 requirements*.txt / pyproject.toml /" >&2
  echo "       package.json / pom.xml / build.gradle[.kts] / *.csproj / packages.config 없음)" >&2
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
