#!/bin/sh
# 마운트된 프로젝트에서 SBOM을 뽑고 바로 ossguard-license-gate에 넘긴다.
# syft 실패와 정책 위반을 구분해야 해서 ossguard-license-gate의 종료 코드(0/1/2)에
# "SBOM 생성 자체가 안 됐다"는 경우도 2로 포함시킨다.
set -e

TARGET="${OSSGUARD_SCAN_TARGET:-/workspace}"
SBOM_PATH="/tmp/ossguard-sbom.json"

if ! syft dir:"$TARGET" -o spdx-json >"$SBOM_PATH" 2>/tmp/syft.log; then
  echo "[오류] SBOM 생성 실패 (syft):" >&2
  cat /tmp/syft.log >&2
  exit 2
fi

if [ -n "$OSSGUARD_POLICY_FILE" ]; then
  exec ossguard-license-gate "$SBOM_PATH" --policy "$OSSGUARD_POLICY_FILE"
fi
exec ossguard-license-gate "$SBOM_PATH"
