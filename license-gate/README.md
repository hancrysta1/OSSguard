# ossguard-license-gate

SBOM(Syft SPDX-JSON)의 패키지 라이선스를 반입 정책과 대조해서 **금지 라이선스가 있으면 CI 머지를 차단**하는 독립 실행형 도구입니다. [OSSGuard](https://github.com/hancrysta1/OSSguard) 프로젝트에서 쓰던 로직을 떼어낸 것으로, OSSGuard 자체나 Python 백엔드 어디에도 종속되지 않습니다 — Syft로 SBOM만 뽑을 수 있으면 어떤 언어/프레임워크 프로젝트에서도 쓸 수 있습니다.

## 설치

이 저장소를 직접 pip로 설치할 수 있습니다 (PyPI 배포 전에도 바로 사용 가능):

```bash
pip install "git+https://github.com/hancrysta1/OSSguard.git#subdirectory=license-gate"
```

## 사용법

```bash
# 1. SBOM 생성 (프로젝트 루트에서)
syft dir:. -o spdx-json > sbom.json

# 2. 정책 대조
ossguard-license-gate sbom.json

# 커스텀 정책 파일을 쓰려면
ossguard-license-gate sbom.json --policy my-policy.yaml
```

정책 파일이 없으면 내장 기본 정책(AGPL/SSPL 금지, GPL/LGPL/MPL 계열 검토)을 쓰며, 다음과 같은 형식입니다:

```yaml
banned:
  - AGPL-3.0-only
  - SSPL-1.0
review_required:
  - GPL-3.0-only
  - LGPL-2.1-only
# banned에 걸려도 "누가/왜 승인했는지"가 기록되면 그 패키지만 예외로 빠진다 (선택).
# license에 "any"를 쓰면 그 패키지의 모든 라이선스에 적용된다. expires 생략 시 만료 없음.
exceptions:
  - package: some-agpl-lib
    license: AGPL-3.0-only
    reason: "벤더 협상 중, 법무팀 임시 승인 (JIRA-1234)"
    approved_by: "legal-team"
    expires: "2026-12-31"
```

종료 코드: `0` = 통과(PASS/REVIEW), `1` = 반입 금지 라이선스 발견(머지 차단), `2` = 입력 오류.

## Docker 이미지로 쓰기 (GitHub Actions가 아닌 CI에서도)

pip 설치와 GitHub Actions 전용이던 기존 두 방법과 달리, 이 이미지는 syft까지 포함하고
있어서 GitLab CI/Jenkins/로컬 어디서든 syft 설치 단계 없이 그대로 쓸 수 있습니다.
마운트한 디렉터리에서 SBOM 생성 → 정책 대조까지 한 번에 실행합니다.

```bash
docker run --rm \
  -v "$(pwd)":/workspace:ro \
  -e OSSGUARD_REPORT_URL="https://<your-ossguard-host>/ingest/snapshot" \
  -e OSSGUARD_REPORT_TOKEN="ossg_..." \
  ghcr.io/hancrysta1/ossguard-license-gate:latest
```

docker compose로 쓰려면:

```yaml
services:
  ossguard-scan:
    image: ghcr.io/hancrysta1/ossguard-license-gate:latest
    environment:
      OSSGUARD_REPORT_URL: ${OSSGUARD_REPORT_URL}
      OSSGUARD_REPORT_TOKEN: ${OSSGUARD_REPORT_TOKEN}
    volumes:
      - ./:/workspace:ro
```

```bash
docker compose run --rm ossguard-scan
```

커스텀 정책 파일을 쓰려면 그 파일도 같이 마운트하고 `OSSGUARD_POLICY_FILE` 환경변수로 경로를
알려주면 됩니다. 종료 코드는 CLI와 동일합니다: `0` = 통과, `1` = 반입 금지 라이선스 발견(머지
차단), `2` = SBOM 생성 실패 또는 입력 오류.

## GitHub Actions에서 쓰기

레포 루트에 다음 워크플로우만 추가하면 됩니다. Python 패키징을 전혀 몰라도 됩니다:

```yaml
jobs:
  license-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hancrysta1/OSSguard@main
        with:
          target: "."  # SBOM을 생성할 경로
```

> **지금은 OSSguard 저장소가 private이라 이 방식이 안 됩니다.** GitHub Actions가
> `uses: owner/repo@ref`로 다른 레포의 액션을 가져오려면 그 레포가 public이거나,
> 같은 소유자의 Actions 공유 설정이 켜져 있어야 합니다 — 아니면 `Unable to resolve
> action` 오류로 실패합니다(실제로 private 상태에서 겪고 확인함). OSSguard를
> self-host하면서 이 레포도 public으로 바꿨다면 이 방식을 쓰셔도 되고, 그렇지
> 않다면 위의 Docker 이미지 방식을 쓰세요 — 저장소 가시성과 무관하게 동작합니다.

## OSSGuard 마이페이지로 결과 보고 (선택)

OSSGuard 계정에 레포를 연결하고 발급받은 토큰이 있다면, 환경변수만 넣어주면 스캔 결과가
마이페이지 히스토리에 쌓입니다. (CLI 플래그가 아니라 환경변수로만 받는 이유: 토큰이 `ps`나
워크플로우 로그에 노출되지 않도록 하기 위함입니다.)

```bash
export OSSGUARD_REPORT_URL="https://<your-ossguard-host>/ingest/snapshot"
export OSSGUARD_REPORT_TOKEN="ossg_..."  # OSSGuard 마이페이지에서 레포 연결 시 발급
ossguard-license-gate sbom.json
```

GitHub Actions 환경이면 커밋 SHA·브랜치·실행 링크가 자동으로 함께 보고됩니다. 리포팅이
실패해도 머지 차단 여부(종료 코드)에는 영향을 주지 않습니다 — 리포팅은 부가 기능입니다.

## OSSGuard와의 관계

이 도구는 OSSGuard 백엔드의 `/ai/license-check` 기능과 같은 판정 로직을 쓰지만, 독립적으로
배포·설치되도록 분리했습니다. 즉 OSSGuard를 쓰지 않는 다른 프로젝트도 이 도구만 가져다 CI
게이트로 쓸 수 있고, OSSGuard 마이페이지로 결과를 보고하는 건 완전히 선택 사항입니다.
