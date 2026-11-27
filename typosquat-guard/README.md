# ossguard-typosquat-guard

PyPI/npm 의존성 파일의 패키지명을 검사해서 **타이포스쿼팅(이름을 비슷하게 꾸민 악성 패키지) 의심이 있으면 CI 머지를 차단**하는 독립 실행형 도구입니다. [OSSGuard](https://github.com/hancrysta1/OSSguard) 프로젝트에서 쓰던 탐지 로직을 떼어낸 것으로, OSSGuard 자체나 Python 백엔드 어디에도 종속되지 않습니다.

편집 거리(Levenshtein), 글자 삽입/삭제, 글자 순서 교환(transposition), 문자열 유사도(SequenceMatcher) 4가지 방식을 조합해 `browser-cookies3`(→ `browser-cookie3`), `coloraiz`(→ `colorama`) 같은 실제 공급망 공격 사례를 탐지합니다.

## 설치

```bash
pip install "git+https://github.com/hancrysta1/OSSguard.git#subdirectory=typosquat-guard"
```

## 사용법

```bash
ossguard-typosquat-guard requirements.txt
ossguard-typosquat-guard pyproject.toml package.json

# 오탐으로 확인된 패키지는 --allow 로 제외
ossguard-typosquat-guard --allow pyotp requirements.txt
```

지원하는 의존성 파일: `requirements*.txt`, `pyproject.toml`(`project.dependencies` + `optional-dependencies`), `package.json`(`dependencies` + `devDependencies`).

종료 코드: `0` = 의심 패키지 없음, `1` = 의심 패키지 발견(머지 차단), `2` = 입력 파일을 읽지 못함.

## Docker 이미지로 쓰기 (프레임워크 무관)

pip 설치는 Python이 있는 환경에서만 되지만, 이 이미지는 Python 설치 자체가 필요 없어서
어떤 프레임워크 CI에서도 `docker pull` 한 줄로 바로 쓸 수 있습니다. 프로젝트 디렉터리를
`/workspace`에 마운트하면 `requirements*.txt` / `pyproject.toml` / `package.json`을
최대 3단계 깊이까지 자동으로 찾아 검사합니다 — 어떤 파일이 있는지 직접 지정할 필요 없습니다.

```bash
docker run --rm -v "$(pwd)":/workspace:ro ghcr.io/hancrysta1/ossguard-typosquat-guard:latest
```

### FastAPI / Flask / Django 등 (Python — `requirements.txt` 또는 `pyproject.toml`)

위 명령 그대로 씁니다. `uv`/`poetry`로 관리하는 `pyproject.toml`의 `project.dependencies`,
`optional-dependencies`까지 읽습니다.

### Node.js / Express 등 (`package.json`)

위 명령 그대로 씁니다. `dependencies`, `devDependencies` 둘 다 검사합니다.

```bash
docker run --rm -v "$(pwd)":/workspace:ro ghcr.io/hancrysta1/ossguard-typosquat-guard:latest
```

### Spring Framework (Java/Kotlin, Maven·Gradle) — 지금은 지원하지 않습니다

이 도구가 "정식 패키지" 목록으로 들고 있는 건 PyPI/npm 상위 패키지뿐입니다. Maven(`pom.xml`)이나
Gradle(`build.gradle[.kts]`)의 `groupId:artifactId` 좌표는 이름 체계 자체가 달라서, 지금 로직으로는
검사해도 전부 "정상"으로만 나와 의미가 없습니다 — 거짓 안전감을 주지 않기 위해 자동 탐색 대상에서도
일부러 뺐습니다. Spring 프로젝트라도 프론트엔드(`package.json`)나 부속 Python 스크립트가 같이 있으면
그 부분만 검사됩니다. Maven Central 기준 탐지가 필요하면 별도 기능으로 추가해야 합니다(원하시면 말씀해주세요).

### 파일을 직접 지정하거나 특정 패키지를 예외 처리하려면

자동 탐색이 엉뚱한 파일(예: 테스트 픽스처, 서드파티 벤더 디렉터리)까지 집어내는 저장소라면
환경변수로 직접 지정하는 게 안전합니다.

```bash
docker run --rm -v "$(pwd)":/workspace:ro \
  -e OSSGUARD_SCAN_FILES="/workspace/backend/pyproject.toml /workspace/frontend/package.json" \
  -e OSSGUARD_ALLOW="pyotp" \
  ghcr.io/hancrysta1/ossguard-typosquat-guard:latest
```

docker compose로 쓰려면:

```yaml
services:
  typosquat-guard:
    image: ghcr.io/hancrysta1/ossguard-typosquat-guard:latest
    environment:
      OSSGUARD_ALLOW: ${OSSGUARD_ALLOW}
      OSSGUARD_REPORT_URL: ${OSSGUARD_REPORT_URL}
      OSSGUARD_REPORT_TOKEN: ${OSSGUARD_REPORT_TOKEN}
    volumes:
      - ./:/workspace:ro
```

종료 코드는 CLI와 동일합니다: `0` = 의심 패키지 없음, `1` = 의심 패키지 발견(머지 차단),
`2` = 의존성 파일을 못 찾음/읽지 못함.

## GitHub Actions에서 쓰기

```yaml
jobs:
  typosquat-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hancrysta1/OSSguard/typosquat-guard@main
        with:
          files: "requirements.txt package.json"
          allow: "pyotp"
```

## 패키지로 가져다 쓰기

CI 게이트 외에, 설치 전 사전 검사 같은 런타임 용도로도 쓸 수 있습니다:

```python
from ossguard_typosquat_guard import detect_typosquatting

is_typo, official_package = detect_typosquatting("reqeusts")
# (True, "requests")
```

## OSSGuard 마이페이지로 결과 보고 (선택)

OSSGuard 계정에 레포를 연결하고 발급받은 토큰이 있다면, 환경변수만 넣어주면 스캔 결과가
마이페이지 히스토리에 쌓입니다. (CLI 플래그가 아니라 환경변수로만 받는 이유: 토큰이 `ps`나
워크플로우 로그에 노출되지 않도록 하기 위함입니다.)

```bash
export OSSGUARD_REPORT_URL="https://<your-ossguard-host>/ingest/snapshot"
export OSSGUARD_REPORT_TOKEN="ossg_..."  # OSSGuard 마이페이지에서 레포 연결 시 발급
ossguard-typosquat-guard requirements.txt
```

GitHub Actions 환경이면 커밋 SHA·브랜치·실행 링크가 자동으로 함께 보고됩니다. 리포팅이
실패해도 머지 차단 여부(종료 코드)에는 영향을 주지 않습니다 — 리포팅은 부가 기능입니다.

## OSSGuard와의 관계

이 도구는 OSSGuard 백엔드가 설치 전 사전 검사(`/pypi-npm/pre-check`)와 저장소 분석
파이프라인에서 쓰는 것과 같은 탐지 코드입니다. `backend/app/services/typosquatting.py`는
이 패키지를 그대로 재노출(re-export)해서 쓰고 있어, 알고리즘을 고치면 운영 서비스와
CI 게이트가 동시에 같은 코드로 바뀝니다 — 포크된 "CI용 복사본"이 없습니다. OSSGuard를
쓰지 않는 다른 프로젝트도 이 도구만 가져다 CI 게이트로 쓸 수 있습니다.
