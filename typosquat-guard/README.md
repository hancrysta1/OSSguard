# ossguard-typosquat-guard

PyPI/npm/Maven/NuGet 의존성 파일의 패키지명(또는 Maven `groupId:artifactId` 좌표)을 검사해서 **타이포스쿼팅(이름을 비슷하게 꾸민 악성 패키지) 의심이 있으면 CI 머지를 차단**하는 독립 실행형 도구입니다. [OSSGuard](https://github.com/hancrysta1/OSSguard) 프로젝트에서 쓰던 탐지 로직을 떼어낸 것으로, OSSGuard 자체나 Python 백엔드 어디에도 종속되지 않습니다.

PyPI/npm/NuGet은 편집 거리(Levenshtein), 글자 삽입/삭제, 글자 순서 교환(transposition), 문자열 유사도(SequenceMatcher) 4가지 방식을 조합해 `browser-cookies3`(→ `browser-cookie3`), `coloraiz`(→ `colorama`) 같은 실제 공급망 공격 사례를 탐지합니다. Maven은 같은 편집거리 로직에 더해, 유명한 `artifactId`를 비공식 `groupId`로 퍼블리시하는 "그룹 사칭"(예: `com.evilcorp:jackson-databind`)도 따로 잡습니다.

> **4종 생태계 모두 실제 오픈소스 산업용 SCADA 프로젝트로 검증했습니다**: PyScada(Python/Django),
> SCADA-LTS(Java/Gradle, 1000+ star), RapidSCADA(C#/.NET)의 실제 의존성 파일을 그대로 가져와
> 돌려봤고, 그 과정에서 실제 오탐(`h5py`↔`mypy`)과 실제 파싱 공백(Gradle의 변수 버전 연결)을
> 찾아 고쳤습니다 — 아래 각 섹션에 적어뒀습니다.

## 설치

```bash
pip install "git+https://github.com/hancrysta1/OSSguard.git#subdirectory=typosquat-guard"
```

## 사용법

```bash
ossguard-typosquat-guard requirements.txt
ossguard-typosquat-guard pyproject.toml package.json
ossguard-typosquat-guard pom.xml build.gradle.kts
ossguard-typosquat-guard MyApp.csproj packages.config

# 오탐으로 확인된 패키지는 --allow 로 제외 (Maven은 groupId:artifactId 전체로 지정)
ossguard-typosquat-guard --allow pyotp requirements.txt
```

지원하는 의존성 파일:
- `requirements*.txt`
- `pyproject.toml` (`project.dependencies` + `optional-dependencies`)
- `package.json` (`dependencies` + `devDependencies`)
- `pom.xml` (`<dependency>` + `<plugin>` 좌표, 네임스페이스 선언 여부 무관)
- `build.gradle` / `build.gradle.kts` (문자열 리터럴 `'group:artifact:version'`,
  `group: '...', name: '...'` 맵 표기, 버전이 변수로 이어붙는 `'group:artifact:' + v`
  형태까지 — 완전히 변수로 조립되는 좌표는 정적 분석의 근본적인 한계로 여전히 못 잡습니다)
- `*.csproj` (`<PackageReference Include="..."/>` — 로컬 DLL `<Reference>`는 제외)
- `packages.config` (레거시 .NET Framework 방식)

종료 코드: `0` = 의심 패키지 없음, `1` = 의심 패키지 발견(머지 차단), `2` = 입력 파일을 읽지 못함.

## Docker 이미지로 쓰기 (프레임워크 무관)

pip 설치는 Python이 있는 환경에서만 되지만, 이 이미지는 Python 설치 자체가 필요 없어서
어떤 프레임워크 CI에서도 `docker pull` 한 줄로 바로 쓸 수 있습니다. 프로젝트 디렉터리를
`/workspace`에 마운트하면 `requirements*.txt` / `pyproject.toml` / `package.json` /
`pom.xml` / `build.gradle[.kts]` / `*.csproj` / `packages.config`를 최대 3단계 깊이까지
자동으로 찾아 검사합니다 — 어떤 파일이 있는지 직접 지정할 필요 없습니다(`node_modules`,
`.venv`, Maven `target`, Gradle `.gradle`/`build`, .NET `bin`/`obj` 디렉터리는 자동 제외).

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

### Spring Framework (Java/Kotlin, Maven·Gradle)

위 명령 그대로 씁니다. `pom.xml`과 `build.gradle[.kts]`를 자동으로 찾아서, `groupId:artifactId`
좌표를 Maven 전용 상위 패키지 목록(Spring/Jackson/Guava/Hibernate 등 60여 개, 역시 큐레이션
목록이라 주기적 업데이트가 필요합니다 — PyPI/npm 목록과 같은 한계)과 대조합니다.

두 가지 패턴을 잡습니다:
1. **좌표 오타**: `org.springframework` → `org.sprintframework` 같은 편집거리/글자삽입/교환.
2. **groupId 사칭**: `artifactId`는 정식 패키지와 완전히 같은데 `groupId`만 다른 경우
   (예: `com.evilcorp:jackson-databind` — 실제 Maven 공급망 공격에서 유명 artifactId를
   비공식 groupId로 퍼블리시하는 형태가 흔해서, 이름 유사도만 보는 1번으로는 못 잡습니다).

```bash
ossguard-typosquat-guard pom.xml
ossguard-typosquat-guard build.gradle.kts
```

**한계**: Gradle은 정규식 기반이라(Groovy/Kotlin DSL을 완전히 파싱하지 않음) 완전히 변수로
조립되는 좌표(`"$group:$artifact:$version"` 같은 보간)는 못 잡습니다 — 정적 분석의 근본적인
한계입니다. 버전만 변수로 이어붙이는 경우(`'group:artifact:' + version`)는 groupId:artifactId
까지는 뽑습니다 — 실제 SCADA-LTS의 `build.gradle`(`'org.apache.tomcat:tomcat-catalina:' +
tomcatVersion`)에서 처음엔 0건 검출되던 걸 이 패턴을 추가해서 고쳤습니다. Maven은 XML을 제대로
파싱해서 더 안정적입니다.

**더 근본적인 한계(실제로 겪음)**: SCADA-LTS처럼 의존성 대부분을 `lib/` 디렉터리에 JAR 파일로
직접 커밋해서 쓰는 레거시/산업용 프로젝트는, Gradle 의존성 선언 자체가 없어서 **어떤 텍스트
파서로도 SBOM을 완성할 수 없습니다**. 이런 경우엔 OSSGuard 본체의 Syft 기반 SBOM 생성(바이너리
JAR 내부 메타데이터까지 읽음)이 필요합니다 — typosquat-guard는 "의존성 파일에 선언된" 것만
봅니다.

### .NET / C# (NuGet — RapidSCADA 등)

위 명령 그대로 씁니다. `*.csproj`의 `<PackageReference Include="...">`와 레거시
`packages.config`를 자동으로 찾아서, NuGet 패키지 ID(PyPI/npm처럼 평평한 이름)를 .NET
생태계 상위 패키지 목록과 대조합니다.

```bash
ossguard-typosquat-guard MyApp.csproj
ossguard-typosquat-guard packages.config
```

로컬 DLL 참조(`<Reference Include="..."><HintPath>...</HintPath></Reference>`)는 NuGet
패키지가 아니므로 자동으로 제외합니다 — 버전이 없는 게 기준입니다.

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
          files: "requirements.txt package.json pom.xml build.gradle.kts MyApp.csproj"
          allow: "pyotp"
```

> **지금은 OSSguard 저장소가 private이라 이 방식이 안 됩니다** — `uses:
> owner/repo@ref`로 다른 레포의 액션을 가져오려면 그 레포가 public이어야 합니다
> (실제로 private 상태에서 `Unable to resolve action` 오류로 확인함). 위의 Docker
> 이미지 방식을 쓰면 저장소 가시성과 무관하게 동작합니다.

파일 조합은 레포에 있는 것만 골라 쓰면 됩니다 — FastAPI/Flask는 `requirements.txt`나
`pyproject.toml`, Node.js는 `package.json`, Spring은 `pom.xml`이나 `build.gradle[.kts]`,
.NET은 `*.csproj`나 `packages.config`.

## CI 시스템별 연동 (GitHub Actions가 아닌 경우)

GitHub Actions가 아니면 `uses:`를 못 쓰니 Docker 이미지로 똑같이 돌립니다.

**GitLab CI**:
```yaml
typosquat-guard:
  image:
    name: ghcr.io/hancrysta1/ossguard-typosquat-guard:latest
    entrypoint: [""]
  script:
    - /usr/local/bin/ossguard-scan
  variables:
    OSSGUARD_ALLOW: "pyotp"
```

**Jenkins (Declarative Pipeline)**:
```groovy
stage('Typosquat Guard') {
    steps {
        sh '''
          docker run --rm -v "$WORKSPACE":/workspace:ro \
            -e OSSGUARD_ALLOW="pyotp" \
            ghcr.io/hancrysta1/ossguard-typosquat-guard:latest
        '''
    }
}
```
Python도, Java도 로컬에 없는 에이전트에서도 Docker만 있으면 그대로 됩니다 — 애초에 이
이미지를 만든 이유입니다.

## 패키지로 가져다 쓰기

CI 게이트 외에, 설치 전 사전 검사 같은 런타임 용도로도 쓸 수 있습니다:

```python
from ossguard_typosquat_guard import (
    detect_typosquatting,
    detect_maven_typosquatting,
    detect_nuget_typosquatting,
)

is_typo, official_package = detect_typosquatting("reqeusts")
# (True, "requests")

is_typo, official_coordinate = detect_maven_typosquatting("com.evilcorp:jackson-databind")
# (True, "com.fasterxml.jackson.core:jackson-databind")

is_typo, official_package = detect_nuget_typosquatting("Newtonsoft.Jsonn")
# (True, "Newtonsoft.Json")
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
