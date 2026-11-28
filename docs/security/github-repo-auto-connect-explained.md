# GitHub 레포 자동 연동 — 쉬운 설명과 판단 기준

## 한 줄 설명

로그인 유저가 연결한 GitHub 계정에서 **본인 레포 목록을 가져와**, 공개(public) 레포는
**버튼 한 번으로 CI 설정까지 자동으로 커밋**해주고, 비공개(private) 레포는 **토큰 +
워크플로 YAML을 보여주는 안내문**으로 직접 설정하게 한다.

## 왜 자동 연동은 공개 레포에만 되는가

자동 연동은 레포에 실제로 **쓰기**(Secrets 추가, 워크플로 파일 커밋)를 해야 해서
GitHub OAuth의 `public_repo` 스코프가 필요하다. 이 스코프는 이름 그대로 **공개 레포에만
쓰기 권한을 준다** — private 레포에 쓰려면 범위가 훨씬 넓은 `repo` 스코프가 필요한데,
그건 사용자의 모든 비공개 코드에 대한 접근을 요구하는 것과 같다. 이 프로젝트가 꼭
필요하지 않은 권한은 요구하지 않는다는 원칙(최소 권한)을 지키려고, private 레포는
자동 연동 대상에서 처음부터 뺐다 — 기술적으로 안 되는 게 아니라, **그 정도 권한까지
요구할 가치가 없다고 판단**한 것이다. private 레포는 토큰이 사용자 손을 거쳐 GitHub
Secrets로 들어가는 수동 경로만 제공한다.

## 왜 GitHub access token을 저장하지 않는가

기존 신원 연결(`auth.py`의 `github_callback`)이 처음부터 지켜온 원칙 — "이 토큰은
API 호출 1회에만 쓰고 저장하지 않는다" — 을 레포 자동 연동에도 그대로 적용했다.
레포 목록을 가져오거나 자동 연동을 할 때마다 **그때그때 새로 OAuth 동의 화면을 거쳐
토큰을 받고, 그 함수 호출이 끝나면 토큰은 변수 범위를 벗어나 버려진다** — DB에도
Redis에도 원본 토큰을 남기지 않는다. 대신 Redis에 남기는 건 "결과"(레포 목록, 연동
성공/실패)뿐이고, 여기엔 사용자의 OSSGuard 로그인 세션(JWT)으로만 접근 가능하다.

대안으로 토큰을 암호화해서 DB에 저장해두고 재사용하는 방식도 있었다(매번 동의 화면을
안 거쳐도 되니 더 편함). 하지만 그러면 "암호화 키 관리"라는 새로운 공격 표면이
생기고, 이 프로젝트가 지금까지 지켜온 "저장하지 않는다"는 원칙과도 어긋난다. GitHub는
같은 스코프로 재동의할 때 동의 화면을 안 띄우고 즉시 리다이렉트해주므로, 토큰을 매번
새로 받는 방식도 체감 비용이 크지 않다 — 그래서 **더 안전한 쪽을 선택**했다.

## 왜 신원 연결과 별도의 OAuth 흐름인가 (점진적 동의)

신원 연결(`/auth/github/login`)은 스코프 없이(identity-only) 진행된다 — "GitHub 계정이
연결되어 있다"는 것만 확인하는 용도라, 아무 권한도 요구하지 않는다. 레포 목록을 보거나
자동 연동을 쓰려는 사람만 `/github-repos/picker/login`, `/github-repos/auto-connect/login`
이라는 **별도의, 추가 동의가 필요한(`scope=public_repo`)** 흐름을 거친다. 이렇게
나눠두면, 신원만 연결하고 수동으로 CI를 설정하는 사용자는 `public_repo` 스코프를
아예 요구받지 않는다 — 안 쓸 권한을 미리 요구하지 않는다는 뜻.

**다만 콜백 받는 경로(redirect_uri)는 셋 다 하나(`/auth/github/callback`)로
통일했다.** GitHub OAuth App의 "Authorization callback URL"은 보내는 `redirect_uri`가
정확히 일치해야 승인된다 — 경로가 다르면 `redirect_uri_mismatch`로 거부된다. 한
OAuth App에 콜백 URL을 여러 개 등록할 수 있는지가 확실치 않았고, 사용자가 처음부터
새로 OAuth App을 만드는 상황이라 **확인 안 된 가정에 의존하지 않는 쪽**을 택했다 —
흐름(동의 범위)은 3개로 나누되, 실제로 돌아오는 문 하나는 state에 실은 `purpose`
필드로 auth.py의 콜백이 분기해서 처리한다. 그래서 GitHub OAuth App 설정에는 콜백
URL을 **딱 하나만** 등록하면 된다.

## 자동 연동에 필요한 스코프가 `public_repo` 하나가 아니다

실제로 공개 레포에 처음 자동 연동을 시도했을 때 `.github/workflows/ossguard.yml`
커밋이 404로 실패했다. 원인은 GitHub 공식 문서 — Contents API로
`.github/workflows/` 아래 파일을 쓰려면 `repo`(또는 `public_repo`) 쓰기 권한과
**별개로 `workflow` 스코프가 추가로 필요하다**고 명시돼 있다. 처음에는
`public_repo`만 요청해서 이 조건을 못 채웠던 것 — `scope=public_repo workflow`로
고쳤다(`github_repos.py`의 `_SCOPE`). 사용자가 이미 `public_repo`만으로 한 번
동의했더라도, 스코프가 늘어났으니 GitHub가 동의 화면을 다시 보여준다 — 정상 동작.

## 스프링부트(Maven/Gradle) 같은 Java 프로젝트에도 쓸 수 있는가

된다 — License Gate는 Syft 기반 SBOM이라 Java/Maven/Gradle을 포함해 생태계를 안
가리고, Typosquat Guard도 처음부터 `pom.xml`/`build.gradle`을 지원하도록 만들었다
(typosquat-guard의 Maven 파서). 어느 생태계인지 미리 고를 필요도 없다 — 아래에서
설명하는 Docker 이미지가 컨테이너 안에서 레포의 의존성 파일을 스스로 찾는다
(`docker-entrypoint.sh`가 `requirements*.txt`/`pyproject.toml`/`package.json`/
`pom.xml`/`build.gradle[.kts]`/`*.csproj`/`packages.config`를 전부 탐색).

## 비공개(private) 레포는 어떻게 연결하는가 — GitHub Action이 아니라 Docker 이미지로

CI에서 돌리는 건 **이 레포가 GHCR(GitHub Container Registry)에 퍼블리시해둔 Docker
이미지**(`ghcr.io/hancrysta1/ossguard-license-gate`, `ghcr.io/hancrysta1/ossguard-
typosquat-guard`)다 — 애초에 다른 프로젝트가 `pip install`이나 `docker pull` 한
줄로 이 두 도구를 가져다 쓸 수 있게 독립 패키지로 떼어낸 것과 같은 설계다. 비공개
레포는 "수동 설정 안내"(`CiSetupGuide.tsx`)가 보여주는 2단계만 하면 끝난다:

1. 레포 Settings → Secrets and variables → Actions에 `OSSGUARD_CI_TOKEN`이라는
   이름으로 발급받은 토큰을 등록.
2. `.github/workflows/ossguard.yml` 파일을 만들고, 안내문이 보여주는 YAML을 그대로
   붙여넣기(생태계 선택 불필요).

이 CI 체크는 그 레포가 푸시/PR될 때 **GitHub가 제공하는 호스팅 러너(`runs-on:
ubuntu-latest`)** 위에서 돈다 — Docker는 그 러너에 이미 설치돼 있어서 별도 설치나
별도 서버가 필요 없다. 워크플로가 하는 일은 `docker run`으로 그 두 이미지를 레포
체크아웃 디렉터리를 볼륨 마운트해서 돌리는 것뿐이고, 끝나면 결과를
`OSSGUARD_REPORT_URL`(OSSGuard의 `/ingest/snapshot`)로 올려서 OSSGuard DB에
저장된다. 자동 연동(공개 레포)이 레포에 직접 커밋하는 워크플로도 같은 템플릿을
쓴다 — "안내대로 했는데 자동 연동이랑 다르다"는 혼란이 없게.

**이 레포 자신을 GitHub Action으로 참조(`uses: hancrysta1/OSSguard@main`)하는
방식은 쓰지 않는다** — OSSguard 저장소가 private이라, 그렇게 참조하면 외부 레포의
GitHub Actions가 그 액션을 `Unable to resolve action` 오류로 못 가져온다(GitHub
Actions의 action 참조는 소스 레포가 public이거나 같은 소유자의 Actions 공유 설정이
열려 있어야 동작함). GHCR 이미지의 공개 여부는 저장소 자체의 가시성과 별개로
설정되므로, 이 제약이 없다.

**docker-compose는 이것과 완전히 다른 얘기다** — 이 레포 루트의 `docker-compose.yml`은
OSSGuard **자기 자신**(backend/frontend/worker/sandbox-worker/redis)을 로컬이나
서버에서 띄울 때 쓰는 것이다. "내 다른 프로젝트의 CI를 OSSGuard에 연결하는 것"과는
아예 다른 층위 — 연결하려는 레포 쪽에서 docker-compose를 쓸 일은 없다(OSSGuard를
직접 자가 호스팅하려는 게 아니라면).

## 날짜 집계는 왜 "서버는 UTC로 저장, 프론트는 KST로 집계"인가

`ScanSnapshot.ran_at`은 `datetime.utcnow()`로 저장된다(바꾸지 않았다) — 서버 저장은
항상 UTC다. 문제는 "그 스캔이 어느 날짜에 속하는가"를 사람(한국 사용자)의 기준으로
보여줘야 한다는 것 — KST는 UTC+9라서, UTC 날짜 경계와 KST 날짜 경계가 다르다(KST
00~09시에 돈 스캔은 UTC로는 전날 날짜). 서버의 `scan_date` 컬럼은 UTC 기준으로 미리
계산해둔 값이라 이 경계 문제를 그대로 갖고 있다.

그래서 캘린더/날짜별 집계는 서버의 `scan_date`를 쓰지 않고, **원본 타임스탬프
(`ran_at`)를 그대로 받아서 프론트에서 KST로 다시 묶는다**(`utils/kst.ts`의
`toKstDateKey()`). 서버 쿼리(`/mypage/snapshots?start&end`)는 UTC 날짜로 거르므로,
경계에 걸친 스캔을 놓치지 않으려고 하루씩 여유를 두고 넓게 받아온 뒤
(`paddedUtcDateRangeForKstMonth()`) 프론트에서 정확한 KST 날짜로 다시 추려낸다.
