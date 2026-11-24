# 트러블슈팅 로그

로컬에서 실제로 띄워보면서 발견한 문제와 원인, 조치를 기록한다. 짧게.

## 1. nginx가 /repos, /mypage, /ingest, /auth를 프록시 안 함 (수정됨)

- **증상**: 마이페이지 들어가면 `Uncaught TypeError: c.map is not a function`로 크래시.
- **원인**: 백엔드에 새로 추가한 라우트인데 `frontend/nginx.conf`는 안 고쳐서, 그 경로로 요청하면
  SPA fallback(`try_files ... /index.html`)에 걸려 API 응답 대신 index.html(HTML 문자열)이 돌아옴.
  프론트는 그걸 배열로 기대하고 `.map()`을 호출해 크래시.
- **조치**: `location /repos`, `/mypage`, `/ingest`, `/auth`를 nginx.conf에 추가. 끝 슬래시를 안 붙인
  이유는 `/repos` 자체(트레일링 슬래시 없음)로도 호출되기 때문 — `/github/`처럼 끝에 슬래시를
  붙이면 그 경우를 못 잡는다.
- 커밋: `6b777ee`

## 2. docker compose build가 가끔 새 코드를 안 담음 (원인 미확인, 우회만 함)

- **증상**: `docker compose build backend` 성공(exit 0)했는데, 뜬 컨테이너에 새로 추가한 파일이 없었음.
  `docker run --rm <image> ls ...`로 이미지 자체를 까봐도 옛 코드.
- **원인**: 끝까지 못 찾음. BuildKit 캐시 쪽 문제로 추정되나 확정 못 함.
- **우회**: `docker build -f backend/Dockerfile backend -t ossguard-backend:latest`로 compose를
  거치지 않고 직접 빌드 → 이미지 안 파일을 직접 확인해서 새 코드가 들어갔는지 검증 → 그다음
  `docker compose up -d --force-recreate --no-build`로 그 이미지를 그대로 사용. 이후로는 매번
  이 경로로 빌드/검증.

## 3. 같은 레포를 동시에 분석하면 서로의 클론 디렉토리를 지움 (미수정 — 발견만 함)

- **증상**: express 레포 분석 중 `[Errno 2] No such file or directory: '/app/express/test'`로 실패.
- **원인**: `backend/app/workers/tasks.py`의 `_clone_repo()`가 클론 경로를 레포 이름만으로 잡음
  (`repo_path = os.path.abspath(f"./{repo_name}")` — task_id 등 유일한 값이 안 들어감). 같은
  레포를 분석하는 작업이 동시에 2개 이상 돌면(Celery `concurrency=4`), 나중 작업이
  `shutil.rmtree(repo_path)`로 먼저 작업이 쓰던 디렉토리를 통째로 지워버려서, 먼저 작업이
  스캔 중이던 파일(`test/` 등)이 갑자기 사라짐.
- **재현 조건**: 같은 레포를 거의 동시에 2번 이상 분석 요청 (버튼 중복 클릭, 새로고침 중 재요청 등).
- **조치**: 아직 안 함. 고치려면 `repo_path`에 `task_id`를 섞어서 작업마다 디렉토리를 분리해야 함
  (예: `./{repo_name}-{task_id}`).
