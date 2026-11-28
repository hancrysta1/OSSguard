"""로그인 유저가 연결한 GitHub 계정의 레포 목록을 가져오고, 각 레포에 OSSGuard CI
연동이 이미 돼 있는지 확인하고, 공개 레포에는 CI 설정을 직접 커밋해주는 자동 연동까지
담당한다.

**토큰을 저장하지 않는다**: 기존 신원 연결(`auth.py`의 `github_callback`)과 같은 철학을
유지한다 — 여기서 교환한 GitHub access token은 이 모듈의 함수 호출 안에서만 메모리에
존재하고, 호출이 끝나면 버려진다. DB에도, Redis에도 원본 토큰을 쓰지 않는다.
"""

from __future__ import annotations

import base64

import httpx

from app.config import settings

_WORKFLOW_PATH = ".github/workflows/ossguard.yml"
_SECRET_NAME = "OSSGUARD_CI_TOKEN"
_LICENSE_GATE_IMAGE = "ghcr.io/hancrysta1/ossguard-license-gate:latest"
_TYPOSQUAT_GUARD_IMAGE = "ghcr.io/hancrysta1/ossguard-typosquat-guard:latest"


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}


def list_user_repos(token: str) -> list[dict]:
    """`GET /user/repos` — 이 토큰(public_repo 스코프)으로 접근 가능한 레포만 돌아온다.
    최근에 푸시된 것부터, 너무 많아지지 않게 100개로 제한."""
    resp = httpx.get(
        "https://api.github.com/user/repos",
        headers=_headers(token),
        params={"per_page": 100, "sort": "pushed", "affiliation": "owner"},
        timeout=20,
    )
    resp.raise_for_status()
    return resp.json()


def has_ossguard_workflow(token: str, full_name: str) -> bool:
    """우리가 커밋하는 고정 경로(`.github/workflows/ossguard.yml`)가 이미 있는지만
    확인한다 — 사용자가 다른 파일명으로 수동 설정했으면 여기선 못 잡지만, 진짜
    연동 여부의 최종 근거는 ConnectedRepo DB 레코드이고 이건 보조 신호일 뿐이다."""
    resp = httpx.get(
        f"https://api.github.com/repos/{full_name}/contents/{_WORKFLOW_PATH}",
        headers=_headers(token),
        timeout=15,
    )
    return resp.status_code == 200


def get_repo_visibility(full_name: str) -> bool:
    """인증 없이도 공개 레포 여부는 바로 알 수 있다(공개 레포는 토큰 없이도 읽힘).
    private이면 404(토큰 없이 접근 불가)로 떨어지므로, 그 자체가 "private 아니면
    공개"를 뜻한다 — 반환값은 `is_public`."""
    resp = httpx.get(f"https://api.github.com/repos/{full_name}", timeout=15)
    return resp.status_code == 200 and not resp.json().get("private", True)


def get_latest_run_id(token: str, full_name: str) -> int | None:
    """그 레포에서 가장 최근에 실행된 워크플로의 run id. GitHub API가 최신순으로
    돌려주므로 1개만 요청한다. 실행 기록이 아예 없으면(워크플로를 아직 한 번도
    안 돌려봤으면) None — 그러면 재실행할 대상 자체가 없다."""
    resp = httpx.get(
        f"https://api.github.com/repos/{full_name}/actions/runs",
        headers=_headers(token),
        params={"per_page": 1},
        timeout=15,
    )
    _raise_with_body(resp)
    runs = resp.json().get("workflow_runs") or []
    return runs[0]["id"] if runs else None


def rerun_workflow(token: str, full_name: str, run_id: int) -> None:
    """GitHub가 그 run의 모든 잡을 처음부터 다시 돈다. 이미 진행 중인 run을
    재실행하면 GitHub가 403을 돌려준다 — 그대로 올려서 호출부가 구분하게 둔다."""
    resp = httpx.post(
        f"https://api.github.com/repos/{full_name}/actions/runs/{run_id}/rerun",
        headers=_headers(token),
        timeout=15,
    )
    _raise_with_body(resp)


def build_workflow_yaml(ci_token_placeholder: str = f"${{{{ secrets.{_SECRET_NAME} }}}}") -> str:
    """안내문(수동)과 자동 커밋(자동) 양쪽이 같은 템플릿을 쓴다 — 둘이 달라지면
    "안내문대로 했는데 자동 연동이랑 다르다"는 혼란이 생기기 때문.

    GHCR에 퍼블리시해둔 Docker 이미지를 `docker run`으로 바로 돌린다 — `uses:
    hancrysta1/OSSguard@main`처럼 이 레포 자신을 GitHub Action으로 참조하는
    방식은 **OSSguard 레포가 private이라 외부 레포가 그 액션을 못 가져다 쓴다**
    (실제로 다른 레포에 연동해보고 `Unable to resolve action` 오류로 확인함).
    Docker 이미지는 레포 가시성과 무관하게 공개 가능해서(GHCR 패키지 자체의
    가시성 설정, 실제로 인증 없이 pull해서 확인함) 이 문제가 없다 — 애초에 이
    프로젝트를 pip install/docker pull 형태로 떼어낸 이유와 정확히 같다.

    두 이미지 다 컨테이너 안에서 의존성 파일을 알아서 찾는다(docker-entrypoint.sh
    참고) — Python/Node/Java/C# 전부 자동 인식이라 어느 생태계인지 따로 알려줄
    필요가 없다.

    `docker run`은 호스트(러너)의 환경변수를 자동으로 물려주지 않는다 — `-e
    GITHUB_SHA`처럼 값 없이 이름만 주면 "지금 셸에 있는 값을 그대로 전달"하는
    뜻이라, 이렇게 명시해야만 report.py의 _detect_ci_metadata()가 커밋/브랜치/
    실행 링크를 알아낼 수 있다. 처음 Docker 방식으로 바꿨을 때 이걸 빠뜨려서
    실제 스캔 기록에 commit_sha/ci_run_url이 전부 null로 찍히는 걸로 확인함
    (2026-11-29)."""
    report_url = f"{settings.PUBLIC_API_URL}/ingest/snapshot"
    ci_context_env = (
        "-e GITHUB_SHA -e GITHUB_REF_NAME -e GITHUB_SERVER_URL "
        "-e GITHUB_REPOSITORY -e GITHUB_RUN_ID"
    )
    return f"""name: OSSGuard Check

on:
  push:
    branches: [main]
  pull_request:

jobs:
  ossguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: License Gate
        run: |
          docker run --rm -v "${{{{ github.workspace }}}}:/workspace" \\
            -e OSSGUARD_REPORT_URL="{report_url}" \\
            -e OSSGUARD_REPORT_TOKEN="{ci_token_placeholder}" \\
            {ci_context_env} \\
            {_LICENSE_GATE_IMAGE}

      - name: Typosquat Guard
        run: |
          docker run --rm -v "${{{{ github.workspace }}}}:/workspace" \\
            -e OSSGUARD_REPORT_URL="{report_url}" \\
            -e OSSGUARD_REPORT_TOKEN="{ci_token_placeholder}" \\
            {ci_context_env} \\
            {_TYPOSQUAT_GUARD_IMAGE}
"""


def _raise_with_body(resp: httpx.Response) -> None:
    """httpx의 기본 raise_for_status() 메시지는 상태 코드와 URL만 담아서, GitHub가
    `message` 필드로 알려주는 진짜 원인(예: 권한 부족, 브랜치 없음)이 로그에 안 남는다 —
    실제로 이것 때문에 "자동 연동 실패"의 원인을 못 찾은 적이 있어 바로 응답 본문을
    합쳐서 올린다."""
    if resp.is_success:
        return
    raise RuntimeError(f"{resp.status_code} {resp.request.url} — {resp.text[:500]}")


def _encrypt_secret(public_key_b64: str, secret_value: str) -> str:
    """GitHub Actions Secrets API가 요구하는 libsodium sealed box 암호화
    (https://docs.github.com/en/rest/actions/secrets 참고) — 평문 토큰을 레포에
    절대 그대로 커밋하지 않기 위해, 레포의 공개키로 암호화한 값만 전송한다."""
    from nacl import encoding, public

    public_key = public.PublicKey(public_key_b64.encode("utf-8"), encoding.Base64Encoder())
    sealed_box = public.SealedBox(public_key)
    encrypted = sealed_box.encrypt(secret_value.encode("utf-8"))
    return base64.b64encode(encrypted).decode("utf-8")


def push_ci_secret(token: str, full_name: str, raw_ci_token: str) -> None:
    key_resp = httpx.get(
        f"https://api.github.com/repos/{full_name}/actions/secrets/public-key",
        headers=_headers(token),
        timeout=15,
    )
    _raise_with_body(key_resp)
    key_data = key_resp.json()

    encrypted_value = _encrypt_secret(key_data["key"], raw_ci_token)
    put_resp = httpx.put(
        f"https://api.github.com/repos/{full_name}/actions/secrets/{_SECRET_NAME}",
        headers=_headers(token),
        json={"encrypted_value": encrypted_value, "key_id": key_data["key_id"]},
        timeout=15,
    )
    _raise_with_body(put_resp)


def commit_workflow_file(token: str, full_name: str) -> None:
    # Docker 이미지가 컨테이너 안에서 의존성 파일을 알아서 찾으므로(docker-entrypoint.sh),
    # 레포가 어느 생태계인지 미리 알아내서 YAML에 박아둘 필요가 없다.
    yaml_content = build_workflow_yaml()
    content_b64 = base64.b64encode(yaml_content.encode("utf-8")).decode("utf-8")

    # 같은 경로에 이미 파일이 있으면(재연동 등) GitHub Contents API가 `sha`를 요구한다 —
    # 없으면 "파일이 이미 존재함" 오류로 거부되므로, 있으면 미리 조회해 같이 보낸다.
    existing = httpx.get(
        f"https://api.github.com/repos/{full_name}/contents/{_WORKFLOW_PATH}",
        headers=_headers(token),
        timeout=15,
    )
    sha = existing.json().get("sha") if existing.status_code == 200 else None

    body = {
        "message": "Add OSSGuard CI check (auto-connected)",
        "content": content_b64,
    }
    if sha:
        body["sha"] = sha

    put_resp = httpx.put(
        f"https://api.github.com/repos/{full_name}/contents/{_WORKFLOW_PATH}",
        headers=_headers(token),
        json=body,
        timeout=15,
    )
    _raise_with_body(put_resp)
