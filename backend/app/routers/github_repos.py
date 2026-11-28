"""로그인 유저가 연결한 GitHub 계정의 레포 목록을 보여주고, 공개 레포는 CI 설정을
자동으로 커밋해주는 라우터. 신원 연결(auth.py)과는 별도의, **추가 동의가 필요한**
OAuth 흐름이다 — `public_repo` 스코프를 요구하기 때문에, 신원만 연결하고 끝내는
사용자는 이 스코프를 절대 요구받지 않는다(점진적 동의).

**콜백 경로는 신원 연결과 하나를 공유한다**(`/auth/github/callback`, auth.py).
GitHub OAuth App의 "Authorization callback URL"은 redirect_uri가 정확히 일치해야
승인되고(docs.github.com/.../troubleshooting-authorization-request-errors), 여러
개를 등록할 수 있는지가 확실치 않아, 사용자가 콜백 URL을 2개 이상 등록해야 하는
불확실성을 애초에 없앴다 — state에 실은 `purpose`로 auth.py의 콜백이 분기해서 이
모듈의 `handle_picker_callback`/`handle_auto_connect_callback`을 호출한다.

**토큰을 저장하지 않는다**: 콜백에서 교환한 access token은 그 호출 범위 안에서만
쓰이고 리턴 직후 버려진다. Redis에 남기는 건 "결과"(레포 목록, 연동 성공 여부)뿐 —
토큰 원본은 어디에도 쓰지 않는다.
"""

import json
import secrets

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.config import settings
from app.db.database import get_db
from app.db.models import ConnectedRepo, User
from app.routers.auth import _active_github_link, _authorize_url
from app.routers.repos import get_or_reconnect_repo
from app.schemas.github_repos import AutoConnectLoginIn, GithubLoginUrlOut, GithubRepoOut, RepoPickerOut
from app.services import github_repo_sync as gh
from app.utils.auth import get_current_user
from app.utils.logging import get_logger
from app.utils.redis_client import redis_client

log = get_logger(__name__)
router = APIRouter(prefix="/github-repos", tags=["github-repos"])

_STATE_TTL_SECONDS = 300
_PICKER_RESULT_TTL_SECONDS = 300  # 브라우저 리다이렉트 왕복 + 프론트 렌더링이면 충분
# GitHub Contents API는 .github/workflows/ 아래 파일을 쓰려면 `workflow` 스코프가
# 별도로 더 필요하다고 명시한다(repo 쓰기 권한과는 별개 — docs.github.com/en/rest/
# repos/contents#create-or-update-file-contents) — 실제로 public_repo만 요청했을 때
# 워크플로 파일 커밋이 404로 실패하는 걸로 확인함(TROUBLESHOOTING.md 2026-11-28).
_SCOPE = "public_repo workflow"


def _require_github_link(user: User, db: Session) -> None:
    if not _active_github_link(db, user.id):
        raise HTTPException(status_code=409, detail="먼저 GitHub 계정을 연결하세요 (신원 연결)")


@router.get("/picker/login", response_model=GithubLoginUrlOut)
async def picker_login(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_github_link(user, db)
    state = secrets.token_urlsafe(16)
    redis_client.set(
        f"oauth_state:{state}", json.dumps({"purpose": "picker", "user_id": user.id}), ex=_STATE_TTL_SECONDS
    )
    return GithubLoginUrlOut(authorization_url=_authorize_url(state, scope=_SCOPE))


@router.post("/auto-connect/login", response_model=GithubLoginUrlOut)
async def auto_connect_login(
    body: AutoConnectLoginIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)
):
    _require_github_link(user, db)
    # 토큰 없이도 바로 확인 가능한 사실(공개 레포인지)은 OAuth 왕복 전에 먼저 걸러낸다 —
    # private 레포에 자동 연동을 시도하다 괜히 동의 화면까지 거쳐온 뒤 거부당하는 걸 방지.
    if not gh.get_repo_visibility(body.full_name):
        raise HTTPException(status_code=403, detail="자동 연동은 공개(public) 레포에서만 지원합니다")

    state = secrets.token_urlsafe(16)
    redis_client.set(
        f"oauth_state:{state}",
        json.dumps({"purpose": "auto_connect", "user_id": user.id, "full_name": body.full_name}),
        ex=_STATE_TTL_SECONDS,
    )
    return GithubLoginUrlOut(authorization_url=_authorize_url(state, scope=_SCOPE))


@router.post("/rerun/login", response_model=GithubLoginUrlOut)
async def rerun_login(
    body: AutoConnectLoginIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)
):
    _require_github_link(user, db)
    # 자동 연동과 같은 이유로 공개 레포만 지원한다 — private 레포에 쓰기 작업(여기선
    # 워크플로 재실행)을 하려면 범위가 훨씬 넓은 `repo` 스코프가 필요한데, 그 정도
    # 권한까지 요구할 가치가 없다고 판단한 기존 원칙을 그대로 따른다.
    if not gh.get_repo_visibility(body.full_name):
        raise HTTPException(status_code=403, detail="워크플로 재실행은 공개(public) 레포에서만 지원합니다")

    state = secrets.token_urlsafe(16)
    redis_client.set(
        f"oauth_state:{state}",
        json.dumps({"purpose": "rerun", "user_id": user.id, "full_name": body.full_name}),
        ex=_STATE_TTL_SECONDS,
    )
    return GithubLoginUrlOut(authorization_url=_authorize_url(state, scope=_SCOPE))


def handle_picker_callback(db: Session, user_id: int, token: str) -> RedirectResponse:
    """auth.py의 `/auth/github/callback`이 state.purpose == "picker"일 때 호출한다."""
    github_repos = gh.list_user_repos(token)

    db_connected_names = {
        name
        for (name,) in db.query(ConnectedRepo.full_name).filter(
            ConnectedRepo.user_id == user_id, ConnectedRepo.revoked_at.is_(None)
        )
    }

    repos_out = []
    for repo in github_repos:
        full_name = repo["full_name"]
        db_connected = full_name in db_connected_names
        # DB에 이미 있으면 GitHub까지 한 번 더 확인할 필요 없음(API 호출 절약) — DB에
        # 없을 때만 "혹시 수동으로 파일만 올렸나" 확인한다.
        workflow_found = db_connected or gh.has_ossguard_workflow(token, full_name)
        repos_out.append(
            GithubRepoOut(
                full_name=full_name,
                private=repo.get("private", False),
                html_url=repo.get("html_url", f"https://github.com/{full_name}"),
                ci_connected=db_connected or workflow_found,
            )
        )

    result_id = secrets.token_urlsafe(16)
    redis_client.set(
        f"repo_picker_result:{result_id}",
        json.dumps({"user_id": user_id, "repos": [r.model_dump() for r in repos_out]}),
        ex=_PICKER_RESULT_TTL_SECONDS,
    )
    log.info("github_repo_picker_fetched", user_id=user_id, repo_count=len(repos_out))
    return RedirectResponse(f"{settings.FRONTEND_URL}/mypage?view=settings&repo_picker={result_id}")


def handle_auto_connect_callback(db: Session, user_id: int, full_name: str, token: str) -> RedirectResponse:
    """auth.py의 `/auth/github/callback`이 state.purpose == "auto_connect"일 때 호출한다."""

    def _fail(reason: str) -> RedirectResponse:
        log.error("github_auto_connect_failed", user_id=user_id, full_name=full_name, reason=reason)
        return RedirectResponse(
            f"{settings.FRONTEND_URL}/mypage?view=settings&auto_connect=failed&repo={full_name}"
        )

    # 동의 화면을 거쳐 돌아온 지금도, 그 사이 레포가 private으로 바뀌지 않았는지 다시 확인
    # (defense in depth — 시간차 공격/사용자 설정 변경 둘 다 방지).
    if not gh.get_repo_visibility(full_name):
        return _fail("repo_now_private_or_missing")

    user = db.get(User, user_id)
    try:
        # 재시도에도 안전하게: 이전 시도가 DB 등록까진 됐는데 그 다음에 실패했으면
        # "이미 연결됨" 409로 막지 않고 토큰만 새로 발급해서 그대로 이어간다.
        repo, raw_ci_token = get_or_reconnect_repo(db, user, full_name)
        gh.push_ci_secret(token, full_name, raw_ci_token)
        gh.commit_workflow_file(token, full_name)
    except HTTPException:
        raise
    except Exception as e:
        return _fail(str(e))

    log.info("github_auto_connect_success", user_id=user_id, full_name=full_name, repo_id=repo.id)
    return RedirectResponse(
        f"{settings.FRONTEND_URL}/mypage?view=settings&auto_connect=success&repo={full_name}"
    )


def handle_rerun_callback(db: Session, user_id: int, full_name: str, token: str) -> RedirectResponse:
    """auth.py의 `/auth/github/callback`이 state.purpose == "rerun"일 때 호출한다.
    캘린더가 있는 메인 마이페이지(설정 탭이 아님)로 돌려보낸다 — 이 기능을 쓰는
    사람은 거기서 스캔 기록을 보고 있었을 거라서."""

    def _fail(reason: str) -> RedirectResponse:
        log.error("github_rerun_failed", user_id=user_id, full_name=full_name, reason=reason)
        return RedirectResponse(f"{settings.FRONTEND_URL}/mypage?rerun=failed&repo={full_name}")

    try:
        run_id = gh.get_latest_run_id(token, full_name)
        if run_id is None:
            return _fail("no_runs_found")
        gh.rerun_workflow(token, full_name, run_id)
    except Exception as e:
        return _fail(str(e))

    log.info("github_rerun_success", user_id=user_id, full_name=full_name, run_id=run_id)
    return RedirectResponse(f"{settings.FRONTEND_URL}/mypage?rerun=success&repo={full_name}")


@router.get("/picker/{result_id}", response_model=RepoPickerOut)
async def picker_result(result_id: str, user: User = Depends(get_current_user)):
    raw = redis_client.get(f"repo_picker_result:{result_id}")
    if not raw:
        raise HTTPException(status_code=404, detail="목록이 만료되었습니다 — 다시 불러오세요")
    data = json.loads(raw)
    if data["user_id"] != user.id:
        raise HTTPException(status_code=403, detail="본인의 레포 목록이 아닙니다")
    return RepoPickerOut(repos=[GithubRepoOut(**r) for r in data["repos"]])
