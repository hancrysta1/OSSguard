"""로그인 유저가 연결한 GitHub 계정의 레포 목록을 보여주고, 공개 레포는 CI 설정을
자동으로 커밋해주는 라우터. 신원 연결(auth.py)과는 별도의, **추가 동의가 필요한**
OAuth 흐름이다 — `public_repo` 스코프를 요구하기 때문에, 신원만 연결하고 끝내는
사용자는 이 스코프를 절대 요구받지 않는다(점진적 동의).

**토큰을 저장하지 않는다**: 아래 두 콜백 모두, GitHub가 돌려준 access token은 그
함수 호출 범위 안에서만 쓰이고 리턴 직후 버려진다. Redis에 남기는 건 "결과"(레포
목록, 연동 성공 여부)뿐 — 토큰 원본은 어디에도 쓰지 않는다.
"""

import json
import secrets

import httpx
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.config import settings
from app.db.database import get_db
from app.db.models import ConnectedRepo, User
from app.routers.auth import _active_github_link
from app.routers.repos import create_connected_repo
from app.schemas.github_repos import AutoConnectLoginIn, GithubLoginUrlOut, GithubRepoOut, RepoPickerOut
from app.services import github_repo_sync as gh
from app.utils.auth import get_current_user
from app.utils.logging import get_logger
from app.utils.redis_client import redis_client

log = get_logger(__name__)
router = APIRouter(prefix="/github-repos", tags=["github-repos"])

_STATE_TTL_SECONDS = 300
_PICKER_RESULT_TTL_SECONDS = 300  # 브라우저 리다이렉트 왕복 + 프론트 렌더링이면 충분
_SCOPE = "public_repo"


def _require_github_link(user: User, db: Session) -> None:
    if not _active_github_link(db, user.id):
        raise HTTPException(status_code=409, detail="먼저 GitHub 계정을 연결하세요 (신원 연결)")


def _exchange_code_for_token(code: str, redirect_uri: str) -> str | None:
    resp = httpx.post(
        "https://github.com/login/oauth/access_token",
        headers={"Accept": "application/json"},
        data={
            "client_id": settings.GITHUB_CLIENT_ID,
            "client_secret": settings.GITHUB_CLIENT_SECRET,
            "code": code,
            "redirect_uri": redirect_uri,
        },
        timeout=15,
    )
    return resp.json().get("access_token")


@router.get("/picker/login", response_model=GithubLoginUrlOut)
async def picker_login(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_github_link(user, db)
    state = secrets.token_urlsafe(16)
    redis_client.set(f"oauth_repo_scope_state:{state}", str(user.id), ex=_STATE_TTL_SECONDS)

    params = (
        f"client_id={settings.GITHUB_CLIENT_ID}"
        f"&redirect_uri={settings.PUBLIC_API_URL}/github-repos/picker/callback"
        f"&scope={_SCOPE}"
        f"&state={state}"
    )
    return GithubLoginUrlOut(authorization_url=f"https://github.com/login/oauth/authorize?{params}")


@router.get("/picker/callback")
async def picker_callback(code: str, state: str, db: Session = Depends(get_db)):
    state_key = f"oauth_repo_scope_state:{state}"
    user_id_raw = redis_client.get(state_key)
    if not user_id_raw:
        raise HTTPException(status_code=400, detail="state가 없거나 만료되었습니다 (CSRF 방지)")
    redis_client.delete(state_key)
    user_id = int(user_id_raw)

    token = _exchange_code_for_token(code, f"{settings.PUBLIC_API_URL}/github-repos/picker/callback")
    if not token:
        raise HTTPException(status_code=400, detail="GitHub 토큰 교환에 실패했습니다")
    github_repos = gh.list_user_repos(token)  # token은 이 함수 범위를 벗어나면 버려짐 — 저장 안 함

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


@router.get("/picker/{result_id}", response_model=RepoPickerOut)
async def picker_result(result_id: str, user: User = Depends(get_current_user)):
    raw = redis_client.get(f"repo_picker_result:{result_id}")
    if not raw:
        raise HTTPException(status_code=404, detail="목록이 만료되었습니다 — 다시 불러오세요")
    data = json.loads(raw)
    if data["user_id"] != user.id:
        raise HTTPException(status_code=403, detail="본인의 레포 목록이 아닙니다")
    return RepoPickerOut(repos=[GithubRepoOut(**r) for r in data["repos"]])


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
        f"oauth_auto_connect_state:{state}",
        json.dumps({"user_id": user.id, "full_name": body.full_name}),
        ex=_STATE_TTL_SECONDS,
    )
    params = (
        f"client_id={settings.GITHUB_CLIENT_ID}"
        f"&redirect_uri={settings.PUBLIC_API_URL}/github-repos/auto-connect/callback"
        f"&scope={_SCOPE}"
        f"&state={state}"
    )
    return GithubLoginUrlOut(authorization_url=f"https://github.com/login/oauth/authorize?{params}")


@router.get("/auto-connect/callback")
async def auto_connect_callback(code: str, state: str, db: Session = Depends(get_db)):
    state_key = f"oauth_auto_connect_state:{state}"
    raw_state = redis_client.get(state_key)
    if not raw_state:
        raise HTTPException(status_code=400, detail="state가 없거나 만료되었습니다 (CSRF 방지)")
    redis_client.delete(state_key)
    pending = json.loads(raw_state)
    user_id, full_name = pending["user_id"], pending["full_name"]

    def _fail(reason: str) -> RedirectResponse:
        log.error("github_auto_connect_failed", user_id=user_id, full_name=full_name, reason=reason)
        return RedirectResponse(
            f"{settings.FRONTEND_URL}/mypage?view=settings&auto_connect=failed&repo={full_name}"
        )

    # 동의 화면을 거쳐 돌아온 지금도, 그 사이 레포가 private으로 바뀌지 않았는지 다시 확인
    # (defense in depth — 시간차 공격/사용자 설정 변경 둘 다 방지).
    if not gh.get_repo_visibility(full_name):
        return _fail("repo_now_private_or_missing")

    token = _exchange_code_for_token(code, f"{settings.PUBLIC_API_URL}/github-repos/auto-connect/callback")
    if not token:
        return _fail("token_exchange_failed")

    user = db.get(User, user_id)
    try:
        repo, raw_ci_token = create_connected_repo(db, user, full_name)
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
