import secrets

import httpx
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.config import settings
from app.db.database import get_db
from app.db.models import User
from app.utils.auth import create_access_token, get_current_user
from app.utils.logging import get_logger
from app.utils.redis_client import redis_client

log = get_logger(__name__)
router = APIRouter(prefix="/auth", tags=["auth"])

_STATE_TTL_SECONDS = 300  # CSRF용 단발성 nonce — 이 레포 최초의 TTL 있는 Redis 키


@router.get("/github/login")
async def github_login():
    """GitHub OAuth 인증 페이지로 리다이렉트한다. scope는 넘기지 않는다 —
    identity(id/login/avatar)만 필요하고, repo 접근 권한은 요구하지 않는다
    (RFC 3절 'OAuth 스코프' 참고)."""
    if not settings.GITHUB_CLIENT_ID:
        raise HTTPException(
            status_code=503,
            detail="GitHub OAuth App이 설정되지 않았습니다 (OSSGUARD_GITHUB_CLIENT_ID 필요)",
        )

    state = secrets.token_urlsafe(16)
    redis_client.set(f"oauth_state:{state}", "1", ex=_STATE_TTL_SECONDS)

    params = (
        f"client_id={settings.GITHUB_CLIENT_ID}"
        f"&redirect_uri={settings.GITHUB_REDIRECT_URI}"
        f"&state={state}"
    )
    return RedirectResponse(f"https://github.com/login/oauth/authorize?{params}")


@router.get("/github/callback")
async def github_callback(code: str, state: str, db: Session = Depends(get_db)):
    state_key = f"oauth_state:{state}"
    if not redis_client.get(state_key):
        raise HTTPException(status_code=400, detail="state가 없거나 만료되었습니다 (CSRF 방지)")
    redis_client.delete(state_key)

    async with httpx.AsyncClient() as client:
        token_resp = await client.post(
            "https://github.com/login/oauth/access_token",
            headers={"Accept": "application/json"},
            data={
                "client_id": settings.GITHUB_CLIENT_ID,
                "client_secret": settings.GITHUB_CLIENT_SECRET,
                "code": code,
                "redirect_uri": settings.GITHUB_REDIRECT_URI,
            },
        )
        token_data = token_resp.json()
        github_token = token_data.get("access_token")
        if not github_token:
            log.error("github_oauth_token_exchange_failed", response=token_data)
            raise HTTPException(status_code=400, detail="GitHub 토큰 교환에 실패했습니다")

        # 이 토큰은 /user 조회 1회에만 쓰고 저장하지 않는다 (RFC 3절 참고).
        user_resp = await client.get(
            "https://api.github.com/user",
            headers={"Authorization": f"Bearer {github_token}"},
        )
        github_user = user_resp.json()

    github_id = github_user.get("id")
    if not github_id:
        raise HTTPException(status_code=400, detail="GitHub 사용자 정보를 가져오지 못했습니다")

    user = db.query(User).filter(User.github_id == github_id).first()
    if user:
        user.github_login = github_user.get("login", user.github_login)
        user.avatar_url = github_user.get("avatar_url", user.avatar_url)
    else:
        user = User(
            github_id=github_id,
            github_login=github_user.get("login", ""),
            avatar_url=github_user.get("avatar_url", ""),
        )
        db.add(user)
    db.commit()
    db.refresh(user)

    jwt_token = create_access_token(user.id)
    log.info("github_login_success", user_id=user.id, github_login=user.github_login)
    return RedirectResponse(f"{settings.FRONTEND_URL}/auth/callback?token={jwt_token}")


@router.get("/me")
async def get_me(user: User = Depends(get_current_user)):
    return {"id": user.id, "github_login": user.github_login, "avatar_url": user.avatar_url}
