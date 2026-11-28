import json
import secrets
from datetime import datetime
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.config import settings
from app.db.database import get_db
from app.db.models import GitHubAccountLink, User
from app.schemas.auth import (
    GithubLoginUrlOut,
    GitHubLinkOut,
    LoginChallengeOut,
    LoginIn,
    LoginTotpIn,
    RegisterIn,
    SessionOut,
    TotpDisableIn,
    TotpSetupOut,
    TotpVerifyIn,
    UserOut,
)
from app.utils.auth import (
    create_access_token,
    create_pending_totp_token,
    decode_pending_totp_token,
    generate_totp_secret,
    get_current_user,
    hash_password,
    totp_provisioning_uri,
    verify_password,
    verify_totp_code,
)
from app.utils.logging import get_logger
from app.utils.redis_client import redis_client

log = get_logger(__name__)
router = APIRouter(prefix="/auth", tags=["auth"])

_STATE_TTL_SECONDS = 300  # CSRF용 단발성 nonce — 이 레포 최초의 TTL 있는 Redis 키
_MIN_PASSWORD_LENGTH = 8


def _active_github_link(db: Session, user_id: int) -> GitHubAccountLink | None:
    return (
        db.query(GitHubAccountLink)
        .filter(GitHubAccountLink.user_id == user_id, GitHubAccountLink.revoked_at.is_(None))
        .first()
    )


def _to_user_out(user: User, db: Session) -> UserOut:
    link = _active_github_link(db, user.id)
    github_link = (
        GitHubLinkOut(github_login=link.github_login, avatar_url=link.avatar_url, connected_at=link.connected_at)
        if link
        else None
    )
    return UserOut(id=user.id, email=user.email, totp_enabled=user.totp_enabled, github_link=github_link)


@router.post("/register", response_model=SessionOut)
async def register(body: RegisterIn, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    if "@" not in email:
        raise HTTPException(status_code=400, detail="올바른 이메일 형식이 아닙니다")
    if len(body.password) < _MIN_PASSWORD_LENGTH:
        raise HTTPException(status_code=400, detail=f"비밀번호는 {_MIN_PASSWORD_LENGTH}자 이상이어야 합니다")
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="이미 가입된 이메일입니다")

    user = User(email=email, password_hash=hash_password(body.password))
    db.add(user)
    db.commit()
    db.refresh(user)

    log.info("register_success", user_id=user.id)
    return SessionOut(token=create_access_token(user.id), user=_to_user_out(user, db))


@router.post("/login")
async def login(body: LoginIn, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    user = db.query(User).filter(User.email == email).first()
    if not user or not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="이메일 또는 비밀번호가 올바르지 않습니다")

    if user.totp_enabled:
        # 비밀번호는 맞았지만 세션은 아직 못 준다 — TOTP 코드까지 확인해야 함
        return LoginChallengeOut(pending_token=create_pending_totp_token(user.id))

    log.info("login_success", user_id=user.id)
    return SessionOut(token=create_access_token(user.id), user=_to_user_out(user, db))


@router.post("/login/totp", response_model=SessionOut)
async def login_totp(body: LoginTotpIn, db: Session = Depends(get_db)):
    user_id = decode_pending_totp_token(body.pending_token)
    if not user_id:
        raise HTTPException(status_code=401, detail="인증이 만료되었습니다. 다시 로그인해주세요")

    user = db.get(User, user_id)
    if not user or not user.totp_enabled:
        raise HTTPException(status_code=401, detail="유효하지 않은 요청입니다")
    if not verify_totp_code(user.totp_secret, body.code):
        raise HTTPException(status_code=401, detail="인증 코드가 올바르지 않습니다")

    log.info("login_totp_success", user_id=user.id)
    return SessionOut(token=create_access_token(user.id), user=_to_user_out(user, db))


@router.get("/me", response_model=UserOut)
async def get_me(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return _to_user_out(user, db)


@router.post("/totp/setup", response_model=TotpSetupOut)
async def totp_setup(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    # verify()를 통과하기 전까진 미확정 상태 — QR을 잘못 스캔해도 로그인이 막히지 않게
    secret = generate_totp_secret()
    user.totp_secret = secret
    user.totp_enabled = False
    db.commit()
    return TotpSetupOut(secret=secret, provisioning_uri=totp_provisioning_uri(secret, user.email))


@router.post("/totp/verify")
async def totp_verify(body: TotpVerifyIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not user.totp_secret:
        raise HTTPException(status_code=400, detail="먼저 /auth/totp/setup을 호출하세요")
    if not verify_totp_code(user.totp_secret, body.code):
        raise HTTPException(status_code=400, detail="인증 코드가 올바르지 않습니다")

    user.totp_enabled = True
    db.commit()
    log.info("totp_enabled", user_id=user.id)
    return {"totp_enabled": True}


@router.post("/totp/disable")
async def totp_disable(body: TotpDisableIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    # 세션 토큰 하나만으로는 못 끄게 — 비밀번호 + 현재 코드까지 둘 다 맞아야 한다
    if not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="비밀번호가 올바르지 않습니다")
    if not user.totp_enabled or not verify_totp_code(user.totp_secret, body.code):
        raise HTTPException(status_code=400, detail="인증 코드가 올바르지 않습니다")

    user.totp_enabled = False
    user.totp_secret = None
    db.commit()
    log.info("totp_disabled", user_id=user.id)
    return {"totp_enabled": False}


def _authorize_url(state: str, scope: str | None = None) -> str:
    params = f"client_id={settings.GITHUB_CLIENT_ID}&redirect_uri={settings.GITHUB_REDIRECT_URI}&state={state}"
    if scope:
        # scope는 공백으로 구분된 여러 값("public_repo workflow")일 수 있어서 그대로
        # 이어붙이면 URL에 리터럴 공백이 들어간다 — quote()로 %20 인코딩.
        params += f"&scope={quote(scope)}"
    return f"https://github.com/login/oauth/authorize?{params}"


@router.get("/github/login", response_model=GithubLoginUrlOut)
async def github_login(user: User = Depends(get_current_user)):
    """GitHub 계정을 '연결'하는 흐름이다 — 로그인 수단이 아니라, 이미 OSSGuard 계정으로
    로그인된 상태에서 CI/CD 연동을 위해서만 호출된다 (신원 증명과 권한 위임을 분리).
    브라우저가 GitHub로 풀 리다이렉트해야 해서 Authorization 헤더를 들고 갈 수 없으니,
    state에 user_id를 묶어 Redis에 저장해두고 콜백에서 "누가 연결을 시작했는지"를 복원한다.
    그래서 이 엔드포인트는 리다이렉트 대신 authorization_url을 JSON으로 반환하고,
    프론트가 그 URL로 window.location을 직접 옮긴다."""
    if not settings.GITHUB_CLIENT_ID:
        raise HTTPException(
            status_code=503,
            detail="GitHub OAuth App이 설정되지 않았습니다 (OSSGUARD_GITHUB_CLIENT_ID 필요)",
        )

    state = secrets.token_urlsafe(16)
    redis_client.set(
        f"oauth_state:{state}", json.dumps({"purpose": "identity", "user_id": user.id}), ex=_STATE_TTL_SECONDS
    )
    return GithubLoginUrlOut(authorization_url=_authorize_url(state))


@router.get("/github/callback")
async def github_callback(code: str, state: str, db: Session = Depends(get_db)):
    # 이 콜백 하나를 신원 연결/레포 피커/자동 연동이 다 같이 쓴다(state의 purpose로
    # 분기) — GitHub OAuth App의 Authorization callback URL은 redirect_uri가 정확히
    # 일치해야 승인되므로, 사용자가 등록할 콜백 URL을 여러 개로 늘리지 않으려는 것.
    # github_repos.py를 모듈 최상단에서 import하면 순환 참조가 생겨(그 모듈이 이
    # 모듈의 _active_github_link를 가져다 쓴다) 함수 안에서 지연 import한다.
    from app.routers.github_repos import handle_auto_connect_callback, handle_picker_callback, handle_rerun_callback

    state_key = f"oauth_state:{state}"
    raw_state = redis_client.get(state_key)
    if not raw_state:
        raise HTTPException(status_code=400, detail="state가 없거나 만료되었습니다 (CSRF 방지)")
    redis_client.delete(state_key)
    pending = json.loads(raw_state)
    user_id = pending["user_id"]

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

        if pending["purpose"] == "picker":
            return handle_picker_callback(db, user_id, github_token)
        if pending["purpose"] == "auto_connect":
            return handle_auto_connect_callback(db, user_id, pending["full_name"], github_token)
        if pending["purpose"] == "rerun":
            return handle_rerun_callback(db, user_id, pending["full_name"], github_token)

        # purpose == "identity" — 이 토큰은 /user 조회 1회에만 쓰고 저장하지 않는다.
        user_resp = await client.get(
            "https://api.github.com/user",
            headers={"Authorization": f"Bearer {github_token}"},
        )
        github_user = user_resp.json()

    github_id = github_user.get("id")
    if not github_id:
        raise HTTPException(status_code=400, detail="GitHub 사용자 정보를 가져오지 못했습니다")

    existing = _active_github_link(db, user_id)
    if existing and existing.github_id == github_id:
        existing.github_login = github_user.get("login", existing.github_login)
        existing.avatar_url = github_user.get("avatar_url", existing.avatar_url)
    else:
        if existing:
            # 다른 GitHub 계정으로 바꿔 연결하는 경우 — 기존 연결은 이력으로 남기고 해제
            existing.revoked_at = datetime.utcnow()
        db.add(
            GitHubAccountLink(
                user_id=user_id,
                github_id=github_id,
                github_login=github_user.get("login", ""),
                avatar_url=github_user.get("avatar_url", ""),
            )
        )
    db.commit()

    log.info("github_link_success", user_id=user_id, github_login=github_user.get("login"))
    return RedirectResponse(f"{settings.FRONTEND_URL}/mypage?view=settings&github=linked")


@router.post("/github/disconnect")
async def github_disconnect(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    link = _active_github_link(db, user.id)
    if not link:
        raise HTTPException(status_code=404, detail="연결된 GitHub 계정이 없습니다")

    link.revoked_at = datetime.utcnow()
    db.commit()
    log.info("github_unlink_success", user_id=user.id)
    return {"disconnected": True}
