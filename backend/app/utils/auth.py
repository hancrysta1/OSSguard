import hashlib
import secrets
from datetime import datetime, timedelta

import bcrypt
import jwt
import pyotp
from fastapi import Depends, Header, HTTPException
from sqlalchemy.orm import Session

from app.config import settings
from app.db.database import get_db
from app.db.models import ConnectedRepo, User

ALGORITHM = "HS256"
_PENDING_TOTP_EXPIRE_MINUTES = 5


def create_access_token(user_id: int) -> str:
    payload = {
        "sub": str(user_id),
        "typ": "session",
        "exp": datetime.utcnow() + timedelta(minutes=settings.JWT_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=ALGORITHM)


def create_pending_totp_token(user_id: int) -> str:
    """비밀번호는 맞았지만 TOTP 코드를 아직 확인하지 않은 상태의 단발성 토큰.
    typ이 "session"과 달라서 get_current_user()로는 절대 통과하지 못한다 —
    이 토큰이 유출돼도 세션 토큰으로는 못 써먹는다."""
    payload = {
        "sub": str(user_id),
        "typ": "pending_totp",
        "exp": datetime.utcnow() + timedelta(minutes=_PENDING_TOTP_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=ALGORITHM)


def _decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, settings.JWT_SECRET, algorithms=[ALGORITHM])
    except jwt.PyJWTError:
        return None


def decode_access_token(token: str) -> dict | None:
    payload = _decode_token(token)
    if payload and payload.get("typ") == "session":
        return payload
    return None


def decode_pending_totp_token(token: str) -> int | None:
    payload = _decode_token(token)
    if not payload or payload.get("typ") != "pending_totp":
        return None
    return int(payload["sub"])


def _strip_bearer(authorization: str) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Authorization 헤더가 없거나 형식이 잘못되었습니다")
    return authorization.split(" ", 1)[1].strip()


def get_current_user(authorization: str = Header(default=""), db: Session = Depends(get_db)) -> User:
    token = _strip_bearer(authorization)
    payload = decode_access_token(token)
    if not payload:
        raise HTTPException(status_code=401, detail="유효하지 않거나 만료된 토큰입니다")

    user = db.get(User, int(payload["sub"]))
    if not user:
        raise HTTPException(status_code=401, detail="사용자를 찾을 수 없습니다")
    return user


def hash_password(raw_password: str) -> str:
    return bcrypt.hashpw(raw_password.encode(), bcrypt.gensalt()).decode()


def verify_password(raw_password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(raw_password.encode(), password_hash.encode())
    except ValueError:
        return False


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def totp_provisioning_uri(secret: str, email: str) -> str:
    return pyotp.totp.TOTP(secret).provisioning_uri(name=email, issuer_name="OSSGuard")


def verify_totp_code(secret: str, code: str) -> bool:
    # valid_window=1 -> 앞뒤 30초까지 허용 (기기 시계가 살짝 틀려도 로그인 막히지 않게)
    return pyotp.totp.TOTP(secret).verify(code, valid_window=1)


def generate_ci_token() -> str:
    return "ossg_" + secrets.token_urlsafe(32)


def hash_ci_token(raw_token: str) -> str:
    # 256비트 랜덤 토큰을 해시하는 것이라 솔트가 필요한 비밀번호 위협 모델이 아니다.
    return hashlib.sha256(raw_token.encode()).hexdigest()


def get_repo_by_ci_token(authorization: str = Header(default=""), db: Session = Depends(get_db)) -> ConnectedRepo:
    raw_token = _strip_bearer(authorization)
    token_hash = hash_ci_token(raw_token)

    repo = (
        db.query(ConnectedRepo)
        .filter(ConnectedRepo.token_hash == token_hash, ConnectedRepo.revoked_at.is_(None))
        .first()
    )
    if not repo:
        raise HTTPException(status_code=401, detail="유효하지 않거나 해제된 CI 토큰입니다")
    # 만료는 폐기(revoked_at)와 별개 사유라 메시지를 구분한다 — CI 로그에서 "재발급해야
    # 한다"(만료)와 "완전히 끊겼다"(폐기)를 헷갈리지 않게.
    if repo.expires_at and repo.expires_at < datetime.utcnow():
        raise HTTPException(status_code=401, detail="만료된 CI 토큰입니다. 마이페이지에서 재발급하세요")
    return repo
