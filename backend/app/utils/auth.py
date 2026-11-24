import hashlib
import secrets
from datetime import datetime, timedelta

import jwt
from fastapi import Depends, Header, HTTPException
from sqlalchemy.orm import Session

from app.config import settings
from app.db.database import get_db
from app.db.models import ConnectedRepo, User

ALGORITHM = "HS256"


def create_access_token(user_id: int) -> str:
    payload = {
        "sub": str(user_id),
        "exp": datetime.utcnow() + timedelta(minutes=settings.JWT_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=ALGORITHM)


def decode_access_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, settings.JWT_SECRET, algorithms=[ALGORITHM])
    except jwt.PyJWTError:
        return None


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
    return repo
