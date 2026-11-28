from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.config import settings
from app.db.database import get_db
from app.db.models import ConnectedRepo, ScanSnapshot, User
from app.schemas.repos import RepoConnectIn, RepoOut, RepoTokenOut
from app.utils.auth import generate_ci_token, get_current_user, hash_ci_token
from app.utils.logging import get_logger

log = get_logger(__name__)
router = APIRouter(prefix="/repos", tags=["repos"])


def _new_expiry() -> datetime:
    return datetime.utcnow() + timedelta(days=settings.CI_TOKEN_EXPIRE_DAYS)


def _get_owned_repo(repo_id: int, user: User, db: Session) -> ConnectedRepo:
    repo = db.get(ConnectedRepo, repo_id)
    if not repo or repo.user_id != user.id:
        raise HTTPException(status_code=404, detail="레포를 찾을 수 없습니다")
    return repo


@router.get("", response_model=list[RepoOut])
async def list_repos(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    repos = db.query(ConnectedRepo).filter(ConnectedRepo.user_id == user.id).all()

    result = []
    for repo in repos:
        last = (
            db.query(ScanSnapshot)
            .filter(ScanSnapshot.repo_id == repo.id)
            .order_by(ScanSnapshot.ran_at.desc())
            .first()
        )
        result.append(
            RepoOut(
                id=repo.id,
                full_name=repo.full_name,
                token_prefix=repo.token_prefix,
                created_at=repo.created_at,
                revoked_at=repo.revoked_at,
                expires_at=repo.expires_at,
                last_scan_at=last.ran_at if last else None,
                last_verdict=last.verdict if last else None,
            )
        )
    return result


def create_connected_repo(db: Session, user: User, full_name: str) -> tuple[ConnectedRepo, str]:
    """`ConnectedRepo` + CI 토큰 발급 로직 — 수동 연결(`connect_repo`)과 GitHub 자동 연동
    (`github_repos.py`)이 같은 규칙을 쓰도록 공유한다."""
    exists = (
        db.query(ConnectedRepo)
        .filter(ConnectedRepo.user_id == user.id, ConnectedRepo.full_name == full_name)
        .first()
    )
    if exists:
        raise HTTPException(status_code=409, detail="이미 연결된 레포입니다")

    raw_token = generate_ci_token()
    expires_at = _new_expiry()
    repo = ConnectedRepo(
        user_id=user.id,
        full_name=full_name,
        token_hash=hash_ci_token(raw_token),
        token_prefix=raw_token[:9],  # "ossg_xxxx"
        expires_at=expires_at,
    )
    db.add(repo)
    db.commit()
    db.refresh(repo)
    log.info("repo_connected", user_id=user.id, full_name=full_name)
    return repo, raw_token


def get_or_reconnect_repo(db: Session, user: User, full_name: str) -> tuple[ConnectedRepo, str]:
    """자동 연동 재시도용: 이전 시도가 DB 등록까진 성공했는데 그 다음 단계(시크릿 푸시,
    워크플로 커밋)에서 실패했으면, `create_connected_repo`의 "이미 연결됨" 409로 막히지
    않고 기존 레코드의 토큰만 새로 발급해서 그대로 재시도할 수 있게 한다."""
    existing = (
        db.query(ConnectedRepo)
        .filter(ConnectedRepo.user_id == user.id, ConnectedRepo.full_name == full_name, ConnectedRepo.revoked_at.is_(None))
        .first()
    )
    if not existing:
        return create_connected_repo(db, user, full_name)

    raw_token = generate_ci_token()
    existing.token_hash = hash_ci_token(raw_token)
    existing.token_prefix = raw_token[:9]
    existing.expires_at = _new_expiry()
    db.commit()
    log.info("repo_reconnect_token_rotated", user_id=user.id, full_name=full_name)
    return existing, raw_token


@router.post("", response_model=RepoTokenOut)
async def connect_repo(
    body: RepoConnectIn,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    repo, raw_token = create_connected_repo(db, user, body.full_name)
    return RepoTokenOut(id=repo.id, full_name=repo.full_name, ci_token=raw_token, expires_at=repo.expires_at)


@router.post("/{repo_id}/rotate-token", response_model=RepoTokenOut)
async def rotate_token(
    repo_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    repo = _get_owned_repo(repo_id, user, db)

    raw_token = generate_ci_token()
    expires_at = _new_expiry()
    repo.token_hash = hash_ci_token(raw_token)
    repo.token_prefix = raw_token[:9]
    repo.expires_at = expires_at
    db.commit()

    log.info("repo_token_rotated", repo_id=repo.id)
    return RepoTokenOut(id=repo.id, full_name=repo.full_name, ci_token=raw_token, expires_at=expires_at)


@router.delete("/{repo_id}", status_code=204)
async def disconnect_repo(
    repo_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    repo = _get_owned_repo(repo_id, user, db)
    repo.revoked_at = datetime.utcnow()
    db.commit()

    log.info("repo_disconnected", repo_id=repo.id)
