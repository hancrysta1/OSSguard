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
    """`ConnectedRepo` + CI 토큰 발급 로직 — 수동 연결(`connect_repo`), GitHub 자동 연동
    (`github_repos.py`), 레포 피커 모두 같은 규칙을 쓰도록 공유한다.

    `(user_id, full_name)`에 DB 유니크 제약이 걸려 있다(`uq_user_repo`) — 연결 해제한
    (revoked) 레코드가 이미 있는데 새로 또 만들면 그 제약을 위반해 IntegrityError가
    난다(실제로 "연결 해제 후 재연결이 안 됨" 버그로 발견됨, 2026-11-29). 그래서 "이미
    있는데 해제된 상태"면 새로 만들지 않고 **그 레코드를 재활성화**(revoked_at=None) +
    토큰 재발급으로 처리한다 — 활성 레코드가 이미 있을 때만 진짜 409를 낸다."""
    existing = (
        db.query(ConnectedRepo)
        .filter(ConnectedRepo.user_id == user.id, ConnectedRepo.full_name == full_name)
        .first()
    )
    if existing and existing.revoked_at is None:
        raise HTTPException(status_code=409, detail="이미 연결된 레포입니다")

    raw_token = generate_ci_token()
    expires_at = _new_expiry()

    if existing:
        existing.revoked_at = None
        existing.token_hash = hash_ci_token(raw_token)
        existing.token_prefix = raw_token[:9]
        existing.expires_at = expires_at
        db.commit()
        log.info("repo_reconnected", user_id=user.id, full_name=full_name)
        return existing, raw_token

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
    워크플로 커밋)에서 실패했으면, 활성 레코드가 이미 있다는 409로 막히지 않고 기존
    레코드의 토큰만 새로 발급해서 그대로 재시도할 수 있게 한다. create_connected_repo가
    이제 "해제된 레코드 재활성화"까지 다 처리하므로, 활성 레코드가 있을 때만 토큰
    재발급 경로를 따로 타고 나머지는 그대로 위임한다."""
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


@router.delete("/{repo_id}/purge", status_code=204)
async def purge_repo(
    repo_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """연결 해제된(revoked) 레코드를 목록에서 완전히 지운다 — 같은 이름으로 다시
    연결하려면 (user_id, full_name) DB 유니크 제약 때문에 "재연결"(create_connected_repo가
    해제된 레코드를 재활성화)을 쓰면 되고, 이건 정말로 "목록에서 치워달라"는 요청만을
    위한 것. 연결 기록(ScanSnapshot)도 모델의 cascade="all, delete-orphan"으로 같이
    지워진다 — 레포 자체가 없어지는데 그 레포의 스캔 기록만 남겨둘 이유가 없다."""
    repo = _get_owned_repo(repo_id, user, db)
    if repo.revoked_at is None:
        raise HTTPException(status_code=409, detail="연결 해제 후에만 완전히 삭제할 수 있습니다")
    db.delete(repo)
    db.commit()

    log.info("repo_purged", repo_id=repo_id)
