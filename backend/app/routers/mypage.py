import json
from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import ConnectedRepo, ScanSnapshot, User
from app.schemas.mypage import CalendarDayOut, SnapshotDetailOut, SnapshotSummaryOut
from app.utils.auth import get_current_user

router = APIRouter(prefix="/mypage", tags=["mypage"])

_VERDICT_RANK = {"PASS": 0, "REVIEW": 1, "BLOCK": 2}


def _owned_repo_ids(user: User, db: Session) -> list[int]:
    return [r.id for r in db.query(ConnectedRepo.id).filter(ConnectedRepo.user_id == user.id)]


@router.get("/snapshots", response_model=list[SnapshotSummaryOut])
async def list_snapshots(
    start: date = Query(...),
    end: date = Query(...),
    repo_id: int | None = Query(default=None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    repo_ids = _owned_repo_ids(user, db)
    if repo_id is not None:
        if repo_id not in repo_ids:
            raise HTTPException(status_code=404, detail="레포를 찾을 수 없습니다")
        repo_ids = [repo_id]

    rows = (
        db.query(ScanSnapshot, ConnectedRepo.full_name)
        .join(ConnectedRepo, ScanSnapshot.repo_id == ConnectedRepo.id)
        .filter(ScanSnapshot.repo_id.in_(repo_ids), ScanSnapshot.scan_date.between(start, end))
        .order_by(ScanSnapshot.ran_at.desc())
        .all()
    )

    return [
        SnapshotSummaryOut(
            id=snap.id,
            repo_id=snap.repo_id,
            repo_full_name=full_name,
            ran_at=snap.ran_at,
            scan_date=snap.scan_date,
            verdict=snap.verdict,
            check_name=snap.check_name,
            banned_count=snap.banned_count,
            review_count=snap.review_count,
        )
        for snap, full_name in rows
    ]


@router.get("/snapshots/{snapshot_id}", response_model=SnapshotDetailOut)
async def get_snapshot_detail(
    snapshot_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = (
        db.query(ScanSnapshot, ConnectedRepo.full_name)
        .join(ConnectedRepo, ScanSnapshot.repo_id == ConnectedRepo.id)
        .filter(ScanSnapshot.id == snapshot_id, ConnectedRepo.user_id == user.id)
        .first()
    )
    if not row:
        raise HTTPException(status_code=404, detail="스냅샷을 찾을 수 없습니다")

    snap, full_name = row
    return SnapshotDetailOut(
        id=snap.id,
        repo_id=snap.repo_id,
        repo_full_name=full_name,
        ran_at=snap.ran_at,
        scan_date=snap.scan_date,
        verdict=snap.verdict,
        check_name=snap.check_name,
        banned_count=snap.banned_count,
        review_count=snap.review_count,
        raw_result=json.loads(snap.raw_result),
    )


@router.get("/calendar", response_model=dict[str, CalendarDayOut])
async def get_calendar(
    month: str = Query(..., description="YYYY-MM"),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    repo_ids = _owned_repo_ids(user, db)
    if not repo_ids:
        return {}

    year, mon = (int(x) for x in month.split("-"))
    start = date(year, mon, 1)
    end = date(year + (mon == 12), (mon % 12) + 1, 1)

    rows = (
        db.query(ScanSnapshot.scan_date, ScanSnapshot.verdict)
        .filter(ScanSnapshot.repo_id.in_(repo_ids), ScanSnapshot.scan_date >= start, ScanSnapshot.scan_date < end)
        .all()
    )

    by_day: dict[str, list[str]] = {}
    for scan_date, verdict in rows:
        by_day.setdefault(scan_date.isoformat(), []).append(verdict)

    return {
        day: CalendarDayOut(count=len(verdicts), worst_verdict=max(verdicts, key=lambda v: _VERDICT_RANK[v]))
        for day, verdicts in by_day.items()
    }
