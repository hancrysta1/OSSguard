import json
from collections import defaultdict
from datetime import date, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import ConnectedRepo, ScanSnapshot, User
from app.schemas.mypage import CalendarDayOut, RemediationReportOut, SnapshotDetailOut, SnapshotSummaryOut
from app.services.remediation_tracking import build_remediation_report
from app.utils.auth import get_current_user

router = APIRouter(prefix="/mypage", tags=["mypage"])

_VERDICT_RANK = {"PASS": 0, "REVIEW": 1, "BLOCK": 2}


def _owned_repo_ids(user: User, db: Session) -> list[int]:
    return [r.id for r in db.query(ConnectedRepo.id).filter(ConnectedRepo.user_id == user.id)]


def _summary_fields(snap: ScanSnapshot, full_name: str) -> dict:
    return {
        "id": snap.id,
        "repo_id": snap.repo_id,
        "repo_full_name": full_name,
        "ran_at": snap.ran_at,
        "scan_date": snap.scan_date,
        "verdict": snap.verdict,
        "check_name": snap.check_name,
        "banned_count": snap.banned_count,
        "review_count": snap.review_count,
        "commit_sha": snap.commit_sha,
        "branch": snap.branch,
        "ci_run_url": snap.ci_run_url,
        "tool_version": snap.tool_version,
    }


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

    return [SnapshotSummaryOut(**_summary_fields(snap, full_name)) for snap, full_name in rows]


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
    return SnapshotDetailOut(**_summary_fields(snap, full_name), raw_result=json.loads(snap.raw_result))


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


@router.get("/remediation", response_model=list[RemediationReportOut])
async def get_remediation_report(
    repo_id: int | None = Query(default=None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """스캔은 "발견"에서 끝나지만, 이 엔드포인트는 "조치됐는지"까지 본다 — 같은
    레포+체크 종류의 최신 스캔과 그 바로 전 스캔을 비교해 신규/해결/진행 중(+경과일)
    문제를 돌려준다(app/services/remediation_tracking.py). SCA가 보통 스캔만 하고
    끝나는 공백을 메우는 기능이다."""
    repo_ids = _owned_repo_ids(user, db)
    if repo_id is not None:
        if repo_id not in repo_ids:
            raise HTTPException(status_code=404, detail="레포를 찾을 수 없습니다")
        repo_ids = [repo_id]
    if not repo_ids:
        return []

    rows = (
        db.query(ScanSnapshot, ConnectedRepo.full_name)
        .join(ConnectedRepo, ScanSnapshot.repo_id == ConnectedRepo.id)
        .filter(ScanSnapshot.repo_id.in_(repo_ids))
        .order_by(ScanSnapshot.ran_at.desc())
        .all()
    )

    groups: dict[tuple[int, str], list] = defaultdict(list)
    full_names: dict[int, str] = {}
    for snap, full_name in rows:
        groups[(snap.repo_id, snap.check_name)].append(snap)
        full_names[snap.repo_id] = full_name

    now = datetime.utcnow()
    reports = []
    for (rid, check_name), snaps in groups.items():
        # rows가 이미 ran_at 내림차순이라 snaps도 그 순서를 그대로 유지한다.
        snapshots_desc = [{"ran_at": s.ran_at, "raw_result": json.loads(s.raw_result)} for s in snaps]
        diff = build_remediation_report(snapshots_desc, now)
        reports.append(
            RemediationReportOut(
                repo_id=rid,
                repo_full_name=full_names[rid],
                check_name=check_name,
                latest_ran_at=snaps[0].ran_at,
                new=diff["new"],
                resolved=diff["resolved"],
                still_open=diff["still_open"],
            )
        )

    return reports
