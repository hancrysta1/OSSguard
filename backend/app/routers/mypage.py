import json
from collections import defaultdict
from datetime import date, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import ConnectedRepo, ScanSnapshot, User
from app.schemas.mypage import CalendarDayOut, PendingAnalysisOut, RemediationReportOut, SnapshotDetailOut, SnapshotSummaryOut
from app.services.remediation_tracking import build_remediation_report
from app.utils.auth import get_current_user
from app.workers.tasks import github_analysis_task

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


@router.get("/pending-analyses", response_model=list[PendingAnalysisOut])
async def get_pending_analyses(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """CI가 커밋을 보고할 때마다 트리거되는 전체 분석(github_analysis_task, ingest.py의
    _trigger_ai_analysis_once)이 아직 끝나지 않은 것들을 돌려준다 — NotificationBell이
    이걸 폴링해서 "분석 중" 실시간 표시를 한다.

    "아직 안 끝남"은 DB에 박아둔 값이 아니라 **그 순간의 Celery 상태를 직접 조회**해서
    판단한다 — ingest.py가 트리거 시점에 한 번만 쓰고 끝(raw_result.status가 영원히
    "pending")이라, DB만 보면 이미 끝난 지 오래된 태스크도 계속 "진행 중"으로 잘못
    보이기 때문."""
    repo_ids = _owned_repo_ids(user, db)
    if not repo_ids:
        return []

    # 1시간보다 오래된 건 보지 않는다 — 워커가 없어서 영영 안 끝난 태스크를 계속
    # "진행 중"이라고 띄우는 것도 방지.
    cutoff = datetime.utcnow() - timedelta(hours=1)
    rows = (
        db.query(ScanSnapshot, ConnectedRepo.full_name)
        .join(ConnectedRepo, ScanSnapshot.repo_id == ConnectedRepo.id)
        .filter(
            ScanSnapshot.repo_id.in_(repo_ids),
            ScanSnapshot.check_name == "ai_analysis",
            ScanSnapshot.ran_at >= cutoff,
        )
        .order_by(ScanSnapshot.ran_at.desc())
        .all()
    )

    pending = []
    for snap, full_name in rows:
        raw = json.loads(snap.raw_result)
        task_id = raw.get("task_id")
        github_url = raw.get("github_url")
        if not task_id or not github_url:
            continue
        if github_analysis_task.AsyncResult(task_id).status in ("SUCCESS", "FAILURE"):
            continue
        pending.append(PendingAnalysisOut(repo_full_name=full_name, task_id=task_id, github_url=github_url))
    return pending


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
        # ai_analysis는 license_policy/typosquatting처럼 "문제 목록"을 보고하는 체크가
        # 아니라 백엔드 전체 분석(SBOM/악성코드/AI 요약) 트리거일 뿐이라, 여기 포함시키면
        # extract_finding_keys가 뽑을 게 없어 항상 신규/해결/진행 중 0건인 무의미한
        # 항목으로만 뜬다 — 처음부터 뺀다.
        .filter(ScanSnapshot.check_name != "ai_analysis")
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
