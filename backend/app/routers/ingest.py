import json
from datetime import datetime

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import ConnectedRepo, ScanSnapshot
from app.schemas.ingest import SnapshotIn
from app.utils.auth import get_repo_by_ci_token
from app.utils.logging import get_logger
from app.utils.rate_limit import check_rate_limit

log = get_logger(__name__)
router = APIRouter(prefix="/ingest", tags=["ingest"])

# CI 설정 버그나 악의적 반복 호출로부터 보호하는 용도 — 정상적인 CI 재시도는 여유 있게 통과시킨다.
_RATE_LIMIT = 20
_RATE_LIMIT_WINDOW_SECONDS = 60


@router.post("/snapshot")
async def ingest_snapshot(
    body: SnapshotIn,
    repo: ConnectedRepo = Depends(get_repo_by_ci_token),
    db: Session = Depends(get_db),
):
    """외부 레포의 CI가 체크를 돌릴 때마다 결과를 보고하는 엔드포인트."""
    check_rate_limit(f"ingest:{repo.token_hash}", _RATE_LIMIT, _RATE_LIMIT_WINDOW_SECONDS)

    ran_at = body.ran_at or datetime.utcnow()

    snapshot = ScanSnapshot(
        repo_id=repo.id,
        ran_at=ran_at,
        scan_date=ran_at.date(),
        verdict=body.verdict,
        check_name=body.check_name,
        banned_count=len(body.result.get("banned", [])),
        # license-gate는 "review_required 라이선스", "라이선스를 못 판별한 패키지",
        # "무효한 예외"(사유/만료일 누락, 상한 초과), "곧 만료되는 예외" 네 가지 중
        # 하나로도 REVIEW 판정을 내릴 수 있다(policy.py의 apply_policy 참고) — 처음엔
        # 첫 번째만 세서 나머지로 REVIEW가 된 경우 review_count가 0으로 찍혀 판정과
        # 어긋나는 걸 실측으로 확인함(2026-11-28, GongGuHaSong-Refactor 실제 분석).
        # unassessed_license_count가 없는(옛 버전 CI 도구) 리포트는 표시용 목록
        # 길이로 대체한다.
        review_count=len(body.result.get("review_required", []))
        + body.result.get("unassessed_license_count", len(body.result.get("unassessed_license_packages", [])))
        + len(body.result.get("invalid_exceptions", []))
        + len(body.result.get("exceptions_expiring_soon", [])),
        raw_result=json.dumps(body.result, ensure_ascii=False),
        commit_sha=body.commit_sha,
        branch=body.branch,
        ci_run_url=body.ci_run_url,
        tool_version=body.tool_version,
    )
    db.add(snapshot)
    db.commit()
    db.refresh(snapshot)

    log.info("snapshot_ingested", repo_id=repo.id, verdict=body.verdict)
    return {"id": snapshot.id, "received_at": snapshot.created_at}
