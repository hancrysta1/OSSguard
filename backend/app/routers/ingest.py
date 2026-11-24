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
        review_count=len(body.result.get("review_required", [])),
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
