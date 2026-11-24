import json
from datetime import datetime

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import ConnectedRepo, ScanSnapshot
from app.schemas.ingest import SnapshotIn
from app.utils.auth import get_repo_by_ci_token
from app.utils.logging import get_logger

log = get_logger(__name__)
router = APIRouter(prefix="/ingest", tags=["ingest"])


@router.post("/snapshot")
async def ingest_snapshot(
    body: SnapshotIn,
    repo: ConnectedRepo = Depends(get_repo_by_ci_token),
    db: Session = Depends(get_db),
):
    """외부 레포의 CI가 체크를 돌릴 때마다 결과를 보고하는 엔드포인트."""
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
