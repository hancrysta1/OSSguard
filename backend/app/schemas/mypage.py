from datetime import date, datetime

from pydantic import BaseModel


class SnapshotSummaryOut(BaseModel):
    id: int
    repo_id: int
    repo_full_name: str
    ran_at: datetime
    scan_date: date
    verdict: str
    check_name: str
    banned_count: int
    review_count: int
    commit_sha: str | None = None
    branch: str | None = None
    ci_run_url: str | None = None
    tool_version: str | None = None


class SnapshotDetailOut(SnapshotSummaryOut):
    raw_result: dict


class CalendarDayOut(BaseModel):
    count: int
    worst_verdict: str
