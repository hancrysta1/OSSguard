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


class SnapshotDetailOut(SnapshotSummaryOut):
    raw_result: dict


class CalendarDayOut(BaseModel):
    count: int
    worst_verdict: str
