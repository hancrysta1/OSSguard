from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class SnapshotIn(BaseModel):
    check_name: str = "license_policy"
    verdict: Literal["PASS", "REVIEW", "BLOCK"]
    ran_at: datetime | None = None
    result: dict  # 오늘은 apply_license_policy()의 반환 형태 그대로
