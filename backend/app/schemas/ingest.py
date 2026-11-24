from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class SnapshotIn(BaseModel):
    check_name: str = "license_policy"
    verdict: Literal["PASS", "REVIEW", "BLOCK"]
    ran_at: datetime | None = None
    result: dict  # 오늘은 apply_license_policy()의 반환 형태 그대로
    # CI 실행 추적 정보 (독립 모듈이 GitHub Actions 환경변수에서 자동으로 채워 보냄) — 전부 선택.
    commit_sha: str | None = None
    branch: str | None = None
    ci_run_url: str | None = None
    tool_version: str | None = None
