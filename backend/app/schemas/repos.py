from datetime import datetime

from pydantic import BaseModel


class RepoConnectIn(BaseModel):
    full_name: str  # "owner/repo" — 사용자가 직접 입력 (RFC 3절 "OAuth 스코프" 참고)


class RepoOut(BaseModel):
    id: int
    full_name: str
    token_prefix: str
    created_at: datetime
    revoked_at: datetime | None
    expires_at: datetime | None
    last_scan_at: datetime | None = None
    last_verdict: str | None = None


class RepoTokenOut(BaseModel):
    id: int
    full_name: str
    ci_token: str  # 평문 — 이 응답에서만 노출되고 저장되지 않는다
    expires_at: datetime | None
