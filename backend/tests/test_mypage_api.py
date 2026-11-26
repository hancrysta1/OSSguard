"""GET /mypage/* — JWT 인증 + 날짜 범위/달력 조회 회귀 테스트.

GitHub OAuth 없이 create_access_token()으로 직접 유효한 JWT를 발급해 인증 경로를 검증한다.
"""

import json
from datetime import date, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db.database import Base, get_db
from app.db.models import ConnectedRepo, ScanSnapshot, User
from app.main import app
from app.utils.auth import create_access_token


@pytest.fixture
def seeded_client(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    TestSession = sessionmaker(bind=engine)

    def override_get_db():
        db = TestSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    session = TestSession()
    user = User(email="demo7@example.com", password_hash="h")
    session.add(user)
    session.commit()

    repo = ConnectedRepo(user_id=user.id, full_name="demo/repo", token_hash="irrelevant", token_prefix="ossg_x")
    session.add(repo)
    session.commit()

    # 월 경계(1~2일)에 테스트가 걸리면 "2일 전"이 지난달로 넘어가 달력 조회가 깨지므로,
    # 이번 달 15일을 기준점으로 고정한다 (실제 오늘 날짜와는 무관, 상대 오프셋만 의미 있음).
    today = date.today().replace(day=15)
    # (days_ago, verdict) — 1일 전엔 PASS와 BLOCK이 같은 날 섞여 있어 "그 날의 최악 판정" 로직을 검증한다.
    entries = [(0, "PASS"), (1, "PASS"), (1, "BLOCK"), (2, "REVIEW")]
    for days_ago, verdict in entries:
        ran_at = datetime.combine(today - timedelta(days=days_ago), datetime.min.time())
        session.add(
            ScanSnapshot(
                repo_id=repo.id,
                ran_at=ran_at,
                scan_date=ran_at.date(),
                verdict=verdict,
                banned_count=1 if verdict == "BLOCK" else 0,
                review_count=1 if verdict == "REVIEW" else 0,
                raw_result=json.dumps({"result": verdict}),
            )
        )
    session.commit()

    token = create_access_token(user.id)
    session.close()

    with TestClient(app) as c:
        c.auth_headers = {"Authorization": f"Bearer {token}"}  # type: ignore[attr-defined]
        c.today = today  # type: ignore[attr-defined]
        yield c

    app.dependency_overrides.clear()


def test_list_snapshots_filters_by_date_range(seeded_client):
    start = seeded_client.today - timedelta(days=1)
    resp = seeded_client.get(
        f"/mypage/snapshots?start={start}&end={seeded_client.today}", headers=seeded_client.auth_headers
    )
    assert resp.status_code == 200
    body = resp.json()
    assert len(body) == 3  # 오늘(PASS) + 1일전(PASS, BLOCK) — 2일전(REVIEW)은 범위 밖
    assert {s["verdict"] for s in body} == {"PASS", "BLOCK"}


def test_calendar_returns_worst_verdict_per_day(seeded_client):
    month = seeded_client.today.strftime("%Y-%m")
    resp = seeded_client.get(f"/mypage/calendar?month={month}", headers=seeded_client.auth_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body[seeded_client.today.isoformat()]["worst_verdict"] == "PASS"
    yesterday = (seeded_client.today - timedelta(days=1)).isoformat()
    assert body[yesterday]["count"] == 2
    assert body[yesterday]["worst_verdict"] == "BLOCK"  # PASS와 BLOCK이 같은 날이면 더 심한 쪽


def test_mypage_requires_auth(seeded_client):
    resp = seeded_client.get(f"/mypage/snapshots?start={seeded_client.today}&end={seeded_client.today}")
    assert resp.status_code == 401
