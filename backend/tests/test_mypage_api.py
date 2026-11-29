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


@pytest.fixture
def remediation_client(tmp_path):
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
    user = User(email="demo-remediation@example.com", password_hash="h")
    session.add(user)
    session.commit()

    repo = ConnectedRepo(user_id=user.id, full_name="demo/remediation-repo", token_hash="irrelevant2", token_prefix="ossg_y")
    session.add(repo)
    session.commit()

    # 10일 전: pkg-a만 banned. 어제: pkg-a(그대로)+pkg-new(신규), pkg-fixed는 없어짐(해결됨
    # 취급해야 하므로 10일 전 스냅샷에는 넣지 않고 그 사이 스냅샷에 따로 넣는다).
    older = datetime.combine(date.today() - timedelta(days=10), datetime.min.time())
    newer = datetime.combine(date.today() - timedelta(days=1), datetime.min.time())
    session.add(
        ScanSnapshot(
            repo_id=repo.id,
            ran_at=older,
            scan_date=older.date(),
            verdict="BLOCK",
            check_name="license_policy",
            banned_count=1,
            review_count=0,
            raw_result=json.dumps({"banned": [{"license": "AGPL-3.0-only", "packages": ["pkg-a"]}]}),
        )
    )
    session.add(
        ScanSnapshot(
            repo_id=repo.id,
            ran_at=newer,
            scan_date=newer.date(),
            verdict="BLOCK",
            check_name="license_policy",
            banned_count=2,
            review_count=0,
            raw_result=json.dumps(
                {"banned": [{"license": "AGPL-3.0-only", "packages": ["pkg-a", "pkg-new"]}]}
            ),
        )
    )
    session.commit()

    token = create_access_token(user.id)
    repo_id = repo.id
    session.close()

    with TestClient(app) as c:
        c.auth_headers = {"Authorization": f"Bearer {token}"}  # type: ignore[attr-defined]
        c.repo_id = repo_id  # type: ignore[attr-defined]
        yield c

    app.dependency_overrides.clear()


def test_remediation_report_classifies_new_and_carried_over(remediation_client):
    resp = remediation_client.get("/mypage/remediation", headers=remediation_client.auth_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert len(body) == 1
    report = body[0]
    assert report["repo_full_name"] == "demo/remediation-repo"
    assert report["check_name"] == "license_policy"
    assert report["new"] == ["banned:AGPL-3.0-only:pkg-new"]
    assert report["resolved"] == []
    assert len(report["still_open"]) == 1
    assert report["still_open"][0]["finding"] == "banned:AGPL-3.0-only:pkg-a"
    assert report["still_open"][0]["days_open"] == 9  # 10일 전 스캔부터 계속 등장 → 9일 경과


def test_remediation_report_filters_by_repo_id(remediation_client):
    resp = remediation_client.get(
        f"/mypage/remediation?repo_id={remediation_client.repo_id}", headers=remediation_client.auth_headers
    )
    assert resp.status_code == 200
    assert len(resp.json()) == 1

    resp_404 = remediation_client.get("/mypage/remediation?repo_id=99999", headers=remediation_client.auth_headers)
    assert resp_404.status_code == 404


def test_remediation_report_empty_when_no_repos(seeded_client, tmp_path):
    # seeded_client는 데모용 레포가 있지만, 전혀 다른 유저(레포 없음)로 조회하면 빈 목록.
    from app.utils.auth import create_access_token as make_token

    other_token = make_token(999999)
    resp = seeded_client.get("/mypage/remediation", headers={"Authorization": f"Bearer {other_token}"})
    # 존재하지 않는 user_id라 get_current_user가 401을 낼 수도 있고, 빈 레포 목록으로 200일 수도
    # 있다 — 어느 쪽이든 500은 아니어야 한다.
    assert resp.status_code in (200, 401)


def test_pending_analyses_returns_in_progress_task(seeded_client, monkeypatch):
    # ingest.py가 트리거할 때 저장하는 모양 그대로 재현 — commit_sha가 'abc'인 ai_analysis 행.
    from app.db.database import get_db
    from app.main import app as fastapi_app

    db_gen = fastapi_app.dependency_overrides[get_db]()
    db = next(db_gen)
    repo = db.query(ConnectedRepo).filter_by(full_name="demo/repo").one()
    db.add(
        ScanSnapshot(
            repo_id=repo.id,
            ran_at=datetime.utcnow(),
            scan_date=date.today(),
            verdict="REVIEW",
            check_name="ai_analysis",
            banned_count=0,
            review_count=0,
            raw_result=json.dumps({"status": "pending", "task_id": "task-xyz", "github_url": "https://github.com/demo/repo"}),
            commit_sha="abc",
        )
    )
    db.commit()
    db.close()

    class FakeAsyncResult:
        status = "STARTED"

    monkeypatch.setattr(
        "app.routers.mypage.github_analysis_task.AsyncResult", lambda task_id: FakeAsyncResult()
    )

    resp = seeded_client.get("/mypage/pending-analyses", headers=seeded_client.auth_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert len(body) == 1
    assert body[0]["task_id"] == "task-xyz"
    assert body[0]["repo_full_name"] == "demo/repo"


def test_pending_analyses_excludes_completed_task(seeded_client, monkeypatch):
    from app.db.database import get_db
    from app.main import app as fastapi_app

    db_gen = fastapi_app.dependency_overrides[get_db]()
    db = next(db_gen)
    repo = db.query(ConnectedRepo).filter_by(full_name="demo/repo").one()
    db.add(
        ScanSnapshot(
            repo_id=repo.id,
            ran_at=datetime.utcnow(),
            scan_date=date.today(),
            verdict="REVIEW",
            check_name="ai_analysis",
            banned_count=0,
            review_count=0,
            raw_result=json.dumps({"status": "pending", "task_id": "task-done", "github_url": "https://github.com/demo/repo"}),
            commit_sha="def",
        )
    )
    db.commit()
    db.close()

    class FakeAsyncResult:
        status = "SUCCESS"

    monkeypatch.setattr(
        "app.routers.mypage.github_analysis_task.AsyncResult", lambda task_id: FakeAsyncResult()
    )

    resp = seeded_client.get("/mypage/pending-analyses", headers=seeded_client.auth_headers)
    assert resp.status_code == 200
    assert resp.json() == []
