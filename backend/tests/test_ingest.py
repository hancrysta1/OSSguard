"""POST /ingest/snapshot — CI 토큰 인증 + 스냅샷 저장 회귀 테스트.

실제 DB 대신 임시 SQLite 파일로 get_db 의존성을 오버라이드한다. GitHub OAuth는 전혀
필요 없다 — ConnectedRepo 행을 ORM으로 직접 만들고 발급 로직(generate_ci_token/hash_ci_token)만
그대로 써서 CI 토큰 인증 경로를 검증한다.
"""

from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db.database import Base, get_db
from app.db.models import ConnectedRepo, User
from app.main import app
from app.utils.auth import generate_ci_token, hash_ci_token
from tests.conftest import FakeRedis


@pytest.fixture
def client(tmp_path, monkeypatch):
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
    monkeypatch.setattr("app.utils.rate_limit.redis_client", FakeRedis())

    session = TestSession()
    user = User(email="demo42@example.com", password_hash="h")
    session.add(user)
    session.commit()

    raw_token = generate_ci_token()
    repo = ConnectedRepo(
        user_id=user.id, full_name="demo/repo", token_hash=hash_ci_token(raw_token), token_prefix=raw_token[:9]
    )
    session.add(repo)
    session.commit()
    repo_id = repo.id
    session.close()

    with TestClient(app) as c:
        c.ci_token = raw_token  # type: ignore[attr-defined]
        c.repo_id = repo_id  # type: ignore[attr-defined]
        c.test_session_factory = TestSession  # type: ignore[attr-defined]
        yield c

    app.dependency_overrides.clear()


def test_ingest_snapshot_with_valid_token(client):
    resp = client.post(
        "/ingest/snapshot",
        headers={"Authorization": f"Bearer {client.ci_token}"},
        json={"verdict": "BLOCK", "result": {"banned": [{"license": "AGPL-3.0-only", "packages": ["x"]}]}},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "id" in body

    db = client.test_session_factory()
    from app.db.models import ScanSnapshot

    snap = db.query(ScanSnapshot).filter_by(id=body["id"]).one()
    assert snap.repo_id == client.repo_id
    assert snap.verdict == "BLOCK"
    assert snap.banned_count == 1
    db.close()


def test_ingest_snapshot_review_count_includes_unassessed_license_packages(client):
    # license-gate는 review_required 라이선스뿐 아니라 "라이선스를 못 판별한 패키지"로도
    # REVIEW를 낼 수 있다(policy.py의 apply_policy) — review_required가 비어 있어도
    # unassessed_license_count만큼은 review_count에 반영돼야 한다. 실제로 review_count가
    # 0으로 찍히는 걸 실사용(GongGuHaSong-Refactor) 중 발견한 버그(2026-11-28).
    resp = client.post(
        "/ingest/snapshot",
        headers={"Authorization": f"Bearer {client.ci_token}"},
        json={
            "verdict": "REVIEW",
            "result": {"review_required": [], "unassessed_license_packages": ["a", "b"], "unassessed_license_count": 2},
        },
    )
    body = resp.json()

    db = client.test_session_factory()
    from app.db.models import ScanSnapshot

    snap = db.query(ScanSnapshot).filter_by(id=body["id"]).one()
    assert snap.review_count == 2
    db.close()


def test_ingest_snapshot_review_count_falls_back_to_truncated_list_without_count_field(client):
    # 옛 버전 CI 도구(unassessed_license_count 필드 없음)가 보내는 리포트와도 호환돼야 한다.
    resp = client.post(
        "/ingest/snapshot",
        headers={"Authorization": f"Bearer {client.ci_token}"},
        json={"verdict": "REVIEW", "result": {"review_required": [], "unassessed_license_packages": ["a", "b", "c"]}},
    )
    body = resp.json()

    db = client.test_session_factory()
    from app.db.models import ScanSnapshot

    snap = db.query(ScanSnapshot).filter_by(id=body["id"]).one()
    assert snap.review_count == 3
    db.close()


def test_ingest_snapshot_stores_ci_tracking_metadata(client, monkeypatch):
    monkeypatch.setattr("app.routers.ingest.github_analysis_task.delay", lambda url: type("T", (), {"id": "fake"})())
    resp = client.post(
        "/ingest/snapshot",
        headers={"Authorization": f"Bearer {client.ci_token}"},
        json={
            "verdict": "PASS",
            "result": {},
            "commit_sha": "abc123",
            "branch": "feature/x",
            "ci_run_url": "https://github.com/demo/repo/actions/runs/1",
            "tool_version": "0.1.0",
        },
    )
    assert resp.status_code == 200
    body = resp.json()

    db = client.test_session_factory()
    from app.db.models import ScanSnapshot

    snap = db.query(ScanSnapshot).filter_by(id=body["id"]).one()
    assert snap.commit_sha == "abc123"
    assert snap.branch == "feature/x"
    assert snap.ci_run_url == "https://github.com/demo/repo/actions/runs/1"
    assert snap.tool_version == "0.1.0"
    db.close()


def test_ingest_snapshot_triggers_ai_analysis_once_per_commit(client, monkeypatch):
    # license_policy/typosquatting 둘 다 같은 커밋에 대해 따로 보고하므로, "직접 검색"과
    # 같은 전체 분석(github_analysis_task)이 커밋당 한 번만 트리거돼야 한다.
    calls = []
    monkeypatch.setattr(
        "app.routers.ingest.github_analysis_task.delay",
        lambda url: (calls.append(url), type("T", (), {"id": "task-1"})())[1],
    )

    for check_name in ("license_policy", "typosquatting"):
        resp = client.post(
            "/ingest/snapshot",
            headers={"Authorization": f"Bearer {client.ci_token}"},
            json={"verdict": "PASS", "result": {}, "check_name": check_name, "commit_sha": "same-commit"},
        )
        assert resp.status_code == 200

    assert calls == ["https://github.com/demo/repo"]

    db = client.test_session_factory()
    from app.db.models import ScanSnapshot

    ai_snapshots = db.query(ScanSnapshot).filter_by(check_name="ai_analysis").all()
    assert len(ai_snapshots) == 1
    assert ai_snapshots[0].commit_sha == "same-commit"
    db.close()


def test_ingest_snapshot_skips_ai_analysis_trigger_without_commit_sha(client, monkeypatch):
    # commit_sha가 없으면(옛 CI 도구 버전) 같은 커밋인지 구분할 방법이 없어 건너뛴다.
    calls = []
    monkeypatch.setattr("app.routers.ingest.github_analysis_task.delay", lambda url: calls.append(url))

    resp = client.post(
        "/ingest/snapshot",
        headers={"Authorization": f"Bearer {client.ci_token}"},
        json={"verdict": "PASS", "result": {}},
    )
    assert resp.status_code == 200
    assert calls == []


def test_ingest_snapshot_rejects_invalid_token(client):
    resp = client.post(
        "/ingest/snapshot",
        headers={"Authorization": "Bearer not-a-real-token"},
        json={"verdict": "PASS", "result": {}},
    )
    assert resp.status_code == 401


def test_ingest_snapshot_rejects_missing_auth_header(client):
    resp = client.post("/ingest/snapshot", json={"verdict": "PASS", "result": {}})
    assert resp.status_code == 401


def test_ingest_snapshot_rejects_expired_token(client):
    session = client.test_session_factory()
    repo = session.get(ConnectedRepo, client.repo_id)
    repo.expires_at = datetime.utcnow() - timedelta(days=1)
    session.commit()
    session.close()

    resp = client.post(
        "/ingest/snapshot",
        headers={"Authorization": f"Bearer {client.ci_token}"},
        json={"verdict": "PASS", "result": {}},
    )
    assert resp.status_code == 401
    assert "만료" in resp.json()["detail"]


def test_ingest_snapshot_accepts_token_without_expiry(client):
    # expires_at이 None이면 영원히 유효해야 한다 (기존 발급분 등 하위호환).
    session = client.test_session_factory()
    repo = session.get(ConnectedRepo, client.repo_id)
    assert repo.expires_at is None
    session.close()

    resp = client.post(
        "/ingest/snapshot",
        headers={"Authorization": f"Bearer {client.ci_token}"},
        json={"verdict": "PASS", "result": {}},
    )
    assert resp.status_code == 200


def test_ingest_snapshot_rate_limited_after_threshold(client):
    from app.routers import ingest as ingest_module

    headers = {"Authorization": f"Bearer {client.ci_token}"}
    body = {"verdict": "PASS", "result": {}}

    for _ in range(ingest_module._RATE_LIMIT):
        resp = client.post("/ingest/snapshot", headers=headers, json=body)
        assert resp.status_code == 200

    blocked = client.post("/ingest/snapshot", headers=headers, json=body)
    assert blocked.status_code == 429


def test_ingest_snapshot_rate_limit_is_per_token(client):
    from app.routers import ingest as ingest_module

    headers = {"Authorization": f"Bearer {client.ci_token}"}
    body = {"verdict": "PASS", "result": {}}

    for _ in range(ingest_module._RATE_LIMIT):
        client.post("/ingest/snapshot", headers=headers, json=body)

    # 다른 레포(다른 토큰)는 영향을 받지 않아야 한다.
    session = client.test_session_factory()
    existing_user = session.query(User).one()
    other_raw_token = generate_ci_token()
    session.add(
        ConnectedRepo(
            user_id=existing_user.id,
            full_name="other/repo",
            token_hash=hash_ci_token(other_raw_token),
            token_prefix="ossg_other",
        )
    )
    session.commit()
    session.close()

    resp = client.post(
        "/ingest/snapshot", headers={"Authorization": f"Bearer {other_raw_token}"}, json=body
    )
    assert resp.status_code == 200
