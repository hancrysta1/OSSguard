"""/repos/* — 레포 연결/토큰 재발급/해제 회귀 테스트."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db.database import Base, get_db
from app.db.models import User
from app.main import app
from app.utils.auth import create_access_token


@pytest.fixture
def client(tmp_path):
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
    user = User(email="demo1@example.com", password_hash="h")
    session.add(user)
    session.commit()
    token = create_access_token(user.id)
    session.close()

    with TestClient(app) as c:
        c.auth_headers = {"Authorization": f"Bearer {token}"}  # type: ignore[attr-defined]
        c.session_factory = TestSession  # type: ignore[attr-defined]
        yield c

    app.dependency_overrides.clear()


def test_connect_list_rotate_disconnect_flow(client):
    connect = client.post("/repos", json={"full_name": "me/repo"}, headers=client.auth_headers)
    assert connect.status_code == 200
    ci_token = connect.json()["ci_token"]
    assert connect.json()["expires_at"] is not None

    listed = client.get("/repos", headers=client.auth_headers).json()
    assert len(listed) == 1
    repo_id = listed[0]["id"]
    assert listed[0]["revoked_at"] is None
    assert listed[0]["expires_at"] is not None

    dup = client.post("/repos", json={"full_name": "me/repo"}, headers=client.auth_headers)
    assert dup.status_code == 409

    rotated = client.post(f"/repos/{repo_id}/rotate-token", headers=client.auth_headers)
    assert rotated.status_code == 200
    assert rotated.json()["ci_token"] != ci_token
    # 재발급은 만료일도 새로 늘려준다 — 원래 연결 시점이 아니라 재발급 시점부터 다시 90일
    assert rotated.json()["expires_at"] > connect.json()["expires_at"]

    disconnected = client.delete(f"/repos/{repo_id}", headers=client.auth_headers)
    assert disconnected.status_code == 204

    listed_after = client.get("/repos", headers=client.auth_headers).json()
    assert listed_after[0]["revoked_at"] is not None


def test_cannot_delete_another_users_repo(client):
    connect = client.post("/repos", json={"full_name": "me/repo"}, headers=client.auth_headers)
    repo_id = connect.json()["id"]

    # 로그인은 유효하지만(진짜 두 번째 유저) 이 레포의 소유자가 아닌 경우 — 404
    db = client.session_factory()
    other_user = User(email="stranger2@example.com", password_hash="h")
    db.add(other_user)
    db.commit()
    other_token = create_access_token(other_user.id)
    db.close()

    resp = client.delete(f"/repos/{repo_id}", headers={"Authorization": f"Bearer {other_token}"})
    assert resp.status_code == 404


def test_unknown_user_id_in_token_is_rejected(client):
    bogus_headers = {"Authorization": f"Bearer {create_access_token(999)}"}
    resp = client.get("/repos", headers=bogus_headers)
    assert resp.status_code == 401
