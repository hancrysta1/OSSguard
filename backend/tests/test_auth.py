"""/auth/* 회귀 테스트.

로그인(이메일+비밀번호+TOTP)과 GitHub 계정 연결(CI/CD 전용, 로그인과 무관)을 분리해서
검증한다. 실제 GitHub API와 실제 Redis는 둘 다 부르지 않는다 — httpx.AsyncClient의
외부 호출(토큰 교환, /user 조회)은 목(mock)으로, oauth_state 저장용 Redis는 간단한
인메모리 대체물로 바꿔서 로직 자체만 검증한다.
"""

import json
from unittest.mock import AsyncMock, patch

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db.database import Base, get_db
from app.db.models import GitHubAccountLink, User
from app.main import app
from app.utils.auth import create_access_token, hash_password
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
    monkeypatch.setattr("app.routers.auth.redis_client", FakeRedis())

    with TestClient(app, follow_redirects=False) as c:
        c.session_factory = TestSession  # type: ignore[attr-defined]
        yield c

    app.dependency_overrides.clear()


def _mock_github_responses(github_id=12345, login="octocat"):
    token_resp = AsyncMock()
    token_resp.json = lambda: {"access_token": "gho_fake"}
    user_resp = AsyncMock()
    user_resp.json = lambda: {"id": github_id, "login": login, "avatar_url": "https://example.com/a.png"}

    mock_client = AsyncMock()
    mock_client.post = AsyncMock(return_value=token_resp)
    mock_client.get = AsyncMock(return_value=user_resp)
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    return mock_client


def _create_user(client, email="demo@example.com", password="password123"):
    db = client.session_factory()
    user = User(email=email, password_hash=hash_password(password))
    db.add(user)
    db.commit()
    db.refresh(user)
    user_id = user.id
    db.close()
    return user_id, create_access_token(user_id)


# ---- 이메일+비밀번호 회원가입/로그인 ----


def test_register_creates_user_and_returns_session(client):
    resp = client.post("/auth/register", json={"email": "new@example.com", "password": "password123"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["user"]["email"] == "new@example.com"
    assert body["user"]["totp_enabled"] is False
    assert body["token"]


def test_register_rejects_duplicate_email(client):
    client.post("/auth/register", json={"email": "dup@example.com", "password": "password123"})
    resp = client.post("/auth/register", json={"email": "dup@example.com", "password": "password123"})
    assert resp.status_code == 409


def test_register_rejects_short_password(client):
    resp = client.post("/auth/register", json={"email": "x@example.com", "password": "short"})
    assert resp.status_code == 400


def test_login_with_correct_password_returns_session(client):
    _create_user(client, email="login@example.com", password="password123")
    resp = client.post("/auth/login", json={"email": "login@example.com", "password": "password123"})
    assert resp.status_code == 200
    assert resp.json()["token"]


def test_login_with_wrong_password_rejected(client):
    _create_user(client, email="login2@example.com", password="password123")
    resp = client.post("/auth/login", json={"email": "login2@example.com", "password": "wrong"})
    assert resp.status_code == 401


def test_me_requires_auth(client):
    resp = client.get("/auth/me")
    assert resp.status_code == 401


# ---- TOTP 2FA ----


def test_totp_setup_then_verify_enables_2fa(client):
    _, token = _create_user(client, email="totp@example.com")
    headers = {"Authorization": f"Bearer {token}"}

    setup_resp = client.post("/auth/totp/setup", headers=headers)
    assert setup_resp.status_code == 200
    secret = setup_resp.json()["secret"]

    code = pyotp.TOTP(secret).now()
    verify_resp = client.post("/auth/totp/verify", json={"code": code}, headers=headers)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["totp_enabled"] is True

    me = client.get("/auth/me", headers=headers)
    assert me.json()["totp_enabled"] is True


def test_login_with_2fa_enabled_requires_totp_step(client):
    _, token = _create_user(client, email="totp2@example.com", password="password123")
    headers = {"Authorization": f"Bearer {token}"}
    secret = client.post("/auth/totp/setup", headers=headers).json()["secret"]
    client.post("/auth/totp/verify", json={"code": pyotp.TOTP(secret).now()}, headers=headers)

    login_resp = client.post("/auth/login", json={"email": "totp2@example.com", "password": "password123"})
    assert login_resp.status_code == 200
    body = login_resp.json()
    assert body.get("requires_totp") is True
    pending_token = body["pending_token"]

    final = client.post(
        "/auth/login/totp", json={"pending_token": pending_token, "code": pyotp.TOTP(secret).now()}
    )
    assert final.status_code == 200
    assert final.json()["token"]


def test_login_totp_rejects_wrong_code(client):
    _, token = _create_user(client, email="totp3@example.com", password="password123")
    headers = {"Authorization": f"Bearer {token}"}
    secret = client.post("/auth/totp/setup", headers=headers).json()["secret"]
    client.post("/auth/totp/verify", json={"code": pyotp.TOTP(secret).now()}, headers=headers)

    login_resp = client.post("/auth/login", json={"email": "totp3@example.com", "password": "password123"})
    pending_token = login_resp.json()["pending_token"]

    resp = client.post("/auth/login/totp", json={"pending_token": pending_token, "code": "000000"})
    assert resp.status_code == 401


def test_totp_disable_requires_password_and_code(client):
    _, token = _create_user(client, email="totp4@example.com", password="password123")
    headers = {"Authorization": f"Bearer {token}"}
    secret = client.post("/auth/totp/setup", headers=headers).json()["secret"]
    client.post("/auth/totp/verify", json={"code": pyotp.TOTP(secret).now()}, headers=headers)

    wrong_pw = client.post(
        "/auth/totp/disable", json={"password": "wrong", "code": pyotp.TOTP(secret).now()}, headers=headers
    )
    assert wrong_pw.status_code == 401

    ok = client.post(
        "/auth/totp/disable",
        json={"password": "password123", "code": pyotp.TOTP(secret).now()},
        headers=headers,
    )
    assert ok.status_code == 200
    assert ok.json()["totp_enabled"] is False


# ---- GitHub 계정 연결 (로그인과 무관, CI/CD 전용) ----


def test_github_login_requires_auth(client):
    resp = client.get("/auth/github/login")
    assert resp.status_code == 401


def test_github_login_without_client_id_returns_503(client, monkeypatch):
    from app.config import settings

    _, token = _create_user(client, email="gh1@example.com")
    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "")
    resp = client.get("/auth/github/login", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 503


def test_github_login_returns_authorization_url(client, monkeypatch):
    from app.config import settings

    _, token = _create_user(client, email="gh2@example.com")
    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "fake-client-id")
    resp = client.get("/auth/github/login", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    assert resp.json()["authorization_url"].startswith("https://github.com/login/oauth/authorize")


def test_github_callback_rejects_missing_or_expired_state(client):
    resp = client.get("/auth/github/callback", params={"code": "x", "state": "never-issued"})
    assert resp.status_code == 400


def test_github_callback_links_account_to_state_user(client):
    user_id, token = _create_user(client, email="gh3@example.com")
    from app.routers.auth import redis_client

    redis_client.set("oauth_state:test-state", json.dumps({"purpose": "identity", "user_id": user_id}), ex=60)

    with patch("httpx.AsyncClient", return_value=_mock_github_responses()):
        resp = client.get("/auth/github/callback", params={"code": "abc", "state": "test-state"})
    assert resp.status_code in (302, 307)
    assert "mypage" in resp.headers["location"]

    db = client.session_factory()
    link = db.query(GitHubAccountLink).filter_by(user_id=user_id).one()
    assert link.github_login == "octocat"
    assert link.revoked_at is None
    db.close()

    me = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.json()["github_link"]["github_login"] == "octocat"


def test_github_callback_rejects_reused_state(client):
    user_id, _ = _create_user(client, email="gh4@example.com")
    from app.routers.auth import redis_client

    redis_client.set("oauth_state:one-time", json.dumps({"purpose": "identity", "user_id": user_id}), ex=60)

    with patch("httpx.AsyncClient", return_value=_mock_github_responses()):
        client.get("/auth/github/callback", params={"code": "abc", "state": "one-time"})
    with patch("httpx.AsyncClient", return_value=_mock_github_responses()):
        resp = client.get("/auth/github/callback", params={"code": "abc", "state": "one-time"})
    assert resp.status_code == 400


def test_github_disconnect_revokes_active_link(client):
    user_id, token = _create_user(client, email="gh5@example.com")
    headers = {"Authorization": f"Bearer {token}"}
    from app.routers.auth import redis_client

    redis_client.set("oauth_state:disc-state", json.dumps({"purpose": "identity", "user_id": user_id}), ex=60)
    with patch("httpx.AsyncClient", return_value=_mock_github_responses()):
        client.get("/auth/github/callback", params={"code": "abc", "state": "disc-state"})

    resp = client.post("/auth/github/disconnect", headers=headers)
    assert resp.status_code == 200

    me = client.get("/auth/me", headers=headers)
    assert me.json()["github_link"] is None


def test_github_disconnect_without_link_returns_404(client):
    _, token = _create_user(client, email="gh6@example.com")
    resp = client.post("/auth/github/disconnect", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 404
