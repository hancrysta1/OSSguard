"""/auth/* — GitHub OAuth 콜백 플로우 회귀 테스트.

실제 GitHub API와 실제 Redis를 둘 다 부르지 않는다 — httpx.AsyncClient의 외부 호출(토큰 교환,
/user 조회)은 목(mock)으로, oauth_state 저장용 Redis는 간단한 인메모리 대체물로 바꿔서
"state 검증 -> 유저 upsert -> JWT 발급" 로직 자체만 검증한다. 다른 테스트들처럼 Syft/Trivy/
Redis 같은 외부 의존성 없이 돌아가야 하기 때문.
"""

from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db.database import Base, get_db
from app.db.models import User
from app.main import app
from app.utils.auth import create_access_token


class _FakeRedis:
    """oauth_state:{state} 저장/조회/삭제만 지원하는 인메모리 대체물."""

    def __init__(self):
        self._store: dict[str, str] = {}

    def set(self, key, value, ex=None):
        self._store[key] = value

    def get(self, key):
        return self._store.get(key)

    def delete(self, key):
        self._store.pop(key, None)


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
    monkeypatch.setattr("app.routers.auth.redis_client", _FakeRedis())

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


def _issue_state(client, state: str):
    from app.routers.auth import redis_client

    redis_client.set(f"oauth_state:{state}", "1", ex=60)


def test_callback_rejects_missing_or_expired_state(client):
    resp = client.get("/auth/github/callback", params={"code": "x", "state": "never-issued"})
    assert resp.status_code == 400


def test_callback_creates_user_and_redirects_with_jwt(client):
    _issue_state(client, "test-state-123")

    with patch("httpx.AsyncClient", return_value=_mock_github_responses()):
        resp = client.get("/auth/github/callback", params={"code": "abc", "state": "test-state-123"})

    assert resp.status_code in (302, 307)
    assert "token=" in resp.headers["location"]

    db = client.session_factory()
    user = db.query(User).filter_by(github_id=12345).one()
    assert user.github_login == "octocat"
    db.close()


def test_callback_rejects_reused_state(client):
    _issue_state(client, "one-time-state")
    with patch("httpx.AsyncClient", return_value=_mock_github_responses()):
        client.get("/auth/github/callback", params={"code": "abc", "state": "one-time-state"})

    with patch("httpx.AsyncClient", return_value=_mock_github_responses()):
        resp = client.get("/auth/github/callback", params={"code": "abc", "state": "one-time-state"})
    assert resp.status_code == 400


def test_callback_upserts_existing_user_by_github_id(client):
    db = client.session_factory()
    db.add(User(github_id=999, github_login="old-name", avatar_url=""))
    db.commit()
    db.close()

    _issue_state(client, "test-state-456")

    with patch("httpx.AsyncClient", return_value=_mock_github_responses(github_id=999, login="new-name")):
        client.get("/auth/github/callback", params={"code": "abc", "state": "test-state-456"})

    db = client.session_factory()
    users = db.query(User).filter_by(github_id=999).all()
    assert len(users) == 1  # 새로 안 만들고 upsert
    assert users[0].github_login == "new-name"
    db.close()


def test_me_returns_current_user(client):
    db = client.session_factory()
    user = User(github_id=1, github_login="demo", avatar_url="")
    db.add(user)
    db.commit()
    token = create_access_token(user.id)
    db.close()

    resp = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    assert resp.json()["github_login"] == "demo"


def test_me_requires_auth(client):
    resp = client.get("/auth/me")
    assert resp.status_code == 401


def test_login_without_client_id_returns_503(client, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "")
    resp = client.get("/auth/github/login")
    assert resp.status_code == 503


def test_login_with_client_id_redirects_to_github(client, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "fake-client-id")
    resp = client.get("/auth/github/login")
    assert resp.status_code in (302, 307)
    assert resp.headers["location"].startswith("https://github.com/login/oauth/authorize")
