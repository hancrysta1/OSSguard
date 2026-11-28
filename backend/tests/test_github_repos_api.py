"""/github-repos/* — 레포 피커/자동 연동 회귀 테스트.

GitHub access token은 저장하지 않는 설계라(github_repos.py 모듈 docstring 참고),
여기선 "저장 안 함"을 직접 검증할 수 없다 — 대신 상태(state) 검증, 사전 조건(신원
연결/공개 레포) 가드가 실제로 막는지를 검증한다.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db.database import Base, get_db
from app.db.models import GitHubAccountLink, User
from app.main import app
from app.services import github_repo_sync as gh
from app.utils.auth import create_access_token
from tests.conftest import FakeRedis


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr("app.routers.github_repos.redis_client", FakeRedis())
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
    user = User(email="repo-picker@example.com", password_hash="h")
    session.add(user)
    session.commit()
    token = create_access_token(user.id)
    user_id = user.id
    session.close()

    with TestClient(app) as c:
        c.auth_headers = {"Authorization": f"Bearer {token}"}  # type: ignore[attr-defined]
        c.session_factory = TestSession  # type: ignore[attr-defined]
        c.user_id = user_id  # type: ignore[attr-defined]
        yield c

    app.dependency_overrides.clear()


def _link_github(client):
    db = client.session_factory()
    db.add(GitHubAccountLink(user_id=client.user_id, github_id=1, github_login="demo"))
    db.commit()
    db.close()


def test_picker_login_requires_github_link(client):
    resp = client.get("/github-repos/picker/login", headers=client.auth_headers)
    assert resp.status_code == 409


def test_picker_login_returns_public_repo_scope_url(client):
    _link_github(client)
    resp = client.get("/github-repos/picker/login", headers=client.auth_headers)
    assert resp.status_code == 200
    assert "scope=public_repo" in resp.json()["authorization_url"]


def test_picker_callback_rejects_missing_state(monkeypatch):
    monkeypatch.setattr("app.routers.github_repos.redis_client", FakeRedis())
    with TestClient(app) as c:
        resp = c.get("/github-repos/picker/callback", params={"code": "x", "state": "no-such-state"})
    assert resp.status_code == 400


def test_auto_connect_login_rejects_private_repo(client, monkeypatch):
    _link_github(client)
    monkeypatch.setattr(gh, "get_repo_visibility", lambda full_name: False)
    resp = client.post(
        "/github-repos/auto-connect/login", json={"full_name": "someone/private-repo"}, headers=client.auth_headers
    )
    assert resp.status_code == 403


def test_auto_connect_login_allows_public_repo(client, monkeypatch):
    _link_github(client)
    monkeypatch.setattr(gh, "get_repo_visibility", lambda full_name: True)
    resp = client.post(
        "/github-repos/auto-connect/login", json={"full_name": "someone/public-repo"}, headers=client.auth_headers
    )
    assert resp.status_code == 200
    assert "scope=public_repo" in resp.json()["authorization_url"]


def test_build_workflow_yaml_includes_typosquat_guard_when_files_given():
    yaml_text = gh.build_workflow_yaml(["pom.xml"])
    assert "hancrysta1/OSSguard@main" in yaml_text
    assert "hancrysta1/OSSguard/typosquat-guard@main" in yaml_text
    assert "files: pom.xml" in yaml_text
    assert "/ingest/snapshot" in yaml_text
    assert "secrets.OSSGUARD_CI_TOKEN" in yaml_text


def test_build_workflow_yaml_skips_typosquat_guard_when_no_files_detected():
    # 의존성 파일을 하나도 못 찾았는데 아무거나 넘기면 typosquat-guard CLI가
    # FileNotFoundError로 바로 실패한다(실제 CI가 그 자리에서 깨짐) — 그래서 못 찾았을
    # 땐 그 스텝 자체를 아예 안 넣어야 한다.
    yaml_text = gh.build_workflow_yaml([])
    assert "hancrysta1/OSSguard@main" in yaml_text
    assert "typosquat-guard" not in yaml_text


def test_detect_dependency_files_only_returns_known_names(monkeypatch):
    class FakeResp:
        status_code = 200

        def json(self):
            return [{"name": "pom.xml"}, {"name": "README.md"}, {"name": "src"}]

    monkeypatch.setattr(gh.httpx, "get", lambda *a, **k: FakeResp())
    assert gh.detect_dependency_files("someone/spring-boot-app") == ["pom.xml"]
