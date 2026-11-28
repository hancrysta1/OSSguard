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
    # picker/auto-connect/login(github_repos.py)이 쓴 state를 콜백(auth.py,
    # /auth/github/callback으로 통일됨)이 읽으므로, 두 모듈이 같은 FakeRedis
    # 인스턴스를 봐야 한다 — 따로 만들면 한쪽에 쓴 state를 다른 쪽이 못 읽는다.
    shared_redis = FakeRedis()
    monkeypatch.setattr("app.routers.github_repos.redis_client", shared_redis)
    monkeypatch.setattr("app.routers.auth.redis_client", shared_redis)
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
    # workflow 스코프 없이는 .github/workflows/ 아래 파일 커밋이 404로 실패한다
    # (실제로 겪은 버그, TROUBLESHOOTING.md 2026-11-28) — public_repo만으론 안 됨.
    assert "scope=public_repo%20workflow" in resp.json()["authorization_url"]


def test_callback_rejects_missing_state(monkeypatch):
    # picker/login과 auto-connect/login이 콜백 경로를 신원 연결과 공유한다
    # (/auth/github/callback) — GitHub OAuth App의 Authorization callback URL은
    # redirect_uri가 정확히 일치해야 승인되므로, 사용자가 등록할 콜백 URL이 여러 개로
    # 늘어나지 않게 통일했다.
    monkeypatch.setattr("app.routers.auth.redis_client", FakeRedis())
    with TestClient(app) as c:
        resp = c.get("/auth/github/callback", params={"code": "x", "state": "no-such-state"})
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
    assert "scope=public_repo%20workflow" in resp.json()["authorization_url"]


def test_picker_and_auto_connect_login_share_the_same_redirect_uri(client, monkeypatch):
    # GitHub OAuth App의 Authorization callback URL은 정확히 일치해야 승인된다 —
    # 두 흐름이 다른 redirect_uri를 보내면 사용자가 콜백 URL을 2개 등록해야 하고,
    # 등록 안 한 쪽은 바로 redirect_uri_mismatch로 막힌다. 그래서 반드시 같아야 한다.
    _link_github(client)
    monkeypatch.setattr(gh, "get_repo_visibility", lambda full_name: True)

    picker_url = client.get("/github-repos/picker/login", headers=client.auth_headers).json()["authorization_url"]
    connect_url = client.post(
        "/github-repos/auto-connect/login", json={"full_name": "someone/public-repo"}, headers=client.auth_headers
    ).json()["authorization_url"]

    def redirect_uri_of(url: str) -> str:
        return url.split("redirect_uri=")[1].split("&")[0]

    assert redirect_uri_of(picker_url) == redirect_uri_of(connect_url)
    assert redirect_uri_of(picker_url).endswith("/auth/github/callback")


def test_identity_link_uses_the_same_redirect_uri_too(client, monkeypatch):
    # 신원 연결(/auth/github/login)까지 포함해 셋 다 같은 콜백 URL을 써야
    # GitHub OAuth App에 하나만 등록해도 전부 동작한다.
    from app.config import settings

    _link_github(client)
    monkeypatch.setattr(settings, "GITHUB_CLIENT_ID", "fake-client-id")
    identity_url = client.get("/auth/github/login", headers=client.auth_headers).json()["authorization_url"]
    picker_url = client.get("/github-repos/picker/login", headers=client.auth_headers).json()["authorization_url"]

    def redirect_uri_of(url: str) -> str:
        return url.split("redirect_uri=")[1].split("&")[0]

    assert redirect_uri_of(identity_url) == redirect_uri_of(picker_url)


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
