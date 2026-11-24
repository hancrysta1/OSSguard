"""DB 모델 제약조건(unique, cascade delete) 회귀 테스트.

실제 SQLite 파일을 임시 경로에 만들어 검증한다 (운영과 같은 엔진 동작 확인용 — in-memory는
연결마다 별도 DB가 생겨 모델이 실제로 겪을 동작과 달라질 수 있다).
"""

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.exc import IntegrityError

from app.db.database import Base
from app.db.models import ConnectedRepo, ScanSnapshot, User
from datetime import date, datetime


@pytest.fixture
def db_session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    yield session
    session.close()


def test_user_repo_unique_constraint(db_session):
    user = User(github_id=1, github_login="alice")
    db_session.add(user)
    db_session.commit()

    db_session.add(ConnectedRepo(user_id=user.id, full_name="alice/repo", token_hash="h1", token_prefix="ossg_a"))
    db_session.commit()

    db_session.add(ConnectedRepo(user_id=user.id, full_name="alice/repo", token_hash="h2", token_prefix="ossg_b"))
    with pytest.raises(IntegrityError):
        db_session.commit()


def test_cascade_delete_removes_snapshots(db_session):
    user = User(github_id=2, github_login="bob")
    db_session.add(user)
    db_session.commit()

    repo = ConnectedRepo(user_id=user.id, full_name="bob/repo", token_hash="h3", token_prefix="ossg_c")
    db_session.add(repo)
    db_session.commit()

    db_session.add(
        ScanSnapshot(
            repo_id=repo.id,
            ran_at=datetime.utcnow(),
            scan_date=date.today(),
            verdict="PASS",
            raw_result="{}",
        )
    )
    db_session.commit()
    assert db_session.query(ScanSnapshot).filter_by(repo_id=repo.id).count() == 1

    db_session.delete(repo)
    db_session.commit()
    assert db_session.query(ScanSnapshot).filter_by(repo_id=repo.id).count() == 0


def test_insert_and_query_roundtrip(db_session):
    user = User(github_id=3, github_login="carol")
    db_session.add(user)
    db_session.commit()

    fetched = db_session.query(User).filter_by(github_id=3).one()
    assert fetched.github_login == "carol"
