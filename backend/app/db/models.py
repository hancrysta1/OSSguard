from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime, Date, ForeignKey, Text, UniqueConstraint, Index
from sqlalchemy.orm import relationship
from app.db.database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    github_id = Column(Integer, unique=True, nullable=False, index=True)
    github_login = Column(String, nullable=False)
    avatar_url = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow)

    repos = relationship("ConnectedRepo", back_populates="owner", cascade="all, delete-orphan")


class ConnectedRepo(Base):
    __tablename__ = "connected_repos"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    # 사용자가 직접 입력한 "owner/repo" 라벨. GitHub API로 소유권을 검증하지 않는다 —
    # 실제 보안 경계는 CI 토큰(token_hash)이 전부 담당한다 (RFC 3절 "OAuth 스코프" 참고).
    full_name = Column(String, nullable=False)
    token_hash = Column(String, nullable=False, unique=True, index=True)
    token_prefix = Column(String, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    revoked_at = Column(DateTime, nullable=True)

    owner = relationship("User", back_populates="repos")
    snapshots = relationship("ScanSnapshot", back_populates="repo", cascade="all, delete-orphan")

    __table_args__ = (UniqueConstraint("user_id", "full_name", name="uq_user_repo"),)


class ScanSnapshot(Base):
    __tablename__ = "scan_snapshots"

    id = Column(Integer, primary_key=True)
    repo_id = Column(Integer, ForeignKey("connected_repos.id"), nullable=False, index=True)
    ran_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    scan_date = Column(Date, nullable=False, index=True)
    verdict = Column(String, nullable=False, index=True)  # PASS | REVIEW | BLOCK
    check_name = Column(String, nullable=False, default="license_policy")
    banned_count = Column(Integer, default=0)
    review_count = Column(Integer, default=0)
    raw_result = Column(Text, nullable=False)
    # CI 실행 추적 정보 (독립 모듈이 GitHub Actions 환경변수에서 자동으로 채워 보고한다).
    # CI가 아니거나 옛날 리포팅이면 전부 비어있을 수 있어 nullable.
    commit_sha = Column(String, nullable=True)
    branch = Column(String, nullable=True)
    ci_run_url = Column(String, nullable=True)
    tool_version = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    repo = relationship("ConnectedRepo", back_populates="snapshots")

    __table_args__ = (Index("ix_snapshot_repo_date", "repo_id", "scan_date"),)
