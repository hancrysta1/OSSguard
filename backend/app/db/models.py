from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime, Date, ForeignKey, Text, UniqueConstraint, Index, Boolean
from sqlalchemy.orm import relationship
from app.db.database import Base


class User(Base):
    """OSSGuard 자체 계정 — 로그인은 이메일+비밀번호(+TOTP)로 한다.
    GitHub는 로그인 수단이 아니라 CI/CD 연동을 위해 별도로 연결하는 대상이다
    (GitHubAccountLink 참고) — "신원 증명"과 "권한 위임"을 분리한다."""

    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    email = Column(String, unique=True, nullable=False, index=True)
    password_hash = Column(String, nullable=False)
    # TOTP는 2단계: setup()이 totp_secret을 "미확정" 상태로 채우고, verify()가 맞는 코드를
    # 확인해야 totp_enabled=True가 된다 — 확인 없이 바로 켜지면 QR을 잘못 스캔해도
    # 모른 채로 2FA가 걸려 로그인이 막힐 수 있다.
    totp_secret = Column(String, nullable=True)
    totp_enabled = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    repos = relationship("ConnectedRepo", back_populates="owner", cascade="all, delete-orphan")
    github_links = relationship("GitHubAccountLink", back_populates="user", cascade="all, delete-orphan")


class GitHubAccountLink(Base):
    """사용자가 CI/CD 연동을 위해 연결한 GitHub 계정. 로그인과 무관하다 —
    OSSGuard 계정으로 로그인한 상태에서만 연결/해제할 수 있다.
    revoked_at은 소프트 삭제(ConnectedRepo와 같은 패턴) — 연결 해제 후 다시 연결한 이력을
    남긴다. "활성 연결"은 user_id 기준으로 revoked_at IS NULL인 것 하나뿐이어야 하지만,
    이건 애플리케이션 코드에서 보장한다(새 연결 전에 기존 활성 연결을 먼저 해제).
    GitHub access token 자체는 저장하지 않는다 — /user 조회 1회에만 쓰고 버린다."""

    __tablename__ = "github_account_links"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    github_id = Column(Integer, nullable=False, index=True)
    github_login = Column(String, nullable=False)
    avatar_url = Column(String)
    connected_at = Column(DateTime, default=datetime.utcnow)
    revoked_at = Column(DateTime, nullable=True)

    user = relationship("User", back_populates="github_links")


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
    # 발급/재발급 시점 + CI_TOKEN_EXPIRE_DAYS. revoked_at과 별개 축이다 — revoked_at은
    # 사람이 명시적으로 끊은 것, expires_at은 시간이 지나 자동으로 만료되는 것.
    expires_at = Column(DateTime, nullable=True)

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
