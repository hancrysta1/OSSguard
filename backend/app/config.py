from pydantic_settings import BaseSettings
from pathlib import Path


class Settings(BaseSettings):
    # Redis (cache + message broker + pub/sub 통합)
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_DB: int = 0

    # Tool paths
    SYFT_PATH: str = "syft"
    TRIVY_PATH: str = "trivy"
    YARA_RULES_DIR: str = str(Path(__file__).resolve().parent.parent / "yara_rules")

    # 오픈소스 반입 정책 (라이선스 allow/review/block 목록)
    LICENSE_POLICY_PATH: str = str(Path(__file__).resolve().parent.parent / "license_policy.yaml")

    # 계정/CI 리포팅용 영구 저장소 (SQLite — 3절 "DB 선택" 참고)
    DATABASE_PATH: str = str(Path(__file__).resolve().parent.parent / "data" / "ossguard.db")

    # 유저 로그인 세션 (JWT 베어러)
    JWT_SECRET: str = "dev-secret-change-me"
    JWT_EXPIRE_MINUTES: int = 60 * 24 * 7

    # CI 토큰(ConnectedRepo) 만료 — 발급/재발급 시점부터 이 기간이 지나면 /ingest/snapshot이
    # 거부한다. 탈취된 토큰이 영원히 유효하지 않도록 하는 것. 90일은 흔한 API 키 로테이션
    # 주기(분기 단위 보안 점검과 맞물림)를 따른 것 — 토큰 재발급은 언제든 가능하니 CI가
    # 멈추기 전에 알아서 갱신하면 된다.
    CI_TOKEN_EXPIRE_DAYS: int = 90

    # GitHub OAuth (identity-only, scope 없음 — license_checker.py의 반입 정책과는 무관)
    GITHUB_CLIENT_ID: str = ""
    GITHUB_CLIENT_SECRET: str = ""
    GITHUB_REDIRECT_URI: str = "http://localhost:8000/auth/github/callback"
    FRONTEND_URL: str = "http://localhost:5173"

    # AI - Ollama
    OLLAMA_HOST: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3"

    # AI - CodeBERT
    CODEBERT_MODEL: str = "microsoft/codebert-base"
    CODEBERT_CONFIDENCE_THRESHOLD: float = 0.7

    # Logging
    LOG_LEVEL: str = "INFO"

    @property
    def redis_url(self) -> str:
        return f"redis://{self.REDIS_HOST}:{self.REDIS_PORT}/{self.REDIS_DB}"

    @property
    def celery_broker_url(self) -> str:
        return self.redis_url

    @property
    def celery_result_backend(self) -> str:
        return self.redis_url

    @property
    def database_url(self) -> str:
        return f"sqlite:///{self.DATABASE_PATH}"

    model_config = {"env_prefix": "OSSGUARD_"}


settings = Settings()
