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
    # 레포 CI 설정 안내문/자동 연동 워크플로가 ingest 엔드포인트를 가리킬 때 쓰는, 이
    # 백엔드 자신의 외부에서 접근 가능한 주소. 로컬 개발에서는 CI(GitHub Actions 러너)가
    # localhost에 못 닿으니 실제 값이 필요 없지만, 운영 배포 시엔 반드시 실제 공개
    # 주소로 설정해야 한다.
    PUBLIC_API_URL: str = "http://localhost:8000"

    # AI - Ollama
    OLLAMA_HOST: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3"
    # Ollama가 응답 없이 멈추면 호출이 무한정 블로킹되던 문제(TROUBLESHOOTING.md
    # 2026-11-27) — 상한을 둬서, 안 끝나면 각 호출부의 기존 except로 템플릿/휴리스틱
    # 폴백이 타도록 한다. num_predict가 가장 큰 호출(vulnerability_prioritizer, 2048
    # 토큰)도 느린 CPU 추론에서 끝낼 수 있게 여유를 둔 값.
    OLLAMA_TIMEOUT_SECONDS: float = 60.0

    # AI - CodeBERT
    CODEBERT_MODEL: str = "microsoft/codebert-base"
    CODEBERT_CONFIDENCE_THRESHOLD: float = 0.7
    # 파인튜닝된 악성/정상 분류기 체크포인트 경로(train_classifier.py가 여기 저장한다).
    # git에는 안 올라가는 바이너리라(.gitignore), 이 경로가 없으면 _load_model()이
    # "학습 안 된 분류기"로 간주해 combined_score에 안 넣는다(TROUBLESHOOTING.md
    # 2026-11-28) — 누구나 저장소를 받은 직후엔 이 디렉터리가 없는 게 기본 상태다.
    CODEBERT_FINETUNED_PATH: str = str(
        Path(__file__).resolve().parent / "services" / "ai" / "models" / "malicious-code-classifier"
    )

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
