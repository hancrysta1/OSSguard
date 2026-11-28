# 빌드 컨텍스트가 레포 루트여야 한다(docker-compose.yml 참고) — backend/pyproject.toml이
# 같은 레포의 독립 패키지 typosquat-guard/를 `../typosquat-guard` 상대경로로 의존하는데,
# 빌드 컨텍스트가 backend/ 안으로 좁혀져 있으면 그 경로가 아예 안 보인다(실제로
# `docker compose build`를 처음 돌려보고서야 발견한 버그, 2026-11-29 — typosquat-guard를
# 독립 패키지로 뗀 뒤로 아무도 이 Dockerfile을 실제로 빌드해본 적이 없었다는 뜻).
FROM python:3.12-slim

WORKDIR /app

# Install system dependencies + Node.js (npm 패키지 설치용)
RUN apt-get update && apt-get install -y --no-install-recommends \
    git curl wget nodejs npm && \
    rm -rf /var/lib/apt/lists/*

# Install Syft (SBOM generator)
RUN curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin

# Install Trivy (vulnerability scanner)
RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin

# backend/pyproject.toml의 [tool.uv.sources] 경로 의존은 uv 전용 문법이라 plain pip는
# 못 읽는다 — 그래서 typosquat-guard를 먼저 그 자체로 설치해 "ossguard-typosquat-guard"
# 요구사항을 미리 충족시켜둔다(버전 제약이 없어서 pip가 이미 설치된 걸 그대로 받아들임).
COPY typosquat-guard /opt/ossguard-typosquat-guard
RUN pip install --no-cache-dir /opt/ossguard-typosquat-guard

# Install Python dependencies
COPY backend/pyproject.toml .
RUN pip install --no-cache-dir .

# Copy application code
COPY backend/ .

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
