FROM python:3.12-slim

# syft: SBOM 생성용. OSSGuard 백엔드나 Python 어디에도 종속되지 않는다는 이 패키지의
# 원래 설계를 그대로 유지한다 — 이 이미지만 받으면 어떤 CI(GitHub Actions/GitLab CI/
# Jenkins 전부 포함)에서도 syft 설치 단계 없이 바로 쓸 수 있다.
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin \
    && rm -rf /var/lib/apt/lists/*

COPY . /opt/ossguard-license-gate
RUN pip install --no-cache-dir /opt/ossguard-license-gate

COPY docker-entrypoint.sh /usr/local/bin/ossguard-scan
RUN chmod +x /usr/local/bin/ossguard-scan

WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/ossguard-scan"]
