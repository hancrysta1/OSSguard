FROM python:3.12-slim

# 순수 Python 패키지라 license-gate(syft 포함)와 달리 외부 바이너리가 필요 없다 —
# 이 이미지는 pip install 단계를 미리 해둔 것뿐이지만, Python/pip이 없는 CI(Jenkins의
# 기본 에이전트, Node/Java 전용 러너 등)에서도 설치 단계 없이 그대로 쓸 수 있게 해준다.
COPY . /opt/ossguard-typosquat-guard
RUN pip install --no-cache-dir /opt/ossguard-typosquat-guard

COPY docker-entrypoint.sh /usr/local/bin/ossguard-scan
RUN chmod +x /usr/local/bin/ossguard-scan

WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/ossguard-scan"]
