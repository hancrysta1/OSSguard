"""여러 테스트 파일이 공유하는 테스트 전용 유틸리티.

이 백엔드 CI는 Syft/Trivy/YARA/Ollama/Redis 같은 외부 의존성 없이 돌아가야 한다
(.github/workflows/supply-chain.yml의 detection-quality 잡 참고). FakeRedis는 실제
Redis 없이도 oauth_state/rate-limit 로직을 그대로 검증할 수 있게 해주는 인메모리 대체물이다.
"""

from __future__ import annotations


class FakeRedis:
    """set/get/delete/incr/expire만 지원하는 인메모리 Redis 대체물."""

    def __init__(self):
        self._store: dict[str, str] = {}

    def set(self, key, value, ex=None):
        self._store[key] = value

    def get(self, key):
        return self._store.get(key)

    def delete(self, key):
        self._store.pop(key, None)

    def incr(self, key):
        self._store[key] = str(int(self._store.get(key, 0)) + 1)
        return int(self._store[key])

    def expire(self, key, seconds):
        pass  # 인메모리 대체물이라 TTL은 신경 쓰지 않는다 — 테스트는 한 번 실행으로 끝난다

    def exists(self, key):
        return key in self._store

    def publish(self, channel, message):
        pass  # pub/sub 구독자가 없는 테스트 환경이라 발행만 흉내내고 끝낸다
