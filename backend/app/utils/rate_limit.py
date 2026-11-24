"""Redis 기반 고정 윈도우(fixed window) 레이트 리미터.

새 인프라를 추가하지 않고 이미 쓰고 있는 Redis를 재사용한다. 완벽하게 매끄러운 제한은 아니지만
(윈도우 경계에서 burst 가능), 버그 있는 CI 설정이나 악의적 반복 호출로부터 작은 서버를 보호하는
정도의 용도로는 구현 단순성이 더 중요하다.
"""

from fastapi import HTTPException

from app.utils.redis_client import redis_client


def check_rate_limit(key: str, limit: int, window_seconds: int) -> None:
    """key 기준으로 window_seconds 동안 limit회를 초과하면 429를 던진다."""
    redis_key = f"ratelimit:{key}"
    count = redis_client.incr(redis_key)
    if count == 1:
        redis_client.expire(redis_key, window_seconds)
    if count > limit:
        raise HTTPException(status_code=429, detail="요청이 너무 많습니다. 잠시 후 다시 시도하세요.")
