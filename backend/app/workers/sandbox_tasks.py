"""RFC-0002 §8 계층적 에스컬레이션 — 정적 분석(malware.py)이 의심 신호를 준 패키지만
샌드박스로 올린다. 별도 Celery 큐(`sandbox`)로 소비해 메인 분석 큐와 분리한다(RFC-0002 §9).
"""

import hashlib
import json
import time

from app.workers.celery_app import celery_app
from app.utils.logging import get_logger

log = get_logger(__name__)


def _sandbox_cache_key(package_manager: str, package_name: str, package_version: str | None) -> str:
    identity = f"{package_manager}:{package_name}:{package_version or 'unversioned'}"
    digest = hashlib.sha256(identity.encode()).hexdigest()
    # 정적 분석 캐시(pkg_analysis:*, 24시간 TTL)와 구분되는 별도 네임스페이스(RFC-0002 §7).
    return f"sandbox_analysis:{digest}"


def _get_redis():
    from app.workers.tasks import _get_redis as _shared_get_redis

    return _shared_get_redis()


def _resolve_latest_version(package_manager: str, package_name: str) -> str:
    """package_version이 안 주어졌을 때만 쓴다 — runner.py는 항상 구체적인 버전을 요구한다
    (등록소 API가 특정 버전의 아카이브 URL을 돌려주려면 버전이 필요함)."""
    import httpx

    if package_manager == "pypi":
        meta = httpx.get(f"https://pypi.org/pypi/{package_name}/json", timeout=15).json()
        return meta["info"]["version"]
    if package_manager == "npm":
        meta = httpx.get(f"https://registry.npmjs.org/{package_name}/latest", timeout=15).json()
        return meta["version"]
    raise ValueError(f"지원하지 않는 package_manager: {package_manager}")


@celery_app.task(bind=True)
def sandbox_analysis_task(self, package_manager: str, package_name: str, package_version: str | None = None):
    from app.services.sandbox.behavior_rules import evaluate_behavior
    from app.services.sandbox.runner import run_in_sandbox

    r = _get_redis()
    cache_key = _sandbox_cache_key(package_manager, package_name, package_version)

    cached = r.get(cache_key)
    if cached:
        log.info("sandbox_analysis_cache_hit", package=package_name, version=package_version)
        return json.loads(cached)

    start = time.time()
    resolved_version = package_version or _resolve_latest_version(package_manager, package_name)
    observation = run_in_sandbox(package_manager, package_name, resolved_version)
    verdict = evaluate_behavior(observation)
    elapsed = round(time.time() - start, 2)

    result = {
        "package": package_name,
        "package_manager": package_manager,
        "package_version": resolved_version,
        "elapsed_time": elapsed,
        **verdict,
    }
    # TTL 없음(영구 캐시) — 이 버전의 패키지가 설치 시점에 하는 행동은 퍼블리시 후 불변이라
    # 정적 분석 캐시(취약점 DB 갱신 대비 24시간 TTL)와 달리 안전하다(RFC-0002 §7).
    r.set(cache_key, json.dumps(result))
    log.info(
        "sandbox_analysis_complete",
        package=package_name,
        version=resolved_version,
        verdict=verdict["verdict"],
        elapsed=elapsed,
    )
    return result
