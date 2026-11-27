"""타이포스쿼팅 탐지 — 독립 패키지(typosquat-guard/)로 분리됐다.

알고리즘 자체는 패키지 안에만 있고, 이 모듈은 운영 서비스 코드(설치 전 사전 검사,
Celery 분석 파이프라인)가 기존 import 경로를 그대로 쓸 수 있도록 재노출(re-export)만 한다.
패키지를 고치면 운영 서비스와 CI 게이트(typosquat-guard CLI)가 동시에, 같은 코드로 바뀐다.
"""

from ossguard_typosquat_guard import detect_typosquatting, run_typosquatting_check

__all__ = ["detect_typosquatting", "run_typosquatting_check"]
