import time
import logging
import os
import json
import redis
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from tasks import store_analysis
from celery.result import AsyncResult

# Redis 연결 설정
redis_client = redis.Redis(host='localhost', port=6379, db=0, decode_responses=True)

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(name)s - %(message)s")
logger = logging.getLogger(__name__)

app = FastAPI(title="GitHub 대시보드 분석 API")

class GitHubRepo(BaseModel):
    github_url: str

# ✅ 1️⃣ 분석 작업을 실행하고 `task_id` 반환
@app.post("/store_analysis")
async def store_analysis_api(repo: GitHubRepo):
    """Celery 작업을 비동기 실행하고, 즉시 task_id를 반환"""
    logger.info("📥 분석 데이터 실행 요청: %s", repo.github_url)

    try:
        # ✅ Celery 비동기 작업 실행
        task = store_analysis.apply_async(args=[repo.github_url])

        # ✅ 즉시 task_id 반환 (타임아웃 문제 해결)
        return {
            "message": "📌 분석 작업이 시작되었습니다. 작업 ID를 확인하세요.",
            "task_id": task.id  # ✅ 클라이언트는 task_id를 기반으로 상태 조회
        }

    except Exception as e:
        logger.error("❌ 분석 데이터 저장 오류: %s", str(e))
        raise HTTPException(status_code=500, detail="Internal server error")

# ✅ 2️⃣ 작업 상태 조회 API
@app.get("/task_status/{task_id}")
async def task_status(task_id: str):
    """Celery 작업 상태 조회"""
    task = AsyncResult(task_id)

    return {
        "task_id": task.id,
        "status": task.status,  # ✅ 상태 (PENDING, STARTED, SUCCESS, FAILURE 등)
        "result": task.result if task.ready() else "작업 진행 중..."  # ✅ 결과 반환 (완료 시)
    }


# ✅ 2. 보안 분석 개요 (Redis에서 가져오기)
@app.post("/g_dashboard")
async def github_dashboard(repo: GitHubRepo):
    logger.info("📥 GitHub Repository 분석 요청: %s", repo.github_url)

    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        raise HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    return {
        "repository": result["repository"],
        "analysis_date": result["analysis_date"],
        "security_overview": result["security_overview"]
    }


# ✅ 3. 패키지 분석 API (Redis에서 SBOM 데이터 가져오기)
@app.post("/packages")
async def packages(repo: GitHubRepo):
    logger.info("📥 패키지 분석 요청: %s", repo.github_url)

    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        raise HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    return {
        "repository": result["repository"],
        "analysis_date": result["analysis_date"],
        "packages": result["packages"]
    }


# ✅ 4. 취약점 분석 API (Redis에서 취약점 데이터 가져오기)
@app.post("/vulnerabilities")
async def vulnerabilities(repo: GitHubRepo):
    logger.info("📥 취약점 분석 요청: %s", repo.github_url)

    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        raise HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    return {
        "repository": result["repository"],
        "analysis_date": result["analysis_date"],
        "vulnerabilities": result["top_vulnerabilities"]
    }


# ✅ 5. 업데이트 권고 API (Redis에서 업데이트 권장 패키지 가져오기)
@app.post("/updates")
async def updates(repo: GitHubRepo):
    logger.info("📥 업데이트 분석 요청: %s", repo.github_url)

    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        raise HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    return {
        "repository": result["repository"],
        "analysis_date": result["analysis_date"],
        "update_recommendations": result["update_recommendations"]
    }


# ✅ 6. Redis 캐시 초기화 API
@app.post("/reset_cache")
async def reset_cache(repo: GitHubRepo):
    """ 특정 저장소의 분석 데이터 캐싱 초기화 """
    logger.info("🗑 Redis 캐싱 초기화 요청: %s", repo.github_url)
    
    repository_name = repo.github_url.split('/')[-1]
    cache_key = f"dashboard:{repository_name}"

    if redis_client.exists(cache_key):
        redis_client.delete(cache_key)
        logger.info(f"🗑 Redis 캐싱 삭제 완료: {cache_key}")
        return {"message": f"Redis 캐싱 삭제 완료: {cache_key}"}
    else:
        logger.info(f"⚠️ Redis에 저장된 데이터 없음: {cache_key}")
        raise HTTPException(status_code=404, detail=f"Redis에 저장된 데이터 없음: {cache_key}")
