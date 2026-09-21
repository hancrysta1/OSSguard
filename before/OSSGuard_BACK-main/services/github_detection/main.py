import time
import logging
import os
import json
import redis
from fastapi import FastAPI, HTTPException
from celery.result import AsyncResult
from pydantic import BaseModel
from tasks import store_analysis
import sys

# /app 경로를 강제 추가하여 Celery가 모듈을 찾도록 설정
sys.path.append(os.path.abspath(os.path.dirname(__file__)))

# ✅ 환경 변수에서 가져오거나 기본값 설정
REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
REDIS_PORT = int(os.getenv("REDIS_PORT", 6379))
REDIS_DB = int(os.getenv("REDIS_DB", 0))

# ✅ Redis 연결 설정
redis_client = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, db=REDIS_DB, decode_responses=True)

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

app = FastAPI(title="GitHub 대시보드 분석 API")

class GitHubRepo(BaseModel):
    github_url: str


from celery.result import AsyncResult
from fastapi import HTTPException

@app.post("/store_analysis")
async def store_analysis_api(repo: GitHubRepo):
    logger.info("📥 분석 데이터 Redis 저장 요청: %s", repo.github_url)
    
    try:
        # ✅ Celery 작업 실행 (apply_async 사용)
        task = store_analysis.apply_async(args=[repo.github_url])

        if not task.id:
            logger.error("🚨 Celery 작업이 생성되지 않음!")
            raise HTTPException(status_code=500, detail="Celery 작업이 생성되지 않았습니다.")

        # ✅ 작업 진행 확인 (완료될 때까지 대기)
        timeout = 200  # ⏳ 최대 200초 동안 대기
        elapsed = 0
        interval = 2  # 2초 간격으로 상태 확인

        while elapsed < timeout:
            result = AsyncResult(task.id)

            if result.ready():  # ✅ 작업 완료 확인
                output = result.get()  # ✅ Celery 작업 결과 가져오기
                
                # ✅ Redis에 저장 (key: dashboard:{repository_name})
                repository_name = repo.github_url.split('/')[-1]
                redis_client.set(f"dashboard:{repository_name}", json.dumps(output))

                return {
                    "message": "분석 완료!",
                    "task_id": task.id,
                    "execution_time": output.get("execution_time", 0),  # ⏱️ 소요 시간 포함
                    "result": output  # 분석 결과 포함
                }

            time.sleep(interval)
            elapsed += interval

        # ⏳ 시간 초과 시, 작업 ID만 반환 (클라이언트가 나중에 조회 가능)
        return {"message": "분석이 아직 진행 중입니다.", "task_id": task.id}

    except Exception as e:
        logger.error("❌ 분석 데이터 저장 오류: %s", str(e))
        raise HTTPException(status_code=500, detail=f"Internal server error: {str(e)}")


# ✅ 2. 보안 분석 개요 (JSON 반환)
@app.post("/g_dashboard")
async def github_dashboard(repo: GitHubRepo):
    logger.info("📥 GitHub Repository 분석 요청: %s", repo.github_url)

    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        raise HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    return {
        "repository": repo.github_url,
        "project_name": result["repository"],
        "analysis_date": result["analysis_date"],
        "security_overview": {
            "total_vulnerabilities": result["security_overview"]["total_vulnerabilities"],
            "missing_packages_count": result["security_overview"]["missing_packages_count"],
            "recommended_updates_count": result["security_overview"]["recommended_updates_count"],
            "affected_packages_count": result["security_overview"]["affected_packages_count"]
        }
    }

# ✅ 3. 패키지 분석 API (JSON 반환)
@app.post("/packages")
async def packages(repo: GitHubRepo):
    logger.info("📥 패키지 분석 요청: %s", repo.github_url)

    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        raise HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    packages = []
    for pkg in result["packages"]:
        package_info = {
            "name": pkg.get("name", "알 수 없음"),
            "version": pkg.get("versionInfo", "N/A"),
            "license": pkg.get("licenseConcluded", "NOASSERTION"),
            "download_link": "없음"
        }

        # ✅ 다운로드 링크 찾기
        if "externalRefs" in pkg and isinstance(pkg["externalRefs"], list):
            for ref in pkg["externalRefs"]:
                if ref.get("referenceType") == "purl":
                    package_info["download_link"] = ref.get("referenceLocator", "없음")
                    break
                elif ref.get("referenceType") == "cpe23Type" and package_info["download_link"] == "없음":
                    package_info["download_link"] = ref.get("referenceLocator", "없음")

        packages.append(package_info)

    return {"repository": repo.github_url, "packages": packages}

# ✅ 4. 취약점 분석 API (JSON 반환)
@app.post("/vulnerabilities")
async def vulnerabilities(repo: GitHubRepo):
    logger.info("📥 취약점 분석 요청: %s", repo.github_url)

    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        raise HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    vulnerabilities = []
    for vuln in result["top_vulnerabilities"]:
        vulnerabilities.append({
            "cve_id": vuln["cve_id"],
            "package": vuln["package"],
            "installed_version": vuln["fix_version"],
            "severity": vuln["severity"]
        })

    return {"repository": repo.github_url, "vulnerabilities": vulnerabilities}

# ✅ 5. 업데이트 권고 API (JSON 반환)
@app.post("/updates")
async def updates(repo: GitHubRepo):
    logger.info("📥 업데이트 분석 요청: %s", repo.github_url)

    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        raise HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    update_recommendations = []
    for package, details in result.get("update_recommendations", {}).items():
        update_recommendations.append({
            "package": package,
            "installed_version": details["installed_version"],
            "recommended_versions": details["recommended_versions"],
            "severities": details["severities"],
            "cve_list": details["cve_list"]
        })

    return {"repository": repo.github_url, "update_recommendations": update_recommendations}

# ✅ 6. Redis 캐시 초기화 (JSON 반환)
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
        return {"message": f"Redis에 저장된 데이터 없음: {cache_key}"}
