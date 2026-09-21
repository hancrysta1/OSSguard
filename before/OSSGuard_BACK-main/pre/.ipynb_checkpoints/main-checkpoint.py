import time
import logging
import os
import json
import redis
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from tasks import store_analysis

# Redis 연결 설정
redis_client = redis.Redis(host='localhost', port=6380, db=0, decode_responses=True)

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(name)s - %(message)s")
logger = logging.getLogger(__name__)

app = FastAPI(title="GitHub 대시보드 분석 API")

class GitHubRepo(BaseModel):
    github_url: str

# ✅ 1. 분석 데이터를 Redis에 저장하는 API (이걸 먼저 호출해야 함)
@app.post("/store_analysis")
async def store_analysis_api(repo: GitHubRepo):
    logger.info("📥 분석 데이터 Redis 저장 요청: %s", repo.github_url)
    
    try:
        task = store_analysis.delay(repo.github_url)
        while not task.ready():
            time.sleep(1)
        result = task.get()
        
        # Redis에 저장 (key: dashboard:{repository_name})
        repository_name = repo.github_url.split('/')[-1]
        redis_client.set(f"dashboard:{repository_name}", json.dumps(result))

    except Exception as e:
        logger.error("❌ 분석 데이터 저장 오류: %s", str(e))
        raise HTTPException(status_code=500, detail="Internal server error")

    return f"📌 분석 데이터 저장 완료: {result['repository']} (분석 날짜: {result['analysis_date']})"


# ✅ 2. 보안 분석 개요 (Redis에서 가져오기)
@app.post("/g_dashboard")
async def github_dashboard(repo: GitHubRepo):
    logger.info("📥 GitHub Repository 분석 요청: %s", repo.github_url)

    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        return HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    report = f"""
📌 **GitHub 저장소 정보**
  - 저장소 URL: {repo.github_url}
  - 프로젝트명: {result['repository']}
  - 분석 날짜: {result['analysis_date']}

✅ **SBOM 생성 완료!**
✅ **SCA 취약점 분석 완료!**

📊 **보안 분석 개요**
  - 총 발견된 취약점 개수: {result['security_overview']['total_vulnerabilities']}
  - SBOM 누락된 패키지 개수: {result['security_overview']['missing_packages_count']}
  - 업데이트 권장 패키지 개수: {result['security_overview']['recommended_updates_count']}
  - 취약점이 있는 패키지 개수: {result['security_overview']['affected_packages_count']}
"""
    return report


# ✅ 3. 패키지 분석 API (Redis에서 SBOM 데이터 가져오기)
@app.post("/packages")
async def packages(repo: GitHubRepo):
    logger.info("📥 패키지 분석 요청: %s", repo.github_url)

    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        return HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    report = "\n📦 **SBOM에서 확인된 패키지 목록**\n"
    for pkg in result["packages"]:
        # ✅ 올바른 키 사용: versionInfo 가져오기
        package_name = pkg.get("name", "알 수 없음")
        package_version = pkg.get("versionInfo", "N/A")  # 🔥 versionInfo가 올바른 필드
        package_license = pkg.get("licenseConcluded", "NOASSERTION")

        # ✅ 다운로드 링크 찾기 (purl 또는 cpe23Type)
        package_download_link = "없음"
        if "externalRefs" in pkg and isinstance(pkg["externalRefs"], list):
            for ref in pkg["externalRefs"]:
                if ref.get("referenceType") == "purl":  # purl이 있으면 사용
                    package_download_link = ref.get("referenceLocator", "없음")
                    break
                elif ref.get("referenceType") == "cpe23Type" and package_download_link == "없음":
                    package_download_link = ref.get("referenceLocator", "없음")  # 없으면 cpe23Type 사용

        # ✅ 보고서 작성
        report += f"""  - **패키지명:** {package_name},  
    버전: {package_version},  
    라이선스: {package_license}  
    🔗 다운로드 링크: {package_download_link}\n"""

    return report



# ✅ 4. 취약점 분석 API (Redis에서 취약점 데이터 가져오기)
@app.post("/vulnerabilities")
async def vulnerabilities(repo: GitHubRepo):
    logger.info("📥 취약점 분석 요청: %s", repo.github_url)

    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        return HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    report = "\n🔍 **취약점 목록**\n"
    for vuln in result["top_vulnerabilities"]:
        report += f"""  - **CVE ID:** {vuln['cve_id']}
    📦 **패키지:** {vuln['package']}
    🔢 **현재 설치 버전:** {vuln['fix_version']}
    ⚠️ **심각도:** {vuln['severity']}
-------------------------------------------\n"""

    return report


# ✅ 5. 업데이트 권고 API (Redis에서 업데이트 권장 패키지 가져오기)
@app.post("/updates")
async def updates(repo: GitHubRepo):
    logger.info("📥 업데이트 분석 요청: %s", repo.github_url)

    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        return HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    report = "\n🚀 **업데이트 필요 패키지 목록**\n"
    for package, details in result.get("update_recommendations", {}).items():
        report += f"""  - **패키지명:** {package}
    🔢 **현재 버전:** {details['installed_version']}
    🔄 **업데이트 권장 버전:** {', '.join(details['recommended_versions'])}
    ⚠️ **취약점 심각도:** {', '.join(details['severities'])}
    🔗 **CVE 목록:** {', '.join(details['cve_list'])}
-------------------------------------------\n"""

    return report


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
