import time
import logging
import os
import json
import redis
from fastapi import FastAPI, HTTPException, APIRouter
from pydantic import BaseModel
from tasks import store_analysis
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

app = FastAPI(title="GitHub 대시보드 분석 API")
origins = [
    "*"
]

# CORS 미들웨어 추가
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

print("✅ CORS Middleware Applied:", app.user_middleware)

# Redis 연결 설정
redis_client = redis.Redis(host='localhost', port=6379, db=0, decode_responses=True)

#logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(name)s - %(message)s")
logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)


router = APIRouter(prefix="/github")

class GitHubRepo(BaseModel):
    github_url: str

@router.post("/store_analysis")
async def store_analysis_api(repo: GitHubRepo):
    logger.info("📥 분석 데이터 Redis 저장 요청: %s", repo.github_url)

    try:
        task = store_analysis.delay(repo.github_url)
        while not task.ready():
            time.sleep(1)
        result = task.get()

    except Exception as e:
        logger.error("❌ 분석 데이터 저장 오류: %s", str(e))
        raise HTTPException(status_code=500, detail="Internal server error")

    return f"📌 분석 데이터 저장 완료: {result['repository']} (분석 날짜: {result['analysis_date']})"

@router.post("/malicious_code")
async def malicious_code_analysis(repo: GitHubRepo):
    """ 악성 코드 탐지 결과 조회 API """
    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        raise HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    try:
        result = json.loads(cached_data)
        logger.info("📌 Redis에서 가져온 데이터 키: %s", list(result.keys()))
    except json.JSONDecodeError as e:
        logger.error("❌ Redis에서 가져온 JSON 파싱 실패: %s", str(e))
        raise HTTPException(status_code=500, detail="Redis 데이터 파싱 오류 발생")

    # ✅ 데이터 타입 검증
    malicious_code_result = result.get("malicious_code_analysis", [])
    yara_result = result.get("yara_analysis", [])

    if not isinstance(malicious_code_result, list):
        logger.error("❌ `malicious_code_analysis`의 데이터 타입이 잘못됨. 기본값으로 대체")
        malicious_code_result = []

    if not isinstance(yara_result, list):
        logger.error("❌ `yara_analysis`의 데이터 타입이 잘못됨. 기본값으로 대체")
        yara_result = []

    # ✅ 데이터 가공 (KeyError 방지 + 데이터 형식 확인)
    formatted_malicious_results = []
    for entry in malicious_code_result:
        if not isinstance(entry, dict):  # 🔹 entry가 딕셔너리인지 확인
            logger.error(f"❌ 잘못된 데이터 형식: {entry} (type: {type(entry)})")
            continue

        file_name = entry.get("file", "Unknown")  # 🔹 KeyError 방지
        result_data = entry.get("result", {})

        formatted_malicious_results.append({
            "file": file_name,
            "dangerous_functions": result_data.get("dangerous_functions", []),
            "obfuscation_detected": result_data.get("obfuscation_detected", False),
            "hardcoded_api_keys": result_data.get("hardcoded_api_keys", False),
        })

    formatted_yara_results = []
    for entry in yara_result:
        if not isinstance(entry, dict):  # 🔹 entry가 딕셔너리인지 확인
            logger.error(f"❌ 잘못된 데이터 형식: {entry} (type: {type(entry)})")
            continue

        file_name = entry.get("file", "Unknown")  # 🔹 KeyError 방지
        result_data = entry.get("result", {})

        formatted_yara_results.append({
            "file": file_name,
            "yara_matches": result_data.get("yara_matches", []),
        })

    logger.info("📊 악성 코드 분석 결과 반환: %s", formatted_malicious_results)
    logger.info("📊 YARA 분석 결과 반환: %s", formatted_yara_results)

    return {
        "repository": result["repository"],
        "analysis_date": result["analysis_date"],
        "malicious_code_analysis": formatted_malicious_results,
        "yara_analysis": formatted_yara_results
    }


@router.post("/malicious_code/text")
async def malicious_code_analysis(repo: GitHubRepo):
    """ 악성 코드 탐지 결과 조회 API (콘솔 스타일 출력) """
    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        raise HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    try:
        result = json.loads(cached_data)
        logger.info("📌 Redis에서 가져온 데이터 키: %s", list(result.keys()))
    except json.JSONDecodeError as e:
        logger.error("❌ Redis에서 가져온 JSON 파싱 실패: %s", str(e))
        raise HTTPException(status_code=500, detail="Redis 데이터 파싱 오류 발생")

    # ✅ 데이터 타입 검증
    malicious_code_result = result.get("malicious_code_analysis", [])
    yara_result = result.get("yara_analysis", [])

    if not isinstance(malicious_code_result, list):
        logger.error("❌ `malicious_code_analysis`의 데이터 타입이 잘못됨. 기본값으로 대체")
        malicious_code_result = []

    if not isinstance(yara_result, list):
        logger.error("❌ `yara_analysis`의 데이터 타입이 잘못됨. 기본값으로 대체")
        yara_result = []

    # ✅ 콘솔 스타일 문자열 생성
    output = []
    
    for entry in malicious_code_result:
        file_name = entry["file"]
        result_data = entry["result"]
        
        output.append(f"\n문자열 기반 악성 코드 의심 :")
        output.append(f"- 파일명 : {file_name}")

        # 위험 함수 목록
        dangerous_functions = result_data.get("dangerous_functions", [])
        if dangerous_functions:
            output.append(f"  - 위험 함수: {', '.join(dangerous_functions)}")

        # 특정 위험 함수의 코드 라인 출력
        dangerous_functions_lines = result_data.get("dangerous_functions_lines", {})
        for func, lines in dangerous_functions_lines.items():
            output.append(f"  - '{func}' 발견 라인들 :")
            for line in lines:
                output.append(f"    - Line {line['line']}: {line['code']}")

        # 난독화 감지
        if result_data.get("obfuscation_detected", False):
            output.append("  - 난독화 감지:")
            for obf in result_data.get("obfuscation_lines", []):
                output.append(f"    - Line {obf['line']} (keyword: {obf['keyword']}): {obf['code']}")

        # 하드코딩된 API 키 탐지
        if result_data.get("hardcoded_api_keys", False):
            output.append("  - 하드코딩된 API 키 발견:")
            for api_key in result_data.get("hardcoded_api_lines", []):
                output.append(f"    - Line {api_key['line']}: {api_key['code']}")

        # 상세 메시지 추가
        if "details" in result_data:
            output.append(f"  - 상세 메시지: {result_data['details']}")

    # ✅ YARA 분석 결과 추가
    for entry in yara_result:
        file_name = entry["file"]
        yara_matches = entry["result"].get("yara_matches", [])

        if yara_matches:
            output.append(f"\n🔍 YARA 분석 결과:")
            output.append(f"- 파일명 : {file_name}")
            output.append(f"  - 탐지된 YARA 규칙: {', '.join(yara_matches)}")

    logger.info("📊 악성 코드 분석 결과 반환:\n%s", "\n".join(output))

    return "\n".join(output)  # 🔥 JSON이 아닌 콘솔 스타일 문자열 반환




@router.post("/typosquatting")
async def typosquatting_analysis(repo: GitHubRepo):
    """ Typosquatting 탐지 결과 조회 API (이미지처럼 JSON 출력) """
    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        return HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    # ✅ `typosquatting_analysis`가 리스트인지 확인 후 처리
    typosquatting_results = result.get("typosquatting_analysis", [])

    # ✅ JSON 응답 포맷을 이미지처럼 구조화
    formatted_results = []
    for typo_entry in typosquatting_results:
        typo_pkg = typo_entry.get("typo_pkg")
        official_pkg = typo_entry.get("official_pkg")
        pkg_line = typo_entry.get("pkg_line")
        line_number = typo_entry.get("line", "Unknown")
        similarity = round(typo_entry.get("similarity", 0), 2)

        formatted_results.append({
            "file": result["repository"] + "/requirements.txt",
            "line": line_number,
            "pkg_line": pkg_line,
            "similarity": similarity,
            "typo_pkg": typo_pkg,
            "official_pkg": official_pkg
        })

    if not formatted_results:
        formatted_results = [{"message": "No typosquatting detected"}]

    return {
        "repository": result["repository"],
        "analysis_date": result["analysis_date"],
        "typosquatting_results": formatted_results
    }


@router.post("/dependency_confusion")
async def dependency_confusion_analysis(repo: GitHubRepo):
    """ Dependency Confusion 탐지 결과 조회 API (이미지처럼 JSON 출력) """
    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        return HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    # ✅ `dependency_confusion_analysis`가 리스트인지 확인 후 처리
    dependency_results = result.get("dependency_confusion_analysis", [])

    # ✅ JSON 응답 포맷을 이미지처럼 구조화
    formatted_results = []
    for entry in dependency_results:
        formatted_results.append({
            "file": result["repository"] + "/internal_deps.txt",  # 파일명 포함
            "line": entry.get("line", "Unknown"),
            "dependency": entry.get("dependency"),
            "distributor": entry.get("distributor"),
            "risk": entry.get("risk")
        })

    if not formatted_results:
        formatted_results = [{"message": "No dependency confusion detected"}]

    return {
        "repository": result["repository"],
        "analysis_date": result["analysis_date"],
        "dependency_confusion_results": formatted_results
    }



@router.post("/g_dashboard")
async def github_dashboard(repo: GitHubRepo):
    """ GitHub Repository 보안 분석 개요 조회 API (사진처럼 JSON 포맷 유지) """
    logger.info("📥 GitHub Repository 분석 요청: %s", repo.github_url)

    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        return HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    # ✅ KeyError 방지 및 기본값 설정
    security_overview = result.get("security_overview", {
        "total_vulnerabilities": 0,
        "severity_count": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0},
        "missing_packages_count": 0,
        "recommended_updates_count": 0,
        "affected_packages_count": 0
    })

    severity_count = security_overview.get("severity_count", {
        "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0
    })

    # ✅ JSON 응답을 사진처럼 구성
    formatted_response = {
        "repository": result.get("repository", "Unknown"),
        "repository_url": repo.github_url,
        "analysis_date": result.get("analysis_date", "Unknown"),
        "security_overview": {
            "title": "보안 분석 개요",
            "total_vulnerabilities": security_overview.get('total_vulnerabilities', 0),
            "missing_packages_count": security_overview.get('missing_packages_count', 0),
            "recommended_updates_count": security_overview.get('recommended_updates_count', 0),
            "affected_packages_count": security_overview.get('affected_packages_count', 0)
        },
        "severity_distribution": [
            {"level": "CRITICAL", "count": severity_count.get('CRITICAL', 0)},
            {"level": "HIGH", "count": severity_count.get('HIGH', 0)},
            {"level": "MEDIUM", "count": severity_count.get('MEDIUM', 0)},
            {"level": "LOW", "count": severity_count.get('LOW', 0)},
            {"level": "UNKNOWN", "count": severity_count.get('UNKNOWN', 0)}
        ],
        "top_vulnerabilities": result.get("top_vulnerabilities", [])
    }

    return formatted_response




# ✅ 3. 패키지 분석 API (Redis에서 SBOM 데이터 가져오기)
@router.post("/packages")
async def packages(repo: GitHubRepo):
    """ SBOM 패키지 목록 조회 API (JSON 응답) """
    logger.info("📥 패키지 분석 요청: %s", repo.github_url)

    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        return HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    # ✅ 패키지 목록을 리스트로 저장
    package_list = []
    for pkg in result.get("packages", []):
        package_name = pkg.get("name", "알 수 없음")
        package_version = pkg.get("versionInfo", "N/A")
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

        package_list.append({
            "package_name": package_name,
            "version": package_version,
            "license": package_license,
            "download_link": package_download_link
        })

    return {
        "repository": result.get("repository", "Unknown"),
        "analysis_date": result.get("analysis_date", "Unknown"),
        "package_count": len(package_list),
        "packages": package_list
    }




# ✅ 4. 취약점 분석 API (Redis에서 취약점 데이터 가져오기)
@router.post("/vulnerabilities")
async def vulnerabilities(repo: GitHubRepo):
    """ 취약점 분석 API (JSON 응답) """
    logger.info("📥 취약점 분석 요청: %s", repo.github_url)

    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        return HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    # ✅ 취약점 목록을 리스트로 저장
    vulnerabilities_list = []
    for vuln in result.get("top_vulnerabilities", []):
        vulnerabilities_list.append({
            "cve_id": vuln.get("cve_id", "N/A"),
            "package": vuln.get("package", "N/A"),
            "installed_version": vuln.get("fix_version", "N/A"),
            "severity": vuln.get("severity", "UNKNOWN")
        })

    return {
        "repository": result.get("repository", "Unknown"),
        "analysis_date": result.get("analysis_date", "Unknown"),
        "vulnerability_count": len(vulnerabilities_list),
        "vulnerabilities": vulnerabilities_list
    }


@router.post("/updates")
async def updates(repo: GitHubRepo):
    logger.info("📥 업데이트 분석 요청: %s", repo.github_url)

    repository_name = repo.github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        return HTTPException(status_code=400, detail="먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)
    updates_list = []

    update_recommendations = result.get("update_recommendations", {})

    if isinstance(update_recommendations, list):  # 🚨 리스트일 경우 변환
        for entry in update_recommendations:
            updates_list.append({
                "package_name": entry.get("package_name", "unknown_package"),
                "installed_version": entry.get("installed_version", "N/A"),
                "recommended_versions": entry.get("recommended_versions", []),
                "severities": entry.get("severities", []),
                "cve_list": entry.get("cve_list", [])
            })
    elif isinstance(update_recommendations, dict):  # ✅ 기존 방식 유지
        for package, details in update_recommendations.items():
            updates_list.append({
                "package_name": package,
                "installed_version": details.get("installed_version", "N/A"),
                "recommended_versions": details.get("recommended_versions", []),
                "severities": details.get("severities", []),
                "cve_list": details.get("cve_list", [])
            })

    return {
        "repository": result.get("repository", "Unknown"),
        "analysis_date": result.get("analysis_date", "Unknown"),
        "update_recommendations_count": len(updates_list),
        "updates": updates_list
    }


@router.post("/reset_cache")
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


app.include_router(router)
