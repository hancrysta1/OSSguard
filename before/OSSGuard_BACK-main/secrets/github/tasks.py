import os
import re
import json
import redis
import logging
from datetime import datetime
from celery_config import celery_app
from celery import Celery
from analysis import (
    clone_repo,
    create_output_folder,
    generate_sbom,
    analyze_sca,
    get_top_vulnerabilities,
    get_missing_sbom_packages,
    get_sbom_packages,
    get_vulnerability_analysis,
    get_update_recommendations,
    summarize_security_analysis,
    detect_malicious_code,
    detect_malicious_code_with_yara,
    detect_typosquatting,
    check_dependency_confusion,
    run_typosquatting_check
)

# 로그 설정
logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)
YARA_RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "yara_rules")


# Redis 연결 설정
redis_client = redis.Redis(host='localhost', port=6379, db=0, decode_responses=True)

@celery_app.task
def store_analysis(github_url: str):
    """ SBOM 및 취약점 분석 후 Redis에 저장 (빈 값도 저장되도록 보장) """
    
    try:
        repo_path = clone_repo(github_url)
        if not repo_path:
            logger.error("❌ GitHub 저장소 클론 실패")
            return {"error": "GitHub 저장소 클론 실패"}
        # ✅ `.git` 디렉토리 확인 (정상적인 Git 저장소인지 검증)
        if not os.path.exists(os.path.join(repo_path, ".git")):
            logger.error(f"❌ Git 저장소가 손상됨: {repo_path}")
            return {"error": "Git 저장소가 손상됨"}

        output_folder = create_output_folder()

        try:
            sbom_file, sbom_data = generate_sbom(repo_path, output_folder)
        except Exception as e:
            logger.error(f"❌ SBOM 생성 실패: {str(e)}")
            sbom_data = {"packages": []}  # ✅ 빈 리스트 대신 기본 구조 유지

        try:
            sca_file, sca_data = analyze_sca(sbom_file)
        except Exception as e:
            logger.error(f"❌ SCA 분석 실패: {str(e)}")
            sca_data = {"Results": []}  # ✅ 빈 리스트 대신 기본 구조 유지

        # ✅ `security_overview`가 항상 포함되도록 기본값 설정
        security_overview = summarize_security_analysis(sca_data, sbom_data, os.path.join(repo_path, "requirements.txt"))
        if not security_overview:
            security_overview = {
                "total_vulnerabilities": 0,
                "severity_count": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0},
                "missing_packages_count": 0,
                "recommended_updates_count": 0,
                "affected_packages_count": 0
            }

        # ✅ `update_recommendations`가 항상 포함되도록 기본값 설정
        update_recs = get_update_recommendations(sca_data)
        if not update_recs:
            update_recs = {}

        # ✅ Typosquatting 탐지
        requirements_path = os.path.join(repo_path, "requirements.txt")
        if not os.path.exists(requirements_path):
            typosquatting_results = [{"message": "No requirements.txt file found"}]
        else:
            typosquatting_results = run_typosquatting_check(requirements_path)
            if not typosquatting_results:
                typosquatting_results = [{"message": "No typosquatting detected"}]

        # ✅ Dependency Confusion 탐지
        internal_deps_file = os.path.join(repo_path, "internal_deps.txt")

        if not os.path.exists(internal_deps_file):
            dependency_confusion_results = [{"message": "No internal_deps.txt file found"}]
        else:
            dependency_confusion_results = check_dependency_confusion(internal_deps_file)
            if not dependency_confusion_results:
                dependency_confusion_results = [{"message": "No dependency confusion detected"}]


        # ✅ 악성 코드 탐지
        python_files = [f for f in os.listdir(repo_path) if f.endswith(".py")]
        malicious_results = []
        yara_results = []

        for file in python_files:
            file_path = os.path.join(repo_path, file)
            try:
                result = detect_malicious_code(file_path)
                malicious_results.append({"file": file, "result": result})
            except Exception as e:
                logger.error(f"❌ {file_path}에서 악성 코드 분석 실패: {str(e)}")
                malicious_results.append({"file": file, "error": str(e)})

            try:
                # ✅ `rules_dir`을 추가로 전달해야 정상 동작
                yara_result = detect_malicious_code_with_yara(file_path, YARA_RULES_DIR)
                yara_results.append({"file": file, "result": yara_result})
            except Exception as e:
                logger.error(f"❌ {file_path}에서 YARA 분석 실패: {str(e)}")
                yara_results.append({"file": file, "error": str(e)})

        # ✅ 값이 비어 있으면 기본 메시지를 추가
        if not malicious_results:
            malicious_results.append({"message": "No malicious files found"})

        if not yara_results:
            yara_results.append({"message": "No suspicious patterns detected"})

        result = {
            "repository": repo_path,
            "analysis_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "package_count": len(sbom_data.get("packages", [])) if isinstance(sbom_data, dict) else 0,
            "security_overview": security_overview if security_overview else {},  # 빈 딕셔너리 기본값 추가
            "top_vulnerabilities": get_top_vulnerabilities(sca_data) if isinstance(sca_data, dict) else [],
            "packages": sbom_data.get("packages", []) if isinstance(sbom_data, dict) else [],
            "vulnerabilities": get_vulnerability_analysis(sca_data) if isinstance(sca_data, dict) else [],
            "update_recommendations": update_recs if isinstance(update_recs, dict) else {},  # 기본값 추가
            "typosquatting_analysis": typosquatting_results if isinstance(typosquatting_results, list) else [],
            "dependency_confusion_analysis": dependency_confusion_results if isinstance(dependency_confusion_results, list) else [],
            "malicious_code_analysis": malicious_results if isinstance(malicious_results, list) else [{"message": "No malicious files found"}],
            "yara_analysis": yara_results if isinstance(yara_results, list) else [{"message": "No suspicious patterns detected"}]
        }


        logger.info("✅ store 전 결과 조회: %s", result)

        # ✅ Redis 저장 (예외 처리 추가)
        try:
            repository_name = github_url.split('/')[-1]
            redis_client.set(f"dashboard:{repository_name}", json.dumps(result))
            logger.info(f"✅ 분석 데이터 저장 완료: {repository_name}")
        except Exception as e:
            logger.error(f"❌ Redis 저장 실패: {str(e)}")
            return {"error": "Redis 저장 실패"}

        return result

    except Exception as e:
        logger.error(f"❌ store_analysis() 전체 실행 중 오류 발생: {str(e)}")
        return {"error": f"store_analysis() 실행 중 오류: {str(e)}"}


@celery_app.task
def packages_analysis(github_url: str):
    """ Redis에서 SBOM 데이터 가져와 패키지 목록 반환 """
    repository_name = github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        raise Exception("먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    # ✅ 수정: `get_sbom_packages()`는 `sbom_data["packages"]`를 받아야 함!
    package_list = get_sbom_packages(result["packages"])

    return {
        "repository": result["repository"],
        "analysis_date": result["analysis_date"],
        "packages": package_list,
        "missing_packages": get_missing_sbom_packages(result["packages"], os.path.join(result["repository"], "requirements.txt"))
    }

@celery_app.task
def vulnerabilities_analysis(github_url: str):
    """ Redis에서 취약점 데이터 가져오기 """
    repository_name = github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        raise Exception("먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)
    return {
        "repository": result["repository"],
        "analysis_date": result["analysis_date"],
        "vulnerabilities": result["vulnerabilities"]
    }

@celery_app.task
def updates_analysis(github_url: str):
    repository_name = github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        raise Exception("먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    # 🚨 리스트가 아니라 딕셔너리로 변환 (리스트일 경우 올바른 형식으로 정리)
    update_recommendations = result.get("update_recommendations", {})

    if isinstance(update_recommendations, list):
        new_update_recommendations = {}
        for entry in update_recommendations:
            package_name = entry.get("package_name", "unknown_package")
            new_update_recommendations[package_name] = {
                "installed_version": entry.get("installed_version", "N/A"),
                "recommended_versions": entry.get("recommended_versions", []),
                "severities": entry.get("severities", []),
                "cve_list": entry.get("cve_list", [])
            }
        update_recommendations = new_update_recommendations  # 🚀 리스트를 딕셔너리로 변환

    # ✅ 올바른 형식으로 Redis에 다시 저장
    result["update_recommendations"] = update_recommendations
    redis_client.set(f"dashboard:{repository_name}", json.dumps(result))

    return {
        "repository": result["repository"],
        "analysis_date": result["analysis_date"],
        "update_recommendations": update_recommendations
    }

