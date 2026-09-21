import os
import re
import json
import redis
from datetime import datetime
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
)

# Redis 연결 설정
redis_client = redis.Redis(host='localhost', port=6380, db=0, decode_responses=True)

celery_app = Celery(
    'tasks',
    broker='amqp://myuser:mypassword@localhost:5672//',
    backend='redis://localhost:6380/0'
)

@celery_app.task
def store_analysis(github_url: str):
    """ SBOM 및 취약점 분석 후 Redis에 저장 """
    repo_path = clone_repo(github_url)
    output_folder = create_output_folder()
    sbom_file, sbom_data = generate_sbom(repo_path, output_folder)
    sca_file, sca_data = analyze_sca(sbom_file)

    top_vulns = get_top_vulnerabilities(sca_data)
    security_overview = summarize_security_analysis(sca_data, sbom_data, os.path.join(repo_path, "requirements.txt"))
    update_recs = get_update_recommendations(sca_data)

    result = {
        "repository": repo_path,
        "analysis_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "package_count": len(sbom_data.get("packages", [])),
        "security_overview": security_overview,
        "top_vulnerabilities": top_vulns,
        "packages": sbom_data.get("packages", []),
        "vulnerabilities": get_vulnerability_analysis(sca_data),
        "update_recommendations": update_recs
    }

    # Redis에 저장 (key: dashboard:{repository_name})
    repository_name = github_url.split('/')[-1]
    redis_client.set(f"dashboard:{repository_name}", json.dumps(result))
    
    return result

@celery_app.task
def packages_analysis(github_url: str):
    """ Redis에서 SBOM 데이터 가져와 패키지 목록 반환 """
    repository_name = github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        raise Exception("먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)

    # ✅ SBOM 전체 JSON을 get_sbom_packages()에 넘겨야 함!
    package_list = get_sbom_packages(result)  # 🎯 수정됨

    return {
        "repository": result["repository"],
        "analysis_date": result["analysis_date"],
        "packages": package_list,  # ✅ 패키지 목록 반환
        "missing_packages": get_missing_sbom_packages(result, os.path.join(result["repository"], "requirements.txt"))  # 🎯 수정됨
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
    """ Redis에서 업데이트 권장 패키지 데이터 가져오기 """
    repository_name = github_url.split('/')[-1]
    cached_data = redis_client.get(f"dashboard:{repository_name}")

    if not cached_data:
        raise Exception("먼저 /store_analysis API를 실행해야 합니다.")

    result = json.loads(cached_data)
    return {
        "repository": result["repository"],
        "analysis_date": result["analysis_date"],
        "update_recommendations": result["update_recommendations"]
    }
