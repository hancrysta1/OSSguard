import os
import json
import redis
from datetime import datetime
from celery import Celery, chain, group, chord
from analysis import (
    clone_repo,
    generate_sbom,
    analyze_sca,
    get_top_vulnerabilities,
    summarize_security_analysis,
    get_update_recommendations,
)

# Redis 설정
redis_client = redis.Redis(host='localhost', port=6379, db=0, decode_responses=True)

celery_app = Celery(
    'tasks',
    broker='amqp://myuser:mypassword@localhost:5672//',
    backend='redis://localhost:6379/0'
)

# ✅ 1️⃣ 클론 작업
@celery_app.task(bind=True, ignore_result=True)
def clone_repo_task(self, github_url: str):
    """GitHub 저장소 클론"""
    try:
        return clone_repo(github_url)
    except Exception as e:
        self.retry(exc=e, countdown=5, max_retries=3)  # ✅ 자동 재시도 추가
        return None

# ✅ 2️⃣ SBOM 생성 (에러 방지 및 기본 값 반환)
@celery_app.task(bind=True)
def generate_sbom_task(self, repo_path: str):
    """SBOM 생성"""
    try:
        output_folder = os.path.join(os.getcwd(), "output")
        os.makedirs(output_folder, exist_ok=True)
        sbom_file, sbom_data = generate_sbom(repo_path, output_folder)

        return {
            "repo_path": repo_path,
            "sbom_file": sbom_file,
            "sbom_data": sbom_data
        }
    except Exception as e:
        self.retry(exc=e, countdown=5, max_retries=3)
        return {"repo_path": repo_path, "sbom_file": None, "sbom_data": {}}

# ✅ 3️⃣ SCA 분석
@celery_app.task(bind=True)
def analyze_sca_task(self, data):
    """SCA 취약점 분석"""
    try:
        repo_path = data.get("repo_path", "")
        sbom_file = data.get("sbom_file", "")
        sbom_data = data.get("sbom_data", {})

        if not sbom_file:
            raise ValueError("SBOM 파일이 존재하지 않습니다.")

        sca_file, sca_data = analyze_sca(sbom_file)
        return {
            "repo_path": repo_path,
            "sbom_data": sbom_data,
            "sca_data": sca_data
        }
    except Exception as e:
        self.retry(exc=e, countdown=5, max_retries=3)
        return {"repo_path": repo_path, "sbom_data": sbom_data, "sca_data": {}}

# ✅ 4️⃣ 보안 분석 (기본 값 추가)
@celery_app.task(bind=True)
def security_analysis_task(self, data):
    """취약점 분석 및 보안 개요 생성"""
    try:
        repo_path = data.get("repo_path", "")
        sbom_data = data.get("sbom_data", {})
        sca_data = data.get("sca_data", {})

        return {
            "repo_path": repo_path,
            "sbom_data": sbom_data,
            "security_data": {
                "top_vulnerabilities": get_top_vulnerabilities(sca_data),
                "security_overview": summarize_security_analysis(sca_data, sbom_data, os.path.join(repo_path, "requirements.txt")),
                "update_recommendations": get_update_recommendations(sca_data),
            }
        }
    except Exception as e:
        self.retry(exc=e, countdown=5, max_retries=3)
        return {"repo_path": repo_path, "sbom_data": sbom_data, "security_data": {}}

# ✅ 5️⃣ 최종 결과 저장
@celery_app.task
def store_final_result(data):
    """최종 분석 결과 Redis 저장"""
    repo_path = data["repo_path"]
    sbom_data = data["sbom_data"]
    security_data = data["security_data"]

    result = {
        "repository": repo_path,
        "analysis_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "package_count": len(sbom_data.get("packages", [])),
        "security_overview": security_data.get("security_overview", {}),
        "top_vulnerabilities": security_data.get("top_vulnerabilities", []),
        "update_recommendations": security_data.get("update_recommendations", {})
    }
    redis_client.set(f"dashboard:{repo_path.split('/')[-1]}", json.dumps(result))
    return result

# ✅ 6️⃣ Celery 병렬 최적화 (chord() 수정)
@celery_app.task
def store_analysis(github_url: str):
    """Celery 병렬 최적화 실행"""
    analysis_chain = chain(
        clone_repo_task.s(github_url),  # 1️⃣ 클론 실행
        chord(                           # 2️⃣ SBOM 생성 & SCA 분석 병렬 실행
            group(
                generate_sbom_task.s(),
                analyze_sca_task.s()
            ),
            security_analysis_task.s()   # ✅ 병렬 실행 후 보안 분석 실행
        ),
        store_final_result.s()           # ✅ 최종 결과 저장
    )

    task = analysis_chain.apply_async()
    return task.id  # ✅ 이제 task_id만 반환됨
