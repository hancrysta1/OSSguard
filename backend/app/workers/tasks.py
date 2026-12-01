import hashlib
import os
import re
import sys
import json
import shutil
import subprocess
import time
from datetime import datetime

from app.workers.celery_app import celery_app
from app.config import settings
from app.utils.logging import get_logger

log = get_logger(__name__)

# 같은 (package_manager, name, version)을 중복 분석하지 않기 위한 캐시.
# 패키지 자체(라이선스/소스 코드)는 그 버전으로 퍼블리시된 이후 바뀌지 않지만, 취약점은
# 나중에 새로 공시될 수 있어서 영구 캐시는 위험하다 — 24시간 TTL로 "완전 무제한"과
# "매번 재분석" 사이에서 타협.
_PACKAGE_CACHE_TTL_SECONDS = 60 * 60 * 24


def _package_cache_key(package_manager: str, package_name: str, package_version: str | None) -> str:
    identity = f"{package_manager}:{package_name}:{package_version or 'unversioned'}"
    digest = hashlib.sha256(identity.encode()).hexdigest()
    return f"pkg_analysis:{digest}"


def _get_redis():
    import redis
    return redis.Redis(host=settings.REDIS_HOST, port=settings.REDIS_PORT, db=settings.REDIS_DB, decode_responses=True)


def _classify_llm_verdict(answer: str) -> str | None:
    """LLM 응답 텍스트에서 안전/악성 판정을 뽑는다 (소문자로 들어온다고 가정).

    "malicious"/"unsafe"/"not safe"를 "safe"보다 먼저 검사한다 — 순서를 안 지키면
    "not safe"나 "unsafe" 같은 부정 표현도 부분 문자열로 "safe"를 포함하고 있어서
    (`"safe" in "not safe"` → True), 모델이 "악성"이라고 답했는데도 반대로 "안전"으로
    잘못 판정된다(TROUBLESHOOTING.md 2026-11-27 기록 참고).
    """
    if "malicious" in answer or "unsafe" in answer or "not safe" in answer:
        return "malicious"
    if "safe" in answer:
        return "safe"
    return None


def _llm_filter_malware(malicious_results: list) -> list:
    """LLM 2차 판단: 키워드 탐지된 파일이 진짜 위험한지 판단하여 llm_verdict 추가."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    try:
        import ollama
        # timeout 없으면 Ollama가 응답 없이 멈출 때 무한정 블로킹된다(TROUBLESHOOTING.md
        # 2026-11-27). 응답 못 받으면 OllamaError로 터져서 except Exception에서 처리된다.
        client = ollama.Client(host=settings.OLLAMA_HOST, timeout=settings.OLLAMA_TIMEOUT_SECONDS)
    except Exception:
        return malicious_results  # ollama 없으면 그대로 반환

    # LLM 판단이 필요한 항목만 필터
    entries_to_judge = []
    for entry in malicious_results:
        if not isinstance(entry, dict):
            continue
        rd = entry.get("result", entry)
        has_flags = (
            rd.get("dangerous_functions")
            or rd.get("obfuscation_detected")
            or rd.get("hardcoded_api_keys")
        )
        if has_flags:
            entries_to_judge.append(entry)

    if not entries_to_judge:
        return malicious_results

    def _judge_single(entry):
        rd = entry.get("result", entry)
        flags = []
        if rd.get("dangerous_functions"):
            flags.extend(rd["dangerous_functions"])
        if rd.get("obfuscation_detected"):
            flags.append("obfuscation")
        if rd.get("hardcoded_api_keys"):
            flags.append("hardcoded_secret")

        code_lines = []
        for func_lines in rd.get("dangerous_functions_lines", {}).values():
            for li in func_lines:
                code_lines.append(li.get("code", ""))
        for li in rd.get("hardcoded_api_lines", []):
            code_lines.append(li.get("code", ""))
        code_sample = "; ".join(code_lines[:3]) if code_lines else "N/A"

        file_path = entry.get("file", "")
        prompt = (
            f"Keywords [{', '.join(flags)}] found in {file_path}. "
            f"Code: {code_sample}. "
            f"Is this safe (test dummy, dev config, normal usage) or malicious (real secret, data theft)? "
            f"One word:"
        )

        try:
            response = client.chat(
                model=settings.OLLAMA_MODEL,
                messages=[{"role": "user", "content": prompt}],
                options={"temperature": 0.1, "num_predict": 10},
            )
            answer = response["message"]["content"].strip().lower()
            entry["llm_verdict"] = _classify_llm_verdict(answer)
        except Exception as e:
            log.warning("llm_filter_timeout", file=file_path, error=str(e))
            entry["llm_verdict"] = None

    # 스레드로 동시에 LLM 호출 (최대 4개, 동시성 — 멀티코어 병렬은 아님)
    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = [executor.submit(_judge_single, entry) for entry in entries_to_judge]
        for f in as_completed(futures):
            f.result()  # 예외 전파

    return malicious_results


def _publish_progress(task_id: str, stage: str, status: str, progress: int, message: str):
    r = _get_redis()
    data = json.dumps({"stage": stage, "status": status, "progress": progress, "message": message})
    r.publish(f"analysis_progress:{task_id}", data)


def _clone_repo(github_url: str, task_id: str | None = None) -> str | None:
    match = re.match(r"https://github\.com/([^/]+)/([^/]+?)(?:\.git)?/?$", github_url)
    if not match:
        return None
    _, repo_name = match.groups()
    # 레포 이름만으로 경로를 잡으면, 같은 레포를 동시에 분석하는 작업이 서로의 클론
    # 디렉토리를 rmtree로 지워버리는 레이스 컨디션이 생긴다(docs/TROUBLESHOOTING.md 3번).
    # task_id를 경로에 섞어 작업마다 디렉토리를 분리한다.
    dir_name = f"{repo_name}-{task_id}" if task_id else repo_name
    repo_path = os.path.abspath(f"./{dir_name}")
    if os.path.exists(repo_path):
        shutil.rmtree(repo_path)

    # Shallow clone (--depth 1): skip git history, much faster for large repos
    cmd = ["git", "clone", "--depth", "1", github_url, repo_path]

    if task_id:
        _publish_progress(task_id, "clone", "running", 12, f"Cloning {repo_name} (shallow)...")

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if result.returncode != 0:
        log.error("clone_failed", error=result.stderr)
        return None
    return repo_path


@celery_app.task(bind=True)
def github_analysis_task(self, github_url: str):
    task_id = self.request.id
    from app.services.sbom import generate_sbom
    from app.services.sca import (analyze_sca, get_top_vulnerabilities, get_vulnerability_analysis,
                                  get_update_recommendations, summarize_security_analysis)
    from app.services.malware import scan_directory_for_malware
    from app.services.typosquatting import run_typosquatting_check
    from app.services.dependency_confusion import check_dependency_confusion
    from app.services.mitre import enrich_vulnerabilities_with_mitre
    from app.services.ai.risk_scorer import calculate_risk_score

    r = _get_redis()
    r.set(f"task_status:{task_id}", "running")
    # URL에서 바로 뽑는다 — repo_path(디렉토리명)는 task_id가 섞여 있어 표시용 이름으로 못 쓴다.
    repository_name = github_url.rstrip("/").split("/")[-1]
    repo_path = None

    try:
        # Clone
        _publish_progress(task_id, "clone", "running", 10, "Cloning repository...")
        repo_path = _clone_repo(github_url, task_id)
        if not repo_path:
            _publish_progress(task_id, "clone", "failed", 10, "Clone failed")
            r.set(f"task_status:{task_id}", "failed")
            return {"error": "Clone failed"}
        _publish_progress(task_id, "clone", "completed", 15, "Clone complete")

        # SBOM
        _publish_progress(task_id, "sbom", "running", 20, "Generating SBOM...")
        output_folder = os.path.join(repo_path, "_output")
        os.makedirs(output_folder, exist_ok=True)
        try:
            sbom_file, sbom_data = generate_sbom(repo_path, output_folder)
        except Exception as e:
            log.error("sbom_failed", error=str(e))
            sbom_data = {"packages": []}
            sbom_file = ""
        _publish_progress(task_id, "sbom", "completed", 30, "SBOM generated")

        # SCA
        _publish_progress(task_id, "sca", "running", 35, "Running vulnerability analysis...")
        try:
            _, sca_data = analyze_sca(sbom_file, output_folder)
        except Exception as e:
            log.error("sca_failed", error=str(e))
            sca_data = {"Results": []}
        _publish_progress(task_id, "sca", "completed", 45, "Vulnerability analysis complete")

        # MITRE ATT&CK mapping
        _publish_progress(task_id, "mitre", "running", 47, "Mapping MITRE ATT&CK...")
        all_vulns = get_vulnerability_analysis(sca_data)
        all_vulns = enrich_vulnerabilities_with_mitre(all_vulns)
        top_vulns = get_top_vulnerabilities(sca_data)
        top_vulns = enrich_vulnerabilities_with_mitre(top_vulns)
        _publish_progress(task_id, "mitre", "completed", 50, "MITRE ATT&CK mapping complete")

        # Malware
        _publish_progress(task_id, "malware", "running", 55, "Scanning for malware...")
        malicious_results, yara_results = scan_directory_for_malware(repo_path)
        _publish_progress(task_id, "malware", "completed", 62, "Malware scan complete")

        # LLM 2차 판단 (오탐 필터링)
        _publish_progress(task_id, "malware", "running", 63, "AI analyzing flagged files...")
        malicious_results = _llm_filter_malware(malicious_results)
        _publish_progress(task_id, "malware", "completed", 65, "AI malware analysis complete")

        # Typosquatting
        _publish_progress(task_id, "typosquatting", "running", 70, "Checking typosquatting...")
        requirements_path = os.path.join(repo_path, "requirements.txt")
        typo_results = run_typosquatting_check(requirements_path)
        _publish_progress(task_id, "typosquatting", "completed", 75, "Typosquatting check complete")

        # Dependency Confusion
        _publish_progress(task_id, "dependency_confusion", "running", 80, "Checking dependency confusion...")
        internal_deps_file = os.path.join(repo_path, "internal_deps.txt")
        dep_confusion_results = check_dependency_confusion(internal_deps_file)
        _publish_progress(task_id, "dependency_confusion", "completed", 85, "Dependency confusion check complete")

        # AI Risk Score
        _publish_progress(task_id, "ai", "running", 90, "Calculating risk score...")
        security_overview = summarize_security_analysis(sca_data, sbom_data, requirements_path)

        from app.services.sbom_quality import score_sbom_quality

        analysis_result = {
            "repository": repository_name,
            "analysis_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "package_count": len(sbom_data.get("packages", [])),
            "security_overview": security_overview,
            "top_vulnerabilities": top_vulns,
            "packages": sbom_data.get("packages", []),
            "vulnerabilities": all_vulns,
            "update_recommendations": get_update_recommendations(sca_data),
            "typosquatting_analysis": typo_results,
            "dependency_confusion_analysis": dep_confusion_results,
            "malicious_code_analysis": malicious_results,
            "yara_analysis": yara_results,
            "sbom_quality": score_sbom_quality(sbom_data),
        }

        # Calculate risk score
        risk_score = calculate_risk_score(analysis_result)
        analysis_result["risk_score"] = risk_score

        _publish_progress(task_id, "ai", "completed", 95, "AI analysis complete")

        # Store in Redis
        r.set(f"dashboard:{repository_name}", json.dumps(analysis_result))
        r.set(f"task_status:{task_id}", "completed")
        _publish_progress(task_id, "done", "completed", 100, "Analysis complete")

        log.info("analysis_complete", repository=repository_name)
        return analysis_result

    except Exception as e:
        log.error("analysis_failed", error=str(e))
        r.set(f"task_status:{task_id}", "failed")
        _publish_progress(task_id, "error", "failed", 0, str(e))
        return {"error": str(e)}

    finally:
        # 이제 작업마다 디렉토리가 분리돼 있으니(위 _clone_repo 참고), 다음 작업이 지워줄 걱정 없이
        # 이 작업이 끝나면 바로 치운다. 안 지우면 분석할 때마다 디렉토리가 쌓인다.
        if repo_path and os.path.exists(repo_path):
            shutil.rmtree(repo_path, ignore_errors=True)


@celery_app.task(bind=True)
def install_package_task(self, package_manager: str, package_name: str, package_version: str = None):
    start_time = time.time()
    install_dir = os.path.join(os.getcwd(), f"{package_name}-{package_version}" if package_version else package_name)

    if os.path.exists(install_dir):
        shutil.rmtree(install_dir)
    os.makedirs(install_dir, exist_ok=True)

    if package_manager == "pypi":
        pkg_spec = f"{package_name}=={package_version}" if package_version else package_name
        cmd = [sys.executable, "-m", "pip", "install", "--target", install_dir, pkg_spec]
    elif package_manager == "npm":
        pkg_spec = f"{package_name}@{package_version}" if package_version else package_name
        cmd = ["npm", "install", pkg_spec, "--prefix", install_dir]
    else:
        return {"success": False, "message": "Unsupported package manager"}

    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        elapsed = round(time.time() - start_time, 2)
        result = {"success": True, "message": f"{package_name} installed", "install_path": install_dir, "elapsed_time": elapsed}
        r = _get_redis()
        r.set(f"install_task:{self.request.id}", json.dumps(result))
        return result
    except subprocess.CalledProcessError as e:
        elapsed = round(time.time() - start_time, 2)
        error_data = {"success": False, "message": f"Installation failed: {e.stderr}", "elapsed_time": elapsed}
        r = _get_redis()
        r.set(f"install_task:{self.request.id}", json.dumps(error_data))
        return error_data


@celery_app.task(bind=True)
def package_analysis_task(self, package_manager: str, package_name: str, package_version: str = None):
    from app.services.sbom import generate_sbom_for_package
    from app.services.sca import analyze_sca_for_package
    from app.services.malware import scan_directory_for_malware

    r = _get_redis()
    task_id = self.request.id
    r.set(f"task_status:{task_id}", "running")
    cache_key = _package_cache_key(package_manager, package_name, package_version)

    try:
        start_time = time.time()

        cached = r.get(cache_key)
        if cached:
            # 같은 패키지+버전을 이미 분석해본 적 있음 — 설치조차 다시 할 필요 없이 그대로 재사용.
            r.set(f"store_task:{task_id}", cached)
            r.set(f"store_task:{package_name}", cached)
            r.set(f"task_status:{task_id}", "completed")
            _publish_progress(task_id, "cache", "completed", 100, "이미 분석된 패키지 — 캐시 결과 재사용")
            log.info("package_analysis_cache_hit", package=package_name, version=package_version)
            return {
                "success": True,
                "message": "Analysis complete (cached)",
                "package": package_name,
                "elapsed_time": 0.0,
                "cached": True,
                "result": json.loads(cached),
            }

        package_folder = f"{package_name}-{package_version}" if package_version else package_name
        package_path = os.path.join(os.getcwd(), package_folder)

        if not os.path.exists(package_path):
            _publish_progress(task_id, "error", "failed", 0, f"Package not installed: {package_path}")
            r.set(f"task_status:{task_id}", "failed")
            raise Exception(f"Package not installed: {package_path}")

        # SBOM
        _publish_progress(task_id, "sbom", "running", 15, "Generating SBOM...")
        sbom_data = generate_sbom_for_package(package_path)
        _publish_progress(task_id, "sbom", "completed", 30, "SBOM generated")

        # SCA
        _publish_progress(task_id, "sca", "running", 35, "Running vulnerability analysis...")
        sca_data = analyze_sca_for_package(sbom_data["sbom_path"])
        _publish_progress(task_id, "sca", "completed", 55, "Vulnerability analysis complete")

        # Malware
        _publish_progress(task_id, "malware", "running", 60, "Scanning for malware...")
        malicious_results, _ = scan_directory_for_malware(package_path)
        _publish_progress(task_id, "malware", "completed", 85, "Malware scan complete")

        # Sandbox Worker 동적 분석 — RFC-0002 §8 "계층적 에스컬레이션": 정적 분석(위
        # malware.py)이 이미 의심 신호를 준 패키지만 격리 환경에서 실제로 설치해 행동을
        # 관찰한다. 모든 패키지에 매번 돌리면 컨테이너 기동 비용이 선형으로 늘어 이
        # 프로젝트의 "가벼운 도구" 포지셔닝과 충돌하므로, 저비용 정적 분석이 먼저 걸러낸
        # 패키지에만 고비용 동적 분석을 쓴다.
        sandbox_result = None
        if malicious_results:
            from app.workers.sandbox_tasks import sandbox_analysis_task

            _publish_progress(task_id, "sandbox", "running", 90, "의심 신호 발견 — 격리 환경에서 동적 분석 중...")
            try:
                # 별도 큐(sandbox)에서 도는 워커를 동기적으로 기다린다 — 이 프로젝트는 아직
                # MVP/로컬 검증 단계라(RFC-0002 §10) 콜백 체인 대신 가장 단순한 형태로
                # 시작하고, 처리량이 실제로 문제가 될 때 비동기 콜백으로 바꾼다.
                sandbox_result = sandbox_analysis_task.apply_async(
                    args=[package_manager, package_name, package_version], queue="sandbox"
                ).get(timeout=90)
                _publish_progress(
                    task_id, "sandbox", "completed", 95, f"동적 분석 완료: {sandbox_result['verdict']}"
                )
            except Exception as e:
                log.error("sandbox_escalation_failed", package=package_name, error=str(e))
                sandbox_result = {"verdict": "unknown", "signals": [], "reasons": [f"샌드박스 실행 실패: {e}"]}

        elapsed = round(time.time() - start_time, 2)

        from app.services.sbom_quality import score_sbom_quality

        analysis_result = {
            "sbom": sbom_data,
            "sbom_quality": score_sbom_quality(sbom_data["sbom_data"]),
            "sca": sca_data,
            "malicious_code": malicious_results,
            "typosquatting": [],
            "dependency_confusion": [],
            "sandbox_analysis": sandbox_result,
        }

        # Store with BOTH task_id and package_name keys
        serialized = json.dumps(analysis_result)
        r.set(f"store_task:{task_id}", serialized)
        r.set(f"store_task:{package_name}", serialized)
        r.set(cache_key, serialized, ex=_PACKAGE_CACHE_TTL_SECONDS)
        r.set(f"task_status:{task_id}", "completed")
        _publish_progress(task_id, "done", "completed", 100, "Analysis complete")

        log.info("package_analysis_complete", package=package_name, elapsed=elapsed)
        return {"success": True, "message": "Analysis complete", "package": package_name, "elapsed_time": elapsed, "result": analysis_result}

    except Exception as e:
        log.error("package_analysis_failed", error=str(e))
        r.set(f"task_status:{task_id}", "failed")
        _publish_progress(task_id, "error", "failed", 0, str(e))
        error_data = {"success": False, "message": str(e)}
        r.set(f"store_task:{task_id}", json.dumps(error_data))
        return error_data
