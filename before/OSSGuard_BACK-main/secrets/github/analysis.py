import os
import json
import subprocess
import re
import shutil
import logging
import difflib
import yara
import glob
from datetime import datetime

# 로그 설정
logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)

def get_executable_paths():
    """ Celery 워커가 실행되는 디렉터리를 기준으로 실행 파일 경로 설정 """
    base_dir = os.path.dirname(os.path.abspath(__file__))
    syft_path = os.path.join(base_dir, "syft")
    trivy_path = os.path.join(base_dir, "trivy")
    return syft_path, trivy_path

SYFT_EXE_PATH, TRIVY_EXE_PATH = get_executable_paths()
YARA_RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "yara_rules")

def create_output_folder():
    """ 가장 최신 output_x 폴더를 찾아 사용, 없으면 새로운 폴더 생성 """
    base_folder = "output"
    existing_folders = sorted(
        [d for d in os.listdir() if d.startswith(base_folder) and d[len(base_folder):].isdigit()],
        key=lambda x: int(x[len(base_folder):])
    )

    if existing_folders:
        output_folder = existing_folders[-1]
    else:
        output_folder = f"{base_folder}_1"
        os.makedirs(output_folder, exist_ok=True)

    return output_folder

import os
import shutil
import subprocess
import logging

logger = logging.getLogger(__name__)

def clone_repo(github_url: str) -> str:
    """ GitHub 저장소를 클론하고 로컬 경로를 반환 """
    match = re.match(r'https://github.com/([^/]+)/([^/]+)', github_url)
    if not match:
        logger.error("❌ 잘못된 GitHub 저장소 URL: %s", github_url)
        return None

    _, REPO = match.groups()
    repo_path = os.path.abspath(f"./{REPO}")

    # ✅ 기존 저장소 삭제
    if os.path.exists(repo_path):
        logger.warning(f"⚠️ 기존 저장소 삭제 중: {repo_path}")
        shutil.rmtree(repo_path)

    logger.info(f"📥 GitHub 저장소 클론 시작: {github_url}")
    
    try:
        result = subprocess.run(["git", "clone", github_url, repo_path], capture_output=True, text=True, timeout=120)

        if result.returncode != 0:
            logger.error(f"❌ GitHub 저장소 클론 실패: {result.stderr}")
            return None

        # ✅ `.git` 디렉토리 확인
        git_path = os.path.join(repo_path, ".git")
        if not os.path.exists(git_path):
            logger.error(f"❌ Git 저장소가 정상적으로 클론되지 않음: {repo_path}")
            return None

        logger.info(f"✅ 저장소 클론 완료: {repo_path}")
        return repo_path

    except Exception as e:
        logger.error(f"❌ GitHub 저장소 클론 중 예외 발생: {str(e)}")
        return None


def generate_sbom(repo_path, output_folder):
    """ SBOM 생성 """
    sbom_file = os.path.join(output_folder, "sbom.json")
    result = subprocess.run([SYFT_EXE_PATH, f"dir:{repo_path}", "-o", "spdx-json"], capture_output=True, text=True)
    
    if result.returncode != 0:
        raise Exception(f"SBOM 생성 실패: {result.stderr}")

    sbom_data = json.loads(result.stdout)
    with open(sbom_file, "w", encoding="utf-8") as f:
        json.dump(sbom_data, f, indent=4)
    return sbom_file, sbom_data

def analyze_sca(sbom_file):
    """ SCA 취약점 분석 """
    output_folder = create_output_folder()
    sca_output_file = os.path.join(output_folder, "sca_output.json")

    result = subprocess.run([TRIVY_EXE_PATH, "sbom", sbom_file, "--format", "json"], capture_output=True, text=True)

    if result.returncode != 0:
        logger.error(f"❌ Trivy 실행 오류: {result.stderr}")
        return {"Results": []}  # ✅ 기본값 반환 (빈 리스트)

    sca_data = json.loads(result.stdout)

    # ✅ `sca_data`가 올바르게 생성되었는지 확인 (디버깅 로그 추가)
    logger.info(f"🔍 SCA 분석 결과 확인: {json.dumps(sca_data, indent=2)}")

    with open(sca_output_file, "w", encoding="utf-8") as f:
        json.dump(sca_data, f, indent=4)
    
    return sca_output_file, sca_data

def get_top_vulnerabilities(sca_data):
    """ 취약점 데이터에서 가장 심각한 3개 취약점 추출 """
    vulnerabilities = []
    for result in sca_data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            vulnerabilities.append({
                "cve_id": vuln.get("VulnerabilityID", "N/A"),
                "package": vuln.get("PkgName", "N/A"),
                "description": vuln.get("Description", "No description available"),
                "fix_version": vuln.get("FixedVersion", "No fix available"),
                "severity": vuln.get("Severity", "UNKNOWN")
            })
    
    # 심각도 순 정렬 후 상위 3개 취약점 반환
    severity_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
    vulnerabilities.sort(key=lambda x: severity_order.get(x["severity"], 0), reverse=True)

    return vulnerabilities[:3]

def get_missing_sbom_packages(sbom_data, requirements_path):
    """ SBOM 데이터와 requirements.txt를 비교하여 누락된 패키지 확인 """
    sbom_packages = {pkg.get("name", "").lower(): pkg.get("versionInfo", "N/A") for pkg in sbom_data.get("packages", [])}
    missing_packages = []

    if os.path.exists(requirements_path):
        with open(requirements_path, "r", encoding="utf-8") as f:
            actual_dependencies = [line.strip().lower() for line in f if line.strip() and not line.startswith("#")]

        for dependency in actual_dependencies:
            dep_parts = dependency.split("==")
            dep_name = dep_parts[0]
            if dep_name not in sbom_packages:
                missing_packages.append(dependency)

    return missing_packages

def get_sbom_packages(sbom_data):
    """ SBOM 데이터에서 패키지 목록을 추출 (버전 및 다운로드 링크 포함) """
    packages = []
    for pkg in sbom_data.get("packages", []):
        packages.append({
            "name": pkg.get("name", "N/A"),
            "version": pkg.get("versionInfo", "N/A"),
            "license": pkg.get("licenseConcluded", "Unknown"),
            "download_link": pkg.get("externalRefs", [{}])[0].get("referenceLocator", "N/A")
        })
    return packages

def get_vulnerability_analysis(sca_data):
    """ Trivy SCA 데이터를 기반으로 취약점 분석 """
    vulnerabilities = []
    for result in sca_data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            vulnerabilities.append({
                "cve_id": vuln.get("VulnerabilityID", "N/A"),
                "package": vuln.get("PkgName", "N/A"),
                "installed_version": vuln.get("InstalledVersion", "N/A"),
                "fixed_version": vuln.get("FixedVersion", "No fix available"),
                "severity": vuln.get("Severity", "UNKNOWN"),
                "cwe": vuln.get("PrimaryAttackVector", "N/A")
            })
    return vulnerabilities

def get_update_recommendations(sca_data):
    """ 취약점 분석 결과를 기반으로 업데이트 권장 패키지 목록 생성 """
    updates = {}

    for result in sca_data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            package_name = vuln.get("PkgName", "N/A")
            installed_version = vuln.get("InstalledVersion", "N/A")
            recommended_version = vuln.get("FixedVersion", "No fix available")
            severity = vuln.get("Severity", "UNKNOWN")
            cve_id = vuln.get("VulnerabilityID", "N/A")

            if package_name not in updates:
                updates[package_name] = {
                    "installed_version": installed_version,
                    "recommended_versions": set(),
                    "severities": set(),
                    "cve_list": set()
                }

            updates[package_name]["recommended_versions"].add(recommended_version)
            updates[package_name]["severities"].add(severity)
            updates[package_name]["cve_list"].add(cve_id)

    # ✅ `set`을 `list`로 변환하여 JSON 직렬화 가능하게 만듦
    for pkg in updates:
        updates[pkg]["recommended_versions"] = list(updates[pkg]["recommended_versions"])
        updates[pkg]["severities"] = list(updates[pkg]["severities"])
        updates[pkg]["cve_list"] = list(updates[pkg]["cve_list"])

    return updates


def summarize_security_analysis(sca_data, sbom_data, requirements_path):
    """ 보안 분석 개요 요약 """
    total_vulnerabilities = 0
    severity_count = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    missing_packages = get_missing_sbom_packages(sbom_data, requirements_path)
    recommended_updates = {}
    affected_packages = set()

    # ✅ `sca_data` 내부 데이터 확인 (디버깅)
    logger.info(f"🔍 SCA 데이터 내용: {json.dumps(sca_data, indent=2)}")

    for result in sca_data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            severity = vuln.get("Severity", "UNKNOWN").upper()  # ✅ `upper()` 적용
            if severity in severity_count:
                severity_count[severity] += 1  # ✅ CVE 심각도 카운트 증가
            else:
                logger.warning(f"⚠️ 알 수 없는 심각도 발견: {severity}")

            total_vulnerabilities += 1
            recommended_updates[vuln["PkgName"]] = vuln.get("FixedVersion", "N/A")
            affected_packages.add(vuln["PkgName"])

    # ✅ JSON 직렬화 가능 여부 테스트
    try:
        json.dumps(severity_count)
    except TypeError as e:
        logger.error(f"❌ JSON 직렬화 오류 발생: {str(e)}")

    return {
        "total_vulnerabilities": total_vulnerabilities,
        "severity_count": severity_count,
        "missing_packages_count": len(missing_packages),
        "recommended_updates_count": len(recommended_updates),
        "affected_packages_count": len(affected_packages),
    }



import re
import os


import os
import re
import logging

logger = logging.getLogger(__name__)

def detect_malicious_code(file_path):
    """
    - 위험 함수(exec, eval, subprocess.Popen, os.system) 탐지
    - base64, zlib (난독화 여부) 탐지
    - API_KEY, SECRET (하드코딩된 키)
    - setup.py 같은 의심스러운 파일 탐지
    - 분석된 내용을 리스트 형태로 반환
    """

    results = {
        "dangerous_functions": [],
        "dangerous_functions_lines": {},  # 함수별 감지된 코드 저장
        "obfuscation_detected": False,
        "obfuscation_lines": [],
        "hardcoded_api_keys": False,
        "hardcoded_api_lines": [],
        "details": "",
        "error": None
    }

    # ✅ 탐지할 위험 함수 목록 (원본 코드 스타일 유지)
    dangerous_funcs = ["exec", "eval", "subprocess.Popen", "os.system"]

    # ✅ 정규식 패턴 자동 생성
    dangerous_func_patterns = {re.compile(rf"\b{re.escape(func)}\b"): func for func in dangerous_funcs}

    obfuscation_keywords = ["base64", "zlib"]
    api_key_pattern = re.compile(r"(API_KEY|apikey|secret_key|SECRET)", re.IGNORECASE)

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            lines = f.readlines()

        for idx, line in enumerate(lines, start=1):
            line = line.strip()

            # 1) 위험 함수 탐지
            detected_functions = set()  # 중복 방지
            for pattern, func in dangerous_func_patterns.items():
                match = pattern.search(line)  # ✅ 정규식 매칭된 결과 저장
                if match:
                    detected_func_name = match.group().strip()  # ✅ 실제 매칭된 함수명 가져오기
                    detected_functions.add(detected_func_name)  # ✅ 변환된 값 저장

                    if detected_func_name not in results["dangerous_functions_lines"]:
                        results["dangerous_functions_lines"][detected_func_name] = []
                    results["dangerous_functions_lines"][detected_func_name].append(
                        {"line": idx, "code": line}
                    )

            # ✅ 정규식 대신 실제 함수명을 저장 (이전에는 변환이 누락됨)
            results["dangerous_functions"].extend(sorted(detected_functions))

            # 2) 난독화 탐지
            for keyword in obfuscation_keywords:
                if keyword in line:
                    results["obfuscation_detected"] = True
                    results["obfuscation_lines"].append(
                        {"line": idx, "code": line, "keyword": keyword}
                    )

            # 3) 하드코딩된 API 키 탐지
            if api_key_pattern.search(line):
                results["hardcoded_api_keys"] = True
                results["hardcoded_api_lines"].append(
                    {"line": idx, "code": line}
                )

        # 4) setup.py 같은 의심스러운 파일 탐지
        suspicious_files = ["setup.py", "install.py", "bootstrap.py", "update.py", "upgrade.py", "config_backup.py"]
        for pattern in suspicious_files:
            if pattern in file_path.lower():
                results["details"] += f"⚠️ 의심스러운 파일명 감지: {pattern}\n"

        # 5) 위험도 평가 메시지 추가
        for func in results["dangerous_functions"]:
            if func == "exec":
                results["details"] += f'"{func}()" 함수 포함 → 위험도 90%\n'
            elif func == "eval":
                results["details"] += f'"{func}()" 함수 포함 → 동적 코드 실행 위험, 위험도 80%\n'
            elif func == "subprocess.Popen":
                results["details"] += f'"{func}()" 함수 포함 → 백도어 가능성 85%\n'
            elif func == "os.system":
                results["details"] += f'"{func}()" 함수 포함 → 시스템 명령어 실행 위험, 위험도 75%\n'
            else:
                results["details"] += f'"{func}()" 함수 포함 → 위험 평가 미정, 위험도 70% (기본값)\n'

    except UnicodeDecodeError:
        error_msg = f"❌ 인코딩 오류: {file_path}"
        logger.error(error_msg)
        results["error"] = error_msg
    except Exception as e:
        error_msg = f"❌ 예상치 못한 오류 발생: {file_path} - {str(e)}"
        logger.error(error_msg)
        results["error"] = error_msg

    return results



def compile_yara_rules(rules_dir):
    """ YARA 룰 컴파일 """
    rule_files = [os.path.join(rules_dir, f) for f in os.listdir(rules_dir) if f.endswith((".yar", ".yara"))]
    if not rule_files:
        raise FileNotFoundError(f"No YARA files found in directory: {rules_dir}")
    return yara.compile(filepaths={f"rule_{i}": rf for i, rf in enumerate(rule_files)})

def detect_malicious_code_with_yara(file_path, rules_dir):
    """ YARA 기반 악성 코드 탐지 """
    results = {"yara_matches": [], "error": None}

    # ✅ 파일 존재 여부 확인
    if not os.path.exists(file_path) or not os.path.isfile(file_path):
        error_msg = f"❌ 유효하지 않은 파일: {file_path}"
        logger.error(error_msg)
        results["error"] = error_msg
        return results

    try:
        # ✅ YARA 룰 컴파일 및 매칭 수행
        rules = compile_yara_rules(rules_dir)
        matches = rules.match(file_path)
        results["yara_matches"] = [match.rule for match in matches]

        if not results["yara_matches"]:
            logger.warning(f"⚠️ YARA 룰 매칭 없음: {file_path}")

    except yara.SyntaxError as e:
        results["error"] = f"YARA 문법 오류: {str(e)}"
        logger.error(f"❌ YARA 문법 오류 발생: {str(e)}")
    except yara.Error as e:
        results["error"] = f"YARA 실행 오류: {str(e)}"
        logger.error(f"❌ YARA 실행 오류 발생: {str(e)}")
    except UnicodeDecodeError:
        results["error"] = f"❌ 인코딩 오류: {file_path}"
        logger.error(f"❌ 인코딩 오류 발생: {file_path}")
    except Exception as e:
        results["error"] = f"예상치 못한 오류: {str(e)}"
        logger.error(f"❌ 예상치 못한 오류 발생: {str(e)}")

    logger.info(f"✅ YARA 기반 악성 코드 탐지 결과 조회: {results}")
    return results

def detect_typosquatting(package_name):
    """ Typosquatting 탐지 """
    official_packages = {"requests", "numpy", "pandas", "express", "lodash"}
    threshold = 0.9
    for official in official_packages:
        if difflib.SequenceMatcher(None, package_name.lower(), official.lower()).ratio() >= threshold:
            return True, official
    return False, None

def run_typosquatting_check(requirements_path):
    """ requirements.txt에서 Typosquatting 의심 패키지 탐지 """
    results = []
    if os.path.exists(requirements_path):
        with open(requirements_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        for idx, line in enumerate(lines, start=1):
            pkg_line = line.strip()
            if pkg_line and not pkg_line.startswith("#"):
                pkg_name = pkg_line.split("==")[0]
                is_typo, official = detect_typosquatting(pkg_name)
                if is_typo:
                    similarity = difflib.SequenceMatcher(None, pkg_name.lower(), official.lower()).ratio()
                    results.append({
                        "line": idx,  # ✅ 라인 번호 포함
                        "pkg_line": pkg_line,
                        "typo_pkg": pkg_name,
                        "official_pkg": official,
                        "similarity": round(similarity, 2)  # ✅ JSON 직렬화 문제 방지 (반올림)
                    })
    return results




def check_dependency_confusion(internal_deps_file):
    """ Dependency Confusion 탐지 """
    results = []
    trusted_sources = {"Official", "PyPI", "InternalRepo"}
    if not os.path.exists(internal_deps_file):
        return [{"message": "No internal_deps.txt file found"}]

    try:
        with open(internal_deps_file, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except Exception as e:
        logger.error(f"❌ Failed to read internal_deps.txt: {str(e)}")
        return [{"error": f"Failed to read internal_deps.txt: {str(e)}"}]

    for idx, line in enumerate(lines, start=1):
        parts = [p.strip() for p in line.strip().split(",")]
        if len(parts) >= 2 and parts[1] not in trusted_sources:
            results.append({"line": idx, "dependency": parts[0], "untrusted_source": parts[1]})

    # ✅ 분석 결과가 없을 경우 기본 메시지 추가
    if not results:
        results.append({"message": "No dependency confusion detected"})

    return results
