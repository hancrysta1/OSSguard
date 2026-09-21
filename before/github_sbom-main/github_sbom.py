import os
import json
import subprocess
import re
import shutil
from datetime import datetime
import requests
from mitreapi import AttackAPI
import glob
import difflib
import yara

# 실행 경로 설정
SYFT_SRC_PATH = "C:\\Users\\hj021\\Desktop\\OpenSW_SBOM_SCA\\syft-1.20.0"
SYFT_EXE_PATH = os.path.join(SYFT_SRC_PATH, "syft.exe")
TRIVY_SRC_PATH = "C:\\Users\\hj021\\Desktop\\OpenSW_SBOM_SCA\\trivy-0.59.1"
TRIVY_EXE_PATH = os.path.join(TRIVY_SRC_PATH, "trivy.exe")

# YARA 룰 경로
yara_rules_dir = r"C:\Users\hj021\Desktop\OpenSW_SBOM_SCA\yara_rule_mal"  

# output 폴더 자동 생성
def create_output_folder():
    base_folder = "output"
    folder_number = 1
    while os.path.exists(f"{base_folder}_{folder_number}"):
        folder_number += 1
    output_folder = f"{base_folder}_{folder_number}"
    os.makedirs(output_folder)
    return output_folder

output_folder = create_output_folder()
print(f" 결과 파일 저장 폴더: {output_folder}")

# GitHub Repository 정보 출력
def print_repository_info():
    print(f"\n GitHub Repository 정보:")
    print(f"  - 저장소 URL: {github_url}")
    print(f"  - 프로젝트명: {REPO}")
    print(f"  - 분석 날짜: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

# SBOM 생성
def generate_sbom(repo_path, output_folder):
    sbom_file = f"{output_folder}/sbom.json"
    cmd = [SYFT_EXE_PATH, repo_path, "-o", "spdx-json"]
    result = subprocess.run(cmd, capture_output=True, text=True)
    
    if result.returncode != 0:
        print(f" SBOM 생성 실패: {result.stderr}")
        exit(1)

    sbom_data = json.loads(result.stdout)
    
    # 라이선스 정보 추가
    for package in sbom_data.get("packages", []):
        package["license"] = package.get("licenseConcluded", "Unknown")
    
    with open(sbom_file, "w", encoding="utf-8") as f:
        json.dump(sbom_data, f, indent=4)
    print(" SBOM 생성 완료!")
    return sbom_file, sbom_data

# Trivy SCA 분석
def analyze_sca(sbom_file):
    sca_output_file = f"{output_folder}/sca_output.json"
    cmd = [TRIVY_EXE_PATH, "sbom", sbom_file, "--format", "json"]
    result = subprocess.run(cmd, capture_output=True, text=True)

    if result.returncode != 0:
        print(f" Trivy 실행 오류: {result.stderr}")
        return None, None

    sca_data = json.loads(result.stdout)
    with open(sca_output_file, "w", encoding="utf-8") as f:
        json.dump(sca_data, f, indent=4)
    print(" SCA 취약점 분석 완료!")

    return sca_output_file, sca_data


# SBOM에서 누락된 패키지 확인 함수
def get_missing_sbom_packages(sbom_data, requirements_path):
    sbom_packages = {pkg["name"].lower(): pkg.get("versionInfo", "N/A") for pkg in sbom_data.get("packages", [])}
    missing_packages = []
    
    if os.path.exists(requirements_path):
        with open(requirements_path, "r", encoding="utf-8") as f:
            actual_dependencies = [line.strip().lower() for line in f if line.strip() and not line.startswith("#")]
        
        for dependency in actual_dependencies:
            dep_parts = dependency.split("==")
            dep_name = dep_parts[0]
            dep_version = dep_parts[1] if len(dep_parts) > 1 else "N/A"
            
            if dep_name not in sbom_packages:
                missing_packages.append(dependency)
    
    return missing_packages

# 보안 분석 개요 출력 함수
def summarize_security_analysis(sca_data, sbom_data, requirements_path):
    total_vulnerabilities = 0
    severity_count = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    missing_packages = get_missing_sbom_packages(sbom_data, requirements_path)
    recommended_updates = {}
    affected_packages = set()

    for result in sca_data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            severity = vuln.get("Severity", "UNKNOWN").upper()
            if severity in severity_count:
                severity_count[severity] += 1  #  심각도 카운트 증가
            total_vulnerabilities += 1  #  총 취약점 개수 증가
            recommended_updates[vuln["PkgName"]] = vuln.get("FixedVersion", "N/A")
            affected_packages.add(vuln["PkgName"])

    return {
        "total_vulnerabilities": total_vulnerabilities,
        "severity_count": severity_count,
        "missing_packages_count": len(missing_packages),
        "recommended_updates_count": len(recommended_updates),
        "affected_packages_count": len(affected_packages),
    }


# 최근 발견된 취약점 (Top 3) 가져오기
def get_top_vulnerabilities(sca_data):
    vulnerabilities = []
    for result in sca_data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            vulnerabilities.append({
                "cve_id": vuln.get("VulnerabilityID", "N/A"),
                "package": vuln.get("PkgName", "N/A"),
                "description": vuln.get("Description", "No description available"),
                "fix_version": vuln.get("FixedVersion", "No fix available")
            })
    return vulnerabilities[:3]


# SBOM에서 확인된 패키지 목록 출력 함수
def get_sbom_packages(sbom_data):
    packages = []
    for pkg in sbom_data.get("packages", []):
        packages.append({
            "name": pkg.get("name", "N/A"),
            "version": pkg.get("versionInfo", "N/A"),
            "license": pkg.get("licenseConcluded", "Unknown"),
            "download_link": pkg.get("externalRefs", [{}])[0].get("referenceLocator", "N/A")
        })
    return packages


# 취약점 목록 및 분석 함수
def get_vulnerability_analysis(sca_data):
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


# 공격 방식 분석 (MITRE ATT&CK 데이터 활용)
def get_attack_mapping(cve_id):
    url = f"https://cve.circl.lu/api/cve/{cve_id}"
    response = requests.get(url)
    
    if response.status_code != 200:
        return "Unknown"
    
    cve_data = response.json()
    
    # 1. CAPEC 정보 우선 확인
    capec_entries = cve_data.get("capec", [])
    if capec_entries:
        return ", ".join(entry.get("name", "Unknown") for entry in capec_entries)
    
    # 2. CWE 정보 가져오기
    cwe_list = cve_data.get("problemtype", {}).get("problemtype_data", [])
    if cwe_list:
        cwe_entries = cwe_list[0].get("description", [])
        if cwe_entries:
            return ", ".join(entry.get("value", "Unknown CWE") for entry in cwe_entries)
    
    # 3. 문제 유형 (containers.cna.problemTypes) 확인
    problem_types = cve_data.get("containers", {}).get("cna", {}).get("problemTypes", [])
    if problem_types:
        descriptions = problem_types[0].get("descriptions", [])
        if descriptions:
            return descriptions[0].get("description", "No CAPEC or CWE Data Available")
    
    # 4. Mitre-Attack-API 활용한 ATT&CK 매핑
    attack = AttackAPI()
    attack_techniques = attack.get_all_techniques()
    for technique in attack_techniques:
        if any(cwe in technique["description"] for cwe in cwe_entries):
            return f"{technique['name']} ({technique['id']})"
    
    return "Unknown"

# 업데이트 필요 패키지 확인 함수
def get_update_recommendations(sca_data):
    updates = {}

    for result in sca_data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            package_name = vuln.get("PkgName", "N/A")
            installed_version = vuln.get("InstalledVersion", "N/A")
            recommended_version = vuln.get("FixedVersion", "No fix available")
            severity = vuln.get("Severity", "UNKNOWN")
            cve_id = vuln.get("VulnerabilityID", "N/A")
            github_link = f"https://github.com/{package_name}"

            if package_name not in updates:
                updates[package_name] = {
                    "installed_version": installed_version,
                    "recommended_versions": set(),
                    "severities": set(),
                    "cve_list": set(),
                    "github_link": github_link
                }

            updates[package_name]["recommended_versions"].add(recommended_version)
            updates[package_name]["severities"].add(severity)
            updates[package_name]["cve_list"].add(cve_id)

    return updates

# 문자열 기반 + YARA + Typosquatting + Dependency Confusion
# 문자열 기반 악성 코드 탐지
def detect_malicious_code(file_path):
    """
    - 위험 함수(exec, eval, subprocess.Popen)
    - base64, zlib (난독화)
    - API_KEY, SECRET (하드코딩된 키)
    - setup.py 의심
    - 각 항목이 어떤 라인에서 발견되었는지 기록
    """
    results = {
        "dangerous_functions": [],
        "dangerous_functions_lines": {},
        "obfuscation_detected": False,
        "obfuscation_lines": [],
        "hardcoded_api_keys": False,
        "hardcoded_api_lines": [],
        "details": "",
        "error": None
    }

    dangerous_funcs = ["exec", "eval", "subprocess.Popen"]
    obfuscation_keywords = ["base64", "zlib"]
    api_key_pattern = r"(API_KEY|apikey|secret_key|SECRET)"

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            lines = f.readlines()

        for idx, line in enumerate(lines, start=1):
            # 1) 위험 함수 탐지
            for func in dangerous_funcs:
                if re.search(r"\b" + re.escape(func) + r"\b", line):
                    if func not in results["dangerous_functions"]:
                        results["dangerous_functions"].append(func)
                    if func not in results["dangerous_functions_lines"]:
                        results["dangerous_functions_lines"][func] = []
                    results["dangerous_functions_lines"][func].append(
                        {"line": idx, "code": line.strip()}
                    )

            # 2) 난독화
            for keyword in obfuscation_keywords:
                if keyword in line:
                    results["obfuscation_detected"] = True
                    results["obfuscation_lines"].append(
                        {"line": idx, "code": line.strip(), "keyword": keyword}
                    )

            # 3) 하드코딩된 API 키
            if re.search(api_key_pattern, line, re.IGNORECASE):
                results["hardcoded_api_keys"] = True
                results["hardcoded_api_lines"].append(
                    {"line": idx, "code": line.strip()}
                )

        # 4) setup.py 의심
        # if "setup.py" in file_path.lower():
        #     results["details"] += "의심스러운 파일명: setup.py\n"
        suspicious_file_patterns = ["setup.py", "install.py", "bootstrap.py", "update.py", "upgrade.py", "config_backup.py"]
        for pattern in suspicious_file_patterns:
            if pattern in file_path.lower():
                results["details"] += f"의심스러운 파일명: {pattern}\n"

        # 5) 위험도 메시지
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

    except Exception as e:
        results["error"] = str(e)
    return results


def compile_yara_rules(rules_dir):
    rule_files = []
    for root, dirs, files in os.walk(rules_dir):
        for file in files:
            if file.endswith(".yar") or file.endswith(".yara"):
                rule_files.append(os.path.join(root, file))
    if not rule_files:
        raise FileNotFoundError(f"No YARA files found in directory: {rules_dir}")

    filepaths_dict = {}
    for i, rf in enumerate(rule_files):
        filepaths_dict[f"rule_{i}"] = rf
    return yara.compile(filepaths=filepaths_dict)

    ## 상세 4 : 악성 코드 탐지 (문자열 검색) + YARA + Typosquatting + Dependency Confusion
# YARA 기반 악성 코드 탐지
def detect_malicious_code_with_yara(file_path, rules_dir):
    results = {
        "yara_matches": [],
        "match_details": [],
        "error": None
    }
    try:
        rules = compile_yara_rules(rules_dir)
        matches = rules.match(file_path)

        for match in matches:
            rule_name = match.rule
            # match.strings는 YARA 4.x에서 [StringMatch, StringMatch, ...] 리스트
            for string_match in match.strings:
                # string_match.identifier → 룰 내 strings 블록에서의 식별자 (e.g. $exec)
                string_id = string_match.identifier

                # string_match.instances → 매칭된 여러 인스턴스
                # 각 instance에 offset, length, data 등이 존재
                for instance in string_match.instances:
                    offset = instance.offset
                    matched_data = instance.matched_data  # 또는 instance.data

                    line_num = offset_to_line(file_path, offset)
                    results["match_details"].append({
                        "rule": rule_name,
                        "offset": offset,
                        "line_num": line_num,
                        "string_id": string_id,
                        "matched_data": matched_data
                    })

            # 매칭된 룰 이름 추가
            results["yara_matches"].append(rule_name)

    except Exception as e:
        results["error"] = str(e)
    return results


def offset_to_line(file_path, offset):
    """
    바이너리 모드로 파일을 열어,
    'offset' 바이트까지 읽으며 '\n' 개수를 세어 라인 번호를 추정하는 간단한 함수.
    """
    # 주의: 파일이 클 경우, 이 방식은 비효율적일 수 있음.
    with open(file_path, 'rb') as f:
        data = f.read(offset)
        # b'\n' 개수를 세어서 라인 번호를 구함
        line_num = data.count(b'\n') + 1
    return line_num

# Typosquatting
def detect_typosquatting(package_name):
    official_packages = {"requests", "lodash", "express", "numpy", "pandas"}
    threshold = 0.9
    if package_name.lower() not in official_packages:
        for official in official_packages:
            similarity = difflib.SequenceMatcher(None, package_name.lower(), official.lower()).ratio()
            if similarity >= threshold:
                return True, official
    return False, None

def run_typosquatting_check(requirements_path):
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
                        "line": idx,
                        "pkg_line": pkg_line,
                        "typo_pkg": pkg_name,
                        "official_pkg": official,
                        "similarity": similarity
                    })
    return results

# Dependency Confusion (확장 버전)
def check_dependency_confusion_with_lineinfo(internal_deps_file):
    results = []
    if not os.path.exists(internal_deps_file):
        return results

    # 내부 패키지명을 감지하기 위한 추가 키워드 집합
    internal_keywords = {"private", "internal", "corp", "enterprise", "inhouse"}
    # 신뢰할 수 있는 배포자 목록 (조직의 정책에 맞게 확장 가능)
    trusted_distributors = {"Official", "TrustedOrg", "PyPI", "InternalRepo"}

    with open(internal_deps_file, "r", encoding="utf-8") as f:
        lines = f.readlines()

    for idx, line in enumerate(lines, start=1):
        line_strip = line.strip()
        if not line_strip or line_strip.startswith("#"):
            continue
        # 예: private-lib,UntrustedCorp 또는 internal-tool,UntrustedVendor,1.0.0 형식으로 가정
        parts = [p.strip() for p in line_strip.split(",")]
        if len(parts) >= 2:
            name = parts[0].lower()
            distributor = parts[1]
            # 내부용 패키지명이 확장 키워드 중 하나라도 포함되면 체크
            if any(keyword in name for keyword in internal_keywords):
                if distributor not in trusted_distributors:
                    results.append({
                        "line": idx,
                        "raw_line": line_strip,
                        "dependency": name,
                        "distributor": distributor,
                        "risk": "Dependency confusion risk detected"
                    })
    return results



# 실행
if __name__ == "__main__":
    # GitHub 저장소 클론
    github_url = input("GitHub 저장소 URL을 입력하세요: ").strip()
    match = re.match(r'https://github.com/([^/]+)/([^/]+)', github_url)
    if not match:
        raise ValueError("올바른 GitHub 저장소 URL을 입력하세요! 예: https://github.com/user/repo")

    OWNER, REPO = match.groups()
    repo_path = os.path.abspath(f"./{REPO}")

    if os.path.exists(repo_path):
        print(f"기존 저장소 {repo_path} 삭제 중...")
        shutil.rmtree(repo_path)

    print(f"GitHub 저장소 클론 중: {github_url} ...")
    clone_cmd = ["git", "clone", github_url, repo_path]
    result = subprocess.run(clone_cmd, capture_output=True, text=True)

    if result.returncode != 0:
        print(f"GitHub 저장소 클론 실패: {result.stderr}")
        exit(1)

    print(f"저장소 클론 완료: {repo_path}")
    print_repository_info()


    sbom_file, sbom_data = generate_sbom(repo_path, output_folder)
    sca_file, sca_data = analyze_sca(sbom_file)
    
    requirements_path = os.path.join(repo_path, "requirements.txt")
    security_summary = summarize_security_analysis(sca_data, sbom_data, "requirements.txt")
    severity_count = security_summary["severity_count"]

    total_vulnerabilities = security_summary["total_vulnerabilities"]
    top_vulnerabilities = get_top_vulnerabilities(sca_data)
    
    # 로컬 패키지 제거
    sbom_packages = [pkg for pkg in sbom_data["packages"] if not pkg["name"].startswith("C:\\")]
    missing_packages = get_missing_sbom_packages(sbom_data, "requirements.txt")
    
    vulnerabilities = get_vulnerability_analysis(sca_data)
    
    update_recommendations = get_update_recommendations(sca_data)
    
    # 깃헙 대시보드 : 보안 분석 개요 출력
    print("\n 보안 분석 개요:")
    print(f"  - 총 발견된 취약점 개수: {security_summary['total_vulnerabilities']}")
    print(f"  - SBOM 누락된 패키지 개수: {security_summary['missing_packages_count']}")
    print(f"  - 업데이트 권장 패키지 개수: {security_summary['recommended_updates_count']}")
    print(f"  - 취약점이 있는 패키지 개수: {security_summary['affected_packages_count']}")

    print("\n CVE 심각도별 비율:")
    for severity, count in severity_count.items():
        print(f"  {severity}: {count}")  # 올바르게 카운트된 값 출력

    print("\n 최근 발견된 취약점 (Top 3):")
    for vuln in top_vulnerabilities:
        print(f"  - {vuln['cve_id']}: {vuln['description']}")
        print(f"    영향을 받는 패키지: {vuln['package']}")
        print(f"    해결 방법: 업데이트 권장 버전 → {vuln['fix_version']}")
        
    print("\n\n")
        
    # 상세 1 : SBOM에서 확인된 패키지 목록 출력 (로컬 패키지 제거된 상태)
    print("\n SBOM에서 확인된 패키지 목록:")
    for pkg in sbom_packages:
        package_name = pkg.get("name", "N/A")
        version = pkg.get("versionInfo", "N/A")
        license_info = pkg.get("licenseConcluded", "Unknown")
        download_link = pkg.get("externalRefs", [{}])[0].get("referenceLocator", "N/A")

        print(f"  - 패키지명: {package_name}, 버전: {version}, 라이선스: {license_info}, 다운로드 링크: {download_link}")
    
    # SBOM 누락된 패키지 출력
    print("\n SBOM에서 누락된 패키지:")
    for pkg in missing_packages:
        print(f"  - {pkg}")
        
    print("\n")
    
    # 상세 2 : 취약점 상세 분석 출력
    print("\n 취약점 목록:")
    for vuln in vulnerabilities:
        attack_mapping = get_attack_mapping(vuln['cve_id'])
        print(f"  - CVE ID: {vuln['cve_id']}")
        print(f"    영향을 받는 패키지: {vuln['package']}")
        print(f"    현재 설치된 버전: {vuln['installed_version']}")
        print(f"    패치된 버전: {vuln['fixed_version']}")
        print(f"    취약점 심각도: {vuln['severity']}")
        print(f"    CWE (공격 방식): {vuln['cwe']}")
        print(f"    공격 기법 매핑: {attack_mapping}")
        print("-------------------------------------------")

    print("\n")

    # 상세 3: 업데이트 권장 패키지 출력
    print("\n 업데이트 필요 패키지 목록:")
    for package, details in update_recommendations.items():
        print(f"  - 패키지명: {package}")
        print(f"    현재 설치된 버전: {details['installed_version']}")
        print(f"    권장 업데이트 버전: {', '.join(details['recommended_versions'])}")
        print(f"    취약점 심각도: {', '.join(details['severities'])}")
        print(f"    CVE 목록: {', '.join(details['cve_list'])}")
        print(f"    GitHub 링크: {details['github_link']}")
        if "HIGH" in details['severities']:
            print("     HIGH 위험도 취약점 포함! 업데이트가 시급합니다!")
        print("-------------------------------------------")
        
        

    ## 상세 4 : 악성 코드 탐지 (문자열 검색) + YARA + Typosquatting + Dependency Confusion
    
    # 악성 코드 탐지 (문자열 검색 + YARA)   
    # 예: repo_path는 기존 코드에서 이미 정의되어 있다고 가정
    python_files = glob.glob(os.path.join(repo_path, "**", "*.py"), recursive=True)

    # YARA 매칭이 있는지 여부를 추적하기 위한 변수
    any_yara_matches = False

    for py_file in python_files:
        # 1) 문자열 기반 스캔
        str_result = detect_malicious_code(py_file)
        if (str_result.get("dangerous_functions")
            or str_result.get("obfuscation_detected")
            or str_result.get("hardcoded_api_keys")):

            print(f"\n문자열 기반 악성 코드 의심 :")
            print(f"- 파일 명 : {py_file}")
            if str_result["dangerous_functions"]:
                print("- 위험 함수:", ", ".join(str_result["dangerous_functions"]))
                for func, lines in str_result["dangerous_functions_lines"].items():
                    for info in lines:
                        print(f"- 함수 '{func}' 발견 라인들 : Line {info['line']}: {info['code']}")


            if str_result["obfuscation_detected"]:
                print("- 난독화 감지:")
                for item in str_result["obfuscation_lines"]:
                    print(f"  Line {item['line']} (keyword: {item['keyword']}): {item['code']}")

            if str_result["hardcoded_api_keys"]:
                print("- 하드코딩된 API 키 발견:")
                for item in str_result["hardcoded_api_lines"]:
                    print(f"  Line {item['line']}: {item['code']}")

            if str_result["details"]:
                print("- 상세 메시지:", str_result["details"])

        # 2) YARA 스캔
        yara_result = detect_malicious_code_with_yara(py_file, yara_rules_dir)

        if yara_result["error"]:
            print(f"\nYARA 스캔 오류 {py_file}: {yara_result['error']}")
        elif yara_result["yara_matches"]:
            any_yara_matches = True  # 하나라도 매칭이 있으면 True
            print(f"\nYARA 룰 매칭 감지 {py_file}")
            print(f"\n- 매칭 파일 :  {py_file}")
            print("- 매칭된 룰:", ", ".join(yara_result["yara_matches"]))
            for detail in yara_result["match_details"]:
                rule = detail["rule"]
                offset = detail["offset"]
                line = detail["line_num"]
                string_id = detail["string_id"]
                matched_data = detail["matched_data"]
                print(f"- Rule: {rule}, \n- Line: {line}, \n- Offset: {offset}")
                print(f"\n- String ID: {string_id}, \n- Matched Data: {matched_data}")
                
    if not any_yara_matches:
        print("\nYARA 탐지 결과 없음")

            
    # Typosquatting + Dependency Confusion
    # Typosquatting 체크 (requirements.txt) - 라인 번호 포함
    typo_results = run_typosquatting_check(requirements_path)
    if typo_results:
        print("\nTyposquatting 의심 발견")
        for res in typo_results:
            print(f"- 파일 명 : {requirements_path} \n- Line {res['line']}: {res['pkg_line']}")
            print(f"  → '{res['typo_pkg']}' (유사도 {res['similarity']:.2f}) vs 정식 '{res['official_pkg']}'")
    else:
        print("\nTyposquatting 의심 없음")


    # Dependency Confusion 체크 (예시)
    # 사내 'private-lib'를 'UntrustedCorp' 배포자로 사용 중인 경우 위험
    internal_deps = [
        {"name": "private-lib", "distributor": "UntrustedCorp"},
        {"name": "requests", "distributor": "PyPI"}
    ]
    confusion_results = check_dependency_confusion_with_lineinfo("internal_deps.txt")
    if confusion_results:
        print("\nDependency Confusion 위험 감지")
        for item in confusion_results:
            print(f"- Line {item['line']}: {item['raw_line']}")
            print(f"- 패키지: {item['dependency']}, \n- 배포자: {item['distributor']}")
            print(f"- 위험: {item['risk']}")
    else:
        print("\nDependency Confusion 위험 없음")
