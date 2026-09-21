import os
import json
import subprocess
import sys
import requests
import shutil
from mitreapi import AttackAPI 
import re
import yara
import difflib
import glob

SYFT_SRC_PATH = r"C:\Users\hj021\Desktop\OpenSW_SBOM_SCA\syft-1.20.0"
SYFT_EXE_PATH = os.path.join(SYFT_SRC_PATH, "syft.exe")
TRIVY_SRC_PATH = r"C:\Users\hj021\Desktop\OpenSW_SBOM_SCA\trivy-0.59.1"
TRIVY_EXE_PATH = os.path.join(TRIVY_SRC_PATH, "trivy.exe")
BASE_INSTALL_DIR = r"C:\Users\hj021\Desktop\OpenSW_SBOM_SCA"

# YARA 룰이 들어 있는 디렉토리 (모든 .yar/.yara 파일 로드)
YARA_RULES_DIR = r"C:\Users\hj021\Desktop\OpenSW_SBOM_SCA\yara_rule_mal"


def is_pypi_package_version(package_name, package_version=None):
    """
    PyPI에 package_name이 존재하고,
    (package_version이 주어지면) 해당 버전도 실제 releases에 존재하는지 확인
    """
    url = f"https://pypi.org/pypi/{package_name}/json"
    resp = requests.get(url)
    if resp.status_code != 200:
        return False

    try:
        data = resp.json()
    except:
        return False

    releases = data.get("releases", {})
    if not package_version:
        # 버전 지정이 없다면, 이름만 존재해도 True
        return True
    else:
        # 버전이 releases에 있어야 True
        return package_version in releases

def is_npm_package_version(package_name, package_version=None):
    """
    npm에 package_name이 존재하고,
    (package_version이 주어지면) 해당 버전도 "versions" 필드에 존재하는지 확인
    """
    url = f"https://registry.npmjs.org/{package_name}"
    resp = requests.get(url)
    if resp.status_code != 200:
        return False

    try:
        data = resp.json()
    except:
        return False

    all_versions = data.get("versions", {})
    if not package_version:
        # 버전 지정이 없다면, 이름만 존재해도 True (versions가 비어있지 않은지 확인해도 됨)
        return len(all_versions) > 0
    else:
        # package_version이 all_versions 안에 있어야 True
        return package_version in all_versions

def detect_package_manager(package_name, package_version=None):
    """
    1) npm(이름+버전) 먼저 검사
    2) PyPI(이름+버전) 검사
    둘 다 없으면 None
    """
    if is_npm_package_version(package_name, package_version):
        return "npm"
    elif is_pypi_package_version(package_name, package_version):
        return "pypi"
    else:
        return None

def detect_input():
    """
    - input.json / input.txt / 사용자 콘솔 입력
    - 여러 개면 첫 번째만
    """
    packages = []
    if os.path.exists("input.json"):
        with open("input.json", "r", encoding="utf-8") as f:
            packages = json.load(f)
    elif os.path.exists("input.txt"):
        with open("input.txt", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.strip().split()
                if parts:
                    package_name = parts[0]
                    package_version = parts[1] if len(parts) > 1 else None
                    pm = detect_package_manager(package_name, package_version)
                    if pm:
                        packages.append({
                            "package_manager": pm,
                            "package_name": package_name,
                            "package_version": package_version
                        })
    else:
        user_input = input("패키지명 및 버전을 입력하세요 (예: requests 2.26.0): ").strip()
        if user_input:
            parts = user_input.split()
            package_name = parts[0]
            package_version = parts[1] if len(parts) > 1 else None
            pm = detect_package_manager(package_name, package_version)
            if pm:
                packages.append({
                    "package_manager": pm,
                    "package_name": package_name,
                    "package_version": package_version
                })

    if not packages:
        return None
    return packages[0]

def get_install_dir_for_package(package_name, package_version=None):
    if package_version:
        folder_name = f"{package_name}-{package_version}"
    else:
        folder_name = package_name
    return os.path.join(BASE_INSTALL_DIR, folder_name)

def install_pypi_package(install_dir, package_name, package_version=None):
    pkg_str = package_name
    if package_version:
        pkg_str += f"=={package_version}"
    cmd = [
        sys.executable, "-m", "pip", "install",
        "--upgrade", "--target", install_dir, pkg_str
    ]
    print(f"[PyPI] 실행 명령어: {' '.join(cmd)}")
    try:
        subprocess.run(cmd, check=True)
    except subprocess.CalledProcessError:
        return False
    return True

def install_npm_package(install_dir, package_name, package_version=None):
    """
    여기서는 npm.cmd를 사용 (npm.cmd가 PATH에 있거나, 절대경로로 지정)
    """
    npm_cmd = "npm.cmd"  # 'where npm.cmd'로 확인해서 절대경로 확인함 -> r"C:\node-v22.14.0-win-x64\npm.cmd"
    pkg_str = package_name
    if package_version:
        pkg_str += f"@{package_version}"

    cmd = [npm_cmd, "install", pkg_str, "--prefix", install_dir]
    print(f"[NPM] 실행 명령어: {' '.join(cmd)}")
    try:
        subprocess.run(cmd, check=True)
    except subprocess.CalledProcessError:
        return False
    return True


## SBOM 생성 과정
def generate_sbom_with_syft(scan_path):
    """
    Syft를 사용해 SPDX(JSON) 포맷 SBOM을 메모리에 생성
    """
    cmd = [SYFT_EXE_PATH, "packages", scan_path, "-o", "spdx-json"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        sbom_data = json.loads(result.stdout)
        return sbom_data
    except (subprocess.CalledProcessError, json.JSONDecodeError):
        return None
    
    
def print_dependency_tree(package_map, dependencies_map, spdx_id, depth=0):
    """
    종속성 트리 재귀 출력
    """
    pkg = package_map.get(spdx_id, {})
    name = pkg.get("name", "UnknownName")
    if "C:\\" in name:
        return
    prefix = "  " * depth
    version = pkg.get("version", "UnknownVersion")
    print(f"{prefix}- {name} ({version})")
    if spdx_id in dependencies_map:
        # 자식 목록을 이름 순으로 정렬
        children = dependencies_map[spdx_id]
        children_sorted = sorted(children, key=lambda cid: package_map.get(cid, {}).get("name", "").lower())
        for child_id in children_sorted:
            print_dependency_tree(package_map, dependencies_map, child_id, depth + 1)


## SCA 생성 과정
def generate_sca_with_trivy(sbom_path):
    """
    Trivy를 사용해 SBOM 파일(sbom_path)을 입력으로 SCA JSON을 생성하여 반환
    (출력 파일은 임시로 생성됨)
    """
    sca_file = sbom_path.replace("sbom.json", "sca.json")
    cmd = [
        TRIVY_EXE_PATH, "sbom",
        sbom_path,
        "--format", "json",
        "--output", sca_file
    ]
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        with open(sca_file, "r", encoding="utf-8") as f:
            sca_data = json.load(f)
        return sca_data
    except Exception as e:
        print("Trivy SCA 생성 실패:", e)
        return None
#-------------------------------------------------------------------------------------

## pypi, npm 대시보드
def print_summary(sbom_info, sca_data):
    """
    간추린 최종 요약 출력:
      - 총 패키지 개수
      - SBOM 누락된 패키지 수
      - 총 발견된 취약점 개수
      - 업데이트 권장 패키지 개수
    """
    package_list = sbom_info["package_list"]
    total_packages = len(package_list)
    print("\n## Pypi, npm 대시보드")
    print(f"총 패키지 개수: {total_packages}")

    # requirements.txt가 BASE_INSTALL_DIR에 있다고 가정하고 누락된 패키지 확인
    req_file = os.path.join(BASE_INSTALL_DIR, "requirements.txt")
    missing = get_missing_sbom_packages(sbom_info, req_file)
    print(f"SBOM 누락된 패키지 수: {len(missing)}")

    vulnerabilities_by_pkg = parse_sca_info(sca_data)
    total_vulns = sum(len(v) for v in vulnerabilities_by_pkg.values())
    print(f"총 발견된 취약점 개수: {total_vulns}")

    # 업데이트 권장 패키지는 fixed_version이 "No fix available"이 아닌 경우로 판단
    update_recommendations = set()
    for pkg, vulns in vulnerabilities_by_pkg.items():
        for vuln in vulns:
            if vuln["fixed_version"] != "No fix available":
                update_recommendations.add(pkg)
                break
    print(f"업데이트 권장 패키지 개수: {len(update_recommendations)}")


## 상세 1_SBOM 분석 과정
def parse_sbom_info(sbom):
    """
    SBOM(dict)에서:
      - 패키지명, 버전, 라이선스, 해시, 배포자
      - 종속성 관계
    를 추출해 반환
    """
    packages = sbom.get("packages", [])
    relationships = sbom.get("relationships", [])
    package_list = []
    package_map = {}
    for pkg in packages:
        spdx_id = pkg.get("SPDXID", "UnknownID")
        name = pkg.get("name", "UnknownName")
        version = pkg.get("versionInfo", "UnknownVersion")
        license_info = pkg.get("licenseConcluded", "UnknownLicense")
        supplier = pkg.get("supplier", "UnknownSupplier")
        checksums = pkg.get("checksums", [])
        hash_value = checksums[0].get("checksumValue", "UnknownHash") if checksums else "UnknownHash"
        package_map[spdx_id] = {
            "spdx_id": spdx_id,
            "name": name,
            "version": version,
            "license": license_info,
            "hash_value": hash_value,
            "supplier": supplier
        }
        package_list.append(package_map[spdx_id])
    dependencies_map = {}
    for rel in relationships:
        rtype = rel.get("relationshipType", "").upper()
        if rtype == "DEPENDS_ON":
            parent_id = rel.get("spdxElementId")
            child_id = rel.get("relatedSpdxElement")
            if parent_id not in dependencies_map:
                dependencies_map[parent_id] = []
            dependencies_map[parent_id].append(child_id)
    all_children = set()
    for child_list in dependencies_map.values():
        for cid in child_list:
            all_children.add(cid)
    roots = [pid for pid in package_map.keys() if pid not in all_children]
    return {
        "package_list": package_list,
        "package_map": package_map,
        "dependencies_map": dependencies_map,
        "roots": roots
    }
    
## 상세 2_취약점 상세 과정_1
def get_attack_mapping(cve_id):
    """
    공격 방식 분석 (MITRE ATT&CK 데이터 활용 및 fallback)
    AttackAPI를 사용해 CVE와 연관된 기술을 검색하고,
    관련 정보가 없으면 cve.circl.lu API에서 CAPEC 정보를 반환 (예시)
    """
    try:
        # AttackAPI 사용
        attack = AttackAPI()
        techniques = attack.get_all_techniques()
        # description 또는 name에 cve_id가 포함되었으면 관련 기술로 간주
        related = [tech for tech in techniques if (cve_id in tech.get("description", "")) or (cve_id in tech.get("name", ""))]
        if related:
            return ", ".join([f"{tech['name']} ({tech['id']})" for tech in related])
        # fallback: cve.circl.lu API 사용하여 CAPEC 정보 추출
        url = f"https://cve.circl.lu/api/cve/{cve_id}"
        response = requests.get(url)
        if response.status_code == 200:
            cve_data = response.json()
            capec_entries = cve_data.get("capec", [])
            if capec_entries:
                return ", ".join(entry.get("name", "Unknown") for entry in capec_entries)
        return "정보 없음"
    except Exception as e:
        return "정보 없음"



## 상세 2_취약점 상세 과정_2
def parse_sca_info(sca_data):
    """
    sca_data에서 취약점 정보를 추출하여
    패키지별로 CVE ID, 심각도, 설명, 현재 설치된 버전, 해결 방법(패치된 최신 버전 추천), 
    CWE, 공격 기법 매핑을 정리한 dict를 반환
    """
    vulnerabilities_by_pkg = {}
    if not sca_data:
        return vulnerabilities_by_pkg
    for result in sca_data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            pkg = vuln.get("PkgName", "UnknownPackage")
            vulnerability = {
                "cve_id": vuln.get("VulnerabilityID", "N/A"),
                "severity": vuln.get("Severity", "UNKNOWN"),
                "description": vuln.get("Description", "No description available"),
                "fixed_version": vuln.get("FixedVersion", "No fix available"),
                "installed_version": vuln.get("InstalledVersion", "N/A"),
                "CweIDs": vuln.get("CweIDs", "N/A"),
                "attack_mapping": get_attack_mapping(vuln.get("VulnerabilityID", "N/A"))
            }
            vulnerabilities_by_pkg.setdefault(pkg, []).append(vulnerability)
    return vulnerabilities_by_pkg


## 상세 2_취약점 상세 과정_3
def print_sca_info(sca_data):
    """
    SCA 데이터에서 패키지별 취약점 상세 정보를 출력하고,
    CVE ID 클릭 시 NVD 또는 OSV 데이터베이스 링크(문구) 안내
    """
    vulnerabilities_by_pkg = parse_sca_info(sca_data)
    print("\n== 취약점 분석 결과 ==")
    if not vulnerabilities_by_pkg:
        print("취약점이 발견되지 않았습니다.")
        return
    for pkg, vulns in vulnerabilities_by_pkg.items():
        print(f"\n패키지: {pkg} - 취약점 개수: {len(vulns)}\n")
        for vuln in vulns:
            cve_id = vuln["cve_id"]
            severity = vuln["severity"]
            description = vuln["description"]
            fixed_version = vuln["fixed_version"]
            installed_version = vuln["installed_version"]
            CweIDs = vuln["CweIDs"]
            attack_mapping = vuln["attack_mapping"]
            if cve_id.startswith("CVE-"):
                link = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
            else:
                link = f"https://osv.dev/vulnerability/{cve_id}"
            print(f"CVE ID: {cve_id} (Severity: {severity})")
            print(f"  - 영향을 받는 패키지: {pkg}")
            print(f"  - 현재 설치된 버전: {installed_version}")
            print(f"  - 패치된 최신 버전 추천: {fixed_version}")
            print(f"  - CweIDs: {CweIDs}")
            print(f"  - 설명: {description}")
            print(f"  - 공격 기법 매핑: {attack_mapping}")
            print(f"  - 상세 정보: {link}\n")


def get_next_output_folder(base_dir):
    """base_dir 하위에 output_1, output_2, ... 폴더를 중복없이 생성 후 반환"""
    index = 1
    while True:
        folder_name = os.path.join(base_dir, f"output_{index}")
        if not os.path.exists(folder_name):
            os.makedirs(folder_name)
            return folder_name
        index += 1

## 상세 1_누락된 패키지 검증 절차
def get_missing_sbom_packages(sbom_info, requirements_path):
    """
    requirements.txt 파일과 SBOM의 패키지 목록을 비교하여
    누락된 패키지를 리스트로 반환
    """
    missing = []
    if os.path.exists(requirements_path):
        with open(requirements_path, "r", encoding="utf-8") as f:
            required = [line.split("==")[0].strip().lower() for line in f if line.strip() and not line.startswith("#")]
        found = {p['name'].lower() for p in sbom_info["package_list"]}
        for req in required:
            if req not in found:
                missing.append(req)
    return missing

## 상세 4_악성 코드 탐지 (문자열 검색) + YARA
def extract_snippet(line: str, start_idx: int, end_idx: int, radius: int = 30) -> str:
    """
    line 문자열에서 [start_idx, end_idx] 범위를 중심으로
    앞뒤 radius만큼을 잘라내어 반환.
    """
    begin = max(0, start_idx - radius)
    end = min(len(line), end_idx + radius)
    return line[begin:end].strip()

def detect_malicious_code(file_path):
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
            
        for idx, original_line in enumerate(lines, start=1):
            line = original_line.rstrip("\n")
            
            for func in dangerous_funcs:
                # 정규식으로 func를 찾음 (단어 경계 \b)
                pattern = re.compile(r"\b" + re.escape(func) + r"\b", re.IGNORECASE)
                matches = list(pattern.finditer(line))
                if matches:
                #if re.search(r"\b" + re.escape(func) + r"\b", line):
                    if func not in results["dangerous_functions"]:
                        results["dangerous_functions"].append(func)
                    if func not in results["dangerous_functions_lines"]:
                        results["dangerous_functions_lines"][func] = []
                    for m in matches:
                        snippet = extract_snippet(line, m.start(), m.end(), radius=30)
                        results["dangerous_functions_lines"][func].append({
                            "line": idx,
                            "code": snippet
                        })
            # 2) 난독화 키워드            
            for keyword in obfuscation_keywords:
                if keyword in line:
                    results["obfuscation_detected"] = True
                    # 여러 번 나올 수 있으므로, finditer를 써도 됨
                    # 여기서는 첫 발견만 추출 (원하면 전부 반복)
                    match_idx = line.lower().find(keyword.lower())
                    snippet = extract_snippet(line, match_idx, match_idx+len(keyword), radius=30)
                    results["obfuscation_lines"].append({
                        "line": idx,
                        "code": snippet,
                        "keyword": keyword
                    })
            # 3) 하드코딩된 API 키
            # re.IGNORECASE 옵션으로 대소문자 무시
            key_pattern = re.compile(api_key_pattern, re.IGNORECASE)
            key_matches = list(key_pattern.finditer(line))
            if key_matches:
                results["hardcoded_api_keys"] = True
                for km in key_matches:
                    snippet = extract_snippet(line, km.start(), km.end(), radius=30)
                    results["hardcoded_api_lines"].append({
                        "line": idx,
                        "code": snippet
                    })
        # 4) 파일명 의심            
        suspicious_patterns = ["setup.py", "install.py", "bootstrap.py", "update.py", "upgrade.py", "config_backup.py"]
        lowered_path = file_path.lower()
        for pattern in suspicious_patterns:
            if pattern in lowered_path:
                results["details"] += f"의심스러운 파일명: {pattern}\n"
        # 5) 위험도 메시지        
        for func in results["dangerous_functions"]:
            if func == "exec":
                results["details"] += f'"{func}()" 함수 포함 → 위험도 90%\n'
            elif func == "eval":
                results["details"] += f'"{func}()" 함수 포함 → 동적 코드 실행 위험, 위험도 80%\n'
            elif func == "subprocess.Popen":
                results["details"] += f'"{func}()" 함수 포함 → 백도어 가능성 85%\n'
            else:
                results["details"] += f'"{func}()" 함수 포함 → 위험도 미정\n'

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
            for string_match in match.strings:
                string_id = string_match.identifier
                for instance in string_match.instances:
                    offset = instance.offset
                    matched_data = instance.matched_data
                    line_num = offset_to_line(file_path, offset)
                    results["match_details"].append({
                        "rule": rule_name,
                        "offset": offset,
                        "line_num": line_num,
                        "string_id": string_id,
                        "matched_data": matched_data
                    })
            results["yara_matches"].append(rule_name)
    except Exception as e:
        results["error"] = str(e)
    return results

def offset_to_line(file_path, offset):
    with open(file_path, 'rb') as f:
        data = f.read(offset)
        line_num = data.count(b'\n') + 1
    return line_num


## 상세 4_Typosquatting / Dependency Confusion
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

def check_dependency_confusion_with_lineinfo(internal_deps_file):
    results = []
    if not os.path.exists(internal_deps_file):
        return results
    internal_keywords = {"private", "internal", "corp", "enterprise", "inhouse"}
    trusted_distributors = {"Official", "TrustedOrg", "PyPI", "InternalRepo"}
    with open(internal_deps_file, "r", encoding="utf-8") as f:
        lines = f.readlines()
    for idx, line in enumerate(lines, start=1):
        line_strip = line.strip()
        if not line_strip or line_strip.startswith("#"):
            continue
        parts = [p.strip() for p in line_strip.split(",")]
        if len(parts) >= 2:
            name = parts[0].lower()
            distributor = parts[1]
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


###############################################################################
if __name__ == "__main__":
    print("## 패키지 설치 과정")
    package_info = detect_input()
    if not package_info:
        print("입력된 패키지가 없습니다. 프로그램을 종료합니다.")
        sys.exit(1)
    print(f"입력받은 패키지: {package_info}")

    package_manager = package_info["package_manager"]
    package_name = package_info["package_name"]
    package_version = package_info["package_version"]

    install_dir = get_install_dir_for_package(package_name, package_version)
    if os.path.exists(install_dir):
        print(f"이미 존재하는 폴더 삭제: {install_dir}")
        shutil.rmtree(install_dir, ignore_errors=True)
    os.makedirs(install_dir, exist_ok=True)

    success = False
    if package_manager == "pypi":
        print(f"[PYPI] '{package_name}' 패키지 설치 중...")
        success = install_pypi_package(install_dir, package_name, package_version)
    elif package_manager == "npm":
        print(f"[NPM] '{package_name}' 패키지 설치 중...")
        success = install_npm_package(
            install_dir, 
            package_name, 
            package_version
        )

    else:
        print("지원되지 않는 패키지 매니저입니다.")
        sys.exit(1)

    if not success:
        print("패키지 설치에 실패했습니다.")
        sys.exit(1)
    print(f"패키지가 설치된 디렉토리: {install_dir}")
    
    ## SBOM 생성 과정
    print("\n## SBOM 생성 과정")
    print("[Syft] SBOM 생성 (SPDX JSON)...")
    # SBOM 스캔 대상: install_dir
    sbom = generate_sbom_with_syft(install_dir)
    if sbom is None:
        print("SBOM 생성에 실패했습니다.")
        sys.exit(1)
    sbom_info = parse_sbom_info(sbom)
    # BASE_INSTALL_DIR 아래에 output 폴더 생성
    output_folder = get_next_output_folder(BASE_INSTALL_DIR)
    sbom_file = os.path.join(output_folder, "sbom.json")
    with open(sbom_file, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=4, ensure_ascii=False)
    print(f"SBOM 파일이 '{BASE_INSTALL_DIR}' 아래의 '{os.path.basename(output_folder)}' 폴더에 저장되었습니다: {sbom_file}")

    ## SCA 생성 과정
    print("\n## SCA 생성 과정")
    print("[Trivy] SCA (취약점 분석) 진행 중...")
    sca_data = generate_sca_with_trivy(sbom_file)
    if sca_data is None:
        print("SCA 생성에 실패했습니다.")
    else:
        summary_vulns = parse_sca_info(sca_data)
        total_vulns = sum(len(v) for v in summary_vulns.values())
        print(f"총 {total_vulns}개의 취약점이 발견되었습니다.")
        
    print("--------------------------------------------------------------")
#----------------------------------------------------------------------
        
    ## Pypi, npm 대시보드 출력
    print_summary(sbom_info, sca_data)

    ## 상세_1 SBOM 상세 출력
    print("\n## 상세_1 SBOM 상세 출력")
    print("\n= 패키지 정보 =")
    for p in sbom_info["package_list"]:
        if "C:\\" in p["name"]:
            continue
        print(f"SPDXID: {p['spdx_id']}")
        print(f" - 패키지명: {p['name']}")
        print(f" - 버전: {p['version']}")
        print(f" - 라이선스: {p['license']}")
        print(f" - 해시값: {p['hash_value']}")
        print(f" - 배포자(공급자): {p['supplier']}")
        print()
    print("== 패키지 종속성 트리 ==")
    if not sbom_info["roots"]:
        print(" (의존성 트리를 찾지 못했습니다.)")
    else:
        for r in sbom_info["roots"]:
            print_dependency_tree(sbom_info["package_map"], sbom_info["dependencies_map"], r)

    ## 상세_2 취약점 상세 출력
    print("\n## 상세_2 취약점 상세 출력")
    if sca_data is not None:
        print_sca_info(sca_data)
    else:
        print("취약점 상세 정보가 없습니다.")

## 상세 4_악성 코드 탐지
    print("\n문자열 기반 악성 코드 탐지 결과:")
    
    py_files = glob.glob(os.path.join(install_dir, "**", "*.py"), recursive=True)
    js_files = glob.glob(os.path.join(install_dir, "**", "*.js"), recursive=True)
    ts_files = glob.glob(os.path.join(install_dir, "**", "*.ts"), recursive=True)
    cjs_files = glob.glob(os.path.join(install_dir, "**", "*.cjs"), recursive=True)
    mjs_files = glob.glob(os.path.join(install_dir, "**", "*.mjs"), recursive=True)
    json_files = glob.glob(os.path.join(install_dir, "**", "*.json"), recursive=True)
    
    all_files = py_files + js_files + ts_files + cjs_files + mjs_files + json_files

    if not all_files:
        print("분석할 Python/JavaScript/TypeScript 파일이 없습니다.")
    else:
        for file_path in all_files:
            # 문자열 기반 탐지
            str_result = detect_malicious_code(file_path)

            # 편의 변수에 할당
            dangerous_funcs = str_result["dangerous_functions"]
            obfuscation_detected = str_result["obfuscation_detected"]
            hardcoded_api_keys = str_result["hardcoded_api_keys"]
            details = str_result.get("details", "")

            # 하나라도 탐지된 항목이 있으면 출력
            has_any_string_result = (
                dangerous_funcs or obfuscation_detected or hardcoded_api_keys or details
            )

            if has_any_string_result:
                print(f"\n-파일명:  {file_path}")

                # (1) 위험한 함수
                if dangerous_funcs:
                    print("- 위험한 함수 감지됨:")
                    for func in dangerous_funcs:
                        lines_info = str_result["dangerous_functions_lines"].get(func, [])
                        for info in lines_info:
                            print(f"  함수 '{func}' (Line {info['line']}): {info['code']}")

                # (2) YARA 룰 분석 (위험 함수 출력 후, YARA 출력)
                yara_result = detect_malicious_code_with_yara(file_path, YARA_RULES_DIR)
                if yara_result["error"]:
                    print(f"- YARA 분석 오류: {yara_result['error']}")
                elif yara_result["yara_matches"]:
                    print("- YARA 룰 매칭 감지:")
                    print(f"  탐지된 룰: {', '.join(yara_result['yara_matches'])}")
                    for detail in yara_result["match_details"]:
                        print(f"  Rule: {detail['rule']}, \n  Line: {detail['line_num']}, \n  Offset: {detail['offset']}")
                        print(f"  String ID: {detail['string_id']}, \n  Matched Data: {detail['matched_data']}\n")
                else:
                    print("- YARA 분석 결과: 이상 없음.")

                # (3) 난독화 감지
                if obfuscation_detected:
                    print("- 난독화 코드 감지됨:")
                    for item in str_result["obfuscation_lines"]:
                        print(f"  Line {item['line']} (keyword: {item['keyword']}): {item['code']}")

                # (4) 하드코딩된 API 키
                if hardcoded_api_keys:
                    print("- 하드코딩된 API 키 감지됨:")
                    for item in str_result["hardcoded_api_lines"]:
                        print(f"  Line {item['line']}: {item['code']}")

                # (5) 기타 상세 메시지
                if details:
                    print("- 상세 메시지: ")
                    print(details)

            else:
                # 문자열 기반에선 아무것도 없으나, YARA만 매칭될 수도 있으므로
                # 별도 if문에서 YARA를 검사
                yara_result = detect_malicious_code_with_yara(file_path, YARA_RULES_DIR)
                if yara_result["error"]:
                    print(f"\nYARA 분석 대상: {file_path}")
                    print("- YARA 분석 오류:", yara_result["error"])
                elif yara_result["yara_matches"]:
                    # 문자열 기반은 없었지만 YARA만 매칭된 경우
                    print(f"\n악성 코드 탐지 대상: {file_path}")
                    print("문자열 기반 악성 코드 탐지 결과: 이상 없음.")
                    print("- YARA 룰 매칭 감지:")
                    print(f"  탐지된 룰: {', '.join(yara_result['yara_matches'])}")
                    for detail in yara_result["match_details"]:
                        print(f"  Rule: {detail['rule']},\n  Line: {detail['line_num']},\n  Offset: {detail['offset']}")
                        print(f"  String ID: {detail['string_id']},\n  Matched Data: {detail['matched_data']}")
                # 아무 항목도 없으면 완전히 출력 생략

    # Typosquatting 공격 탐지
    requirements_path = os.path.join(BASE_INSTALL_DIR, "requirements.txt")
    typo_results = run_typosquatting_check(requirements_path)
    print("\nTyposquatting 공격 탐지 결과:")
    if typo_results:
        for res in typo_results:
            print(f"- 파일 명 : {requirements_path}")
            print(f"- Line {res['line']}: {res['pkg_line']} → '{res['typo_pkg']}' (유사도: {res['similarity']:.2f}) vs 정식 '{res['official_pkg']}'")
    else:
        print("- Typosquatting 공격 의심 없음")
        

    # Dependency Confusion 위험도 평가 (내부 종속성 정보)
    internal_deps_file = os.path.join(BASE_INSTALL_DIR, "internal_deps.txt")
    confusion_results = check_dependency_confusion_with_lineinfo(internal_deps_file)
    print("\nDependency Confusion 위험도 평가 결과:")
    if confusion_results:
        for item in confusion_results:
            print(f"- Line {item['line']}: {item['raw_line']}")
            print(f"- 패키지: {item['dependency']}, \n- 배포자: {item['distributor']}")
            print(f"- 위험: {item['risk']}")
    else:
        print("- Dependency Confusion 위험 없음")
