"""패키지 해시 기반 분석 결과 캐싱 회귀 테스트.

실제 Trivy/SBOM 생성 없이, 캐시 적중 시 무거운 분석 경로(SBOM 생성/SCA/malware 스캔)를
완전히 건너뛰고 캐시된 결과를 그대로 재사용하는지만 검증한다. 캐시 미적중 경로(실제 분석)는
Trivy/syft 바이너리가 필요해 이 테스트 범위 밖이다 — _package_cache_key()의 식별자 설계와
적중 시 동작만 검증한다.
"""

import json

from app.workers import tasks as tasks_module
from tests.conftest import FakeRedis


def test_package_cache_key_is_deterministic_and_version_sensitive():
    k1 = tasks_module._package_cache_key("pypi", "requests", "2.26.0")
    k2 = tasks_module._package_cache_key("pypi", "requests", "2.26.0")
    k3 = tasks_module._package_cache_key("pypi", "requests", "2.31.0")
    k4 = tasks_module._package_cache_key("npm", "requests", "2.26.0")

    assert k1 == k2  # 같은 입력이면 항상 같은 키
    assert k1 != k3  # 버전이 다르면 다른 키 (기존 버그: 이름만으로 캐시 키를 잡았음)
    assert k1 != k4  # 패키지 매니저가 다르면 다른 키
    assert k1.startswith("pkg_analysis:")


def test_package_analysis_task_reuses_cached_result_without_reanalyzing(monkeypatch):
    fake = FakeRedis()
    monkeypatch.setattr(tasks_module, "_get_redis", lambda: fake)

    cached_result = {
        "sbom": {"sbom_path": "/fake/sbom.json"},
        "sca": {"Results": []},
        "malicious_code": [],
        "typosquatting": [],
        "dependency_confusion": [],
    }
    cache_key = tasks_module._package_cache_key("pypi", "requests", "2.26.0")
    fake.set(cache_key, json.dumps(cached_result))

    # 캐시 적중 시 이 함수들이 절대 호출되지 않아야 한다는 것까지 같이 검증한다.
    import app.services.malware as malware_module
    import app.services.sbom as sbom_module
    import app.services.sca as sca_module

    def _boom(*args, **kwargs):
        raise AssertionError("캐시 적중인데 무거운 분석 경로가 호출됨")

    monkeypatch.setattr(sbom_module, "generate_sbom_for_package", _boom)
    monkeypatch.setattr(sca_module, "analyze_sca_for_package", _boom)
    monkeypatch.setattr(malware_module, "scan_directory_for_malware", _boom)

    result = tasks_module.package_analysis_task.apply(args=("pypi", "requests", "2.26.0")).get()

    assert result["success"] is True
    assert result["cached"] is True
    assert result["result"] == cached_result


def test_package_analysis_task_cache_hit_does_not_require_package_installed(monkeypatch, tmp_path):
    # 캐시 적중이면 os.path.exists(package_path) 체크 자체를 안 거치므로, 패키지가
    # 디스크에 설치돼 있지 않아도(= install_package_task를 안 돌렸어도) 성공해야 한다.
    fake = FakeRedis()
    monkeypatch.setattr(tasks_module, "_get_redis", lambda: fake)
    monkeypatch.chdir(tmp_path)  # cwd에 패키지 설치 폴더가 전혀 없는 상태

    cache_key = tasks_module._package_cache_key("npm", "left-pad", "1.3.0")
    fake.set(cache_key, json.dumps({"sbom": {}, "sca": {}, "malicious_code": [], "typosquatting": [], "dependency_confusion": []}))

    result = tasks_module.package_analysis_task.apply(args=("npm", "left-pad", "1.3.0")).get()
    assert result["success"] is True
    assert result["cached"] is True
