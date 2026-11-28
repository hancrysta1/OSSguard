"""Docker + seccomp 기반 격리 환경에서 패키지 설치 스크립트를 실제로 실행해 행동을 관찰한다.

RFC-0002(docs/RFC-0002-sandbox-worker.md) §4/§5/§6의 MVP 결정을 구현한다:
`--network none` + `--cap-drop=ALL` + `--security-opt=no-new-privileges` + 리소스 제한 +
읽기 전용 루트FS. strace로 syscall을 기록해서, `--network none` 때문에 실제 연결은
실패해도 "시도했다"는 사실 자체는 잡는다 — 실제로 확인함:
    connect(3, ..., sin_addr=inet_addr("1.2.3.4")}, 16) = -1 ENETUNREACH
처럼 실패해도 strace 로그에는 그대로 남는다.

**네트워크 없이 어떻게 패키지를 설치하는가**: "패키지 바이트를 받는 것"과 "그 패키지의
설치 스크립트를 실행하는 것"을 분리한다. 전자(등록소 API로 원본 아카이브를 그대로
내려받기)는 신뢰된 코드(`requests`)만 쓰고, pip/npm은 전혀 실행하지 않는다 — sdist의
`setup.py`가 `pip download`/`egg_info` 단계에서 몰래 실행되는 pip의 알려진 함정을
원천적으로 피한다. 받은 아카이브 파일 하나만 읽기 전용으로 샌드박스에 마운트하고,
그 안에서(네트워크 없이) 로컬 파일 설치만 수행한다 — 이 지점에서만 대상 패키지의
코드가 실행된다.

**중요한 운영 전제(RFC-0002 §10)**: 이 모듈이 실제로 배포될 때는 메인 OSSGuard
backend/worker와 호스트가 분리되어야 한다. 이 함수가 호스트 Docker 데몬에게 컨테이너를
띄워달라고 요청하는 구조라(`docker` CLI 호출), 이 프로세스가 돌아가는 호스트 자체가
격리 대상이어야 한다 — 메인 플랫폼 호스트와 같으면 샌드박스 탈출이 곧 전체 플랫폼
침해로 이어진다.

**증거 조작(anti-forensics) 대응**: strace 로그를 `-o 파일`로 쓰지 않는다 — 샌드박스
안의(악성) 프로세스가 자기 trace 로그 파일을 직접 지울 수 있다는 걸 실제로 테스트해서
확인했다(TROUBLESHOOTING.md 2026-11-28). 대신 strace가 자기 stderr(= 호스트가 파이프로
직접 캡처하는 스트림, 샌드박스 프로세스가 접근 불가)에 쓰게 둔다.
"""

from __future__ import annotations

import os
import subprocess
import tempfile

SANDBOX_IMAGE = "ossguard-sandbox:latest"
# 60초: 컨테이너 기동/종료 자체의 기본 오버헤드만 실측해보니 Docker Desktop(Mac)에서
# `echo hello`처럼 아무것도 안 하는 경우도 9~14초가 걸렸다(--network none 유무는 무관 —
# 둘 다 비슷하게 느림, VM 기반 Docker Desktop 아키텍처의 특성으로 보임). 네이티브 Linux
# Docker 호스트(실제 배포 타깃)에서는 이보다 빠를 가능성이 높지만, 느린 쪽을 기준으로
# 여유를 둔다. 30초였던 최초 기본값은 이 오버헤드만으로 타임아웃될 수 있어 실제로 겪은
# 뒤 60초로 올렸다(TROUBLESHOOTING.md 2026-11-28).
DEFAULT_TIMEOUT_SECONDS = 60
MEMORY_LIMIT = "256m"
CPU_LIMIT = "0.5"
TMPFS_SIZE = "64m"
FETCH_TIMEOUT_SECONDS = 30

_STRACE_FILTER = "trace=network,file,process"
_EXIT_MARKER = "__OSSGUARD_EXIT_CODE__"


def _fetch_package_archive(
    package_manager: str, package_name: str, package_version: str, dest_dir: str
) -> str:
    """등록소 API에서 메타데이터만 조회해 원본 아카이브(.whl/.tar.gz/.tgz)를 바이트
    그대로 내려받는다. pip/npm 커맨드를 전혀 안 써서 이 단계에서는 대상 패키지의 어떤
    코드도 실행되지 않는다 — `httpx`(이 레포가 이미 쓰는 HTTP 클라이언트)만 쓴다."""
    import httpx

    if package_manager == "pypi":
        meta = httpx.get(
            f"https://pypi.org/pypi/{package_name}/{package_version}/json",
            timeout=FETCH_TIMEOUT_SECONDS,
        ).json()
        releases = meta["urls"]
        if not releases:
            raise ValueError(f"{package_name}=={package_version}에 대한 배포 파일이 없음")
        chosen = next((r for r in releases if r["packagetype"] == "bdist_wheel"), releases[0])
        url, filename = chosen["url"], chosen["filename"]
    elif package_manager == "npm":
        meta = httpx.get(
            f"https://registry.npmjs.org/{package_name}/{package_version}",
            timeout=FETCH_TIMEOUT_SECONDS,
        ).json()
        url = meta["dist"]["tarball"]
        filename = url.rsplit("/", 1)[-1]
    else:
        raise ValueError(f"지원하지 않는 package_manager: {package_manager}")

    resp = httpx.get(url, timeout=FETCH_TIMEOUT_SECONDS, follow_redirects=True)
    resp.raise_for_status()
    dest_path = os.path.join(dest_dir, filename)
    with open(dest_path, "wb") as f:
        f.write(resp.content)
    return filename


def _install_command(package_manager: str, archive_filename: str) -> str:
    """샌드박스 안(비root, /workspace, 네트워크 없음)에서 로컬 아카이브로만 설치한다
    (RFC-0002 §5: 설치 스크립트 실행만 관찰 대상). npm은 기본값으로 pre/postinstall
    훅을 실행하므로 `--ignore-scripts`를 일부러 안 준다 — 그게 관찰하려는 대상이다."""
    archive_path = f"/workspace/input/{archive_filename}"
    if package_manager == "pypi":
        return f"pip install --user --no-index --no-deps --disable-pip-version-check {archive_path}"
    if package_manager == "npm":
        return f"npm install {archive_path} --prefix /workspace --no-audit --no-fund"
    raise ValueError(f"지원하지 않는 package_manager: {package_manager}")


def run_in_sandbox(
    package_manager: str,
    package_name: str,
    package_version: str,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> dict:
    """격리된 컨테이너에서 패키지 설치를 strace로 감싸 실행하고, 원시 관찰 결과를 돌려준다.

    판정은 여기서 안 한다 — `behavior_rules.evaluate_behavior()`가 이 결과를 해석한다.
    이 함수는 "무슨 일이 있었는지"만 기록한다.

    Returns:
        {"exit_code": int|None, "trace_log": str, "timed_out": bool, "fetch_error": str|None}
    """
    with tempfile.TemporaryDirectory(prefix="ossguard-sandbox-input-") as input_dir:
        try:
            archive_filename = _fetch_package_archive(
                package_manager, package_name, package_version, input_dir
            )
        except Exception as e:
            return {
                "exit_code": None,
                "trace_log": "",
                "timed_out": False,
                "fetch_error": str(e),
            }

        install_cmd = _install_command(package_manager, archive_filename)
        # `-o` 파일로 로그를 안 쓴다 — 샌드박스 안의 프로세스가 자기 trace 로그 파일을
        # 직접 지울 수 있다는 걸 실제로 테스트해서 확인했다(TROUBLESHOOTING.md 2026-11-28,
        # "증거 조작" 항목). `-o` 없이 두면 strace가 자기 자신의 stderr(= 이 컨테이너의
        # stderr = 호스트가 파이프로 직접 캡처하는 스트림)에 쓰는데, 샌드박스 프로세스는
        # 그 스트림 자체에 접근할 수 없어 지울 수 없다 — 재현 테스트로 증거 보존 확인됨.
        shell_script = f"strace -f -e {_STRACE_FILTER} {install_cmd}; echo {_EXIT_MARKER}=$?"

        docker_cmd = [
            "docker", "run", "--rm",
            "--network", "none",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            f"--memory={MEMORY_LIMIT}",
            f"--cpus={CPU_LIMIT}",
            "--pids-limit", "64",
            "--read-only",
            f"--tmpfs=/tmp:rw,size={TMPFS_SIZE}",
            # uid/gid/mode를 안 주면 tmpfs가 root:root로 마운트돼, Dockerfile.sandbox의
            # 비root 사용자(sandboxrunner, uid 10001)가 `pip install --user`로 자기 홈
            # 아래 디렉터리(~/.local)를 못 만든다 — 실제로 Permission denied로 재현/확인
            # 후 고침(TROUBLESHOOTING.md 2026-11-28).
            f"--tmpfs=/home/sandboxrunner:rw,size={TMPFS_SIZE},uid=10001,gid=10001,mode=0755",
            "-v", f"{input_dir}:/workspace/input:ro",
            SANDBOX_IMAGE,
            shell_script,
        ]

        try:
            proc = subprocess.run(
                docker_cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            return {"exit_code": None, "trace_log": "", "timed_out": True, "fetch_error": None}

        # strace의 trace 로그는 stderr에, install 커맨드 자신의 출력은 stdout에 섞여
        # 나온다(pip/npm이 stderr에도 뭔가 쓸 수 있지만, behavior_rules.py는 특정
        # syscall 패턴만 찾으므로 섞여도 문제 없음) — 종료 코드만 stdout 마커로 구분.
        exit_code = None
        for line in proc.stdout.splitlines():
            if line.startswith(f"{_EXIT_MARKER}="):
                try:
                    exit_code = int(line.split("=", 1)[1])
                except ValueError:
                    pass

        return {
            "exit_code": exit_code,
            "trace_log": proc.stderr,
            "timed_out": False,
            "fetch_error": None,
        }
