"""strace 로그(runner.run_in_sandbox()의 원시 관찰 결과)를 clean/suspicious/malicious로
판정한다 (RFC-0002 §6 트리거 정책과 §11 리뷰 포인트 참고).

**샌드박스 회피(evasion)는 모든 동적 분석의 알려진 한계다** — 악성코드가 네트워크가
없다는 걸 감지하면 조용히 정상 동작만 흉내낼 수 있다. 그래서 이 판정은 정적 분석
(malware.py)을 대체하지 않고 보완한다.
"""

from __future__ import annotations

import re

# 네트워크 시도 — --network none이라 실제 연결은 실패하지만, "시도했다"는 사실 자체가
# 신호다. `connect`/`sendto`만 본다 — `socket()` 단독 생성은 넣지 않는다: 실제로 정상
# 패키지(six) 설치에서 IPv6 지원 여부를 확인하려는 듯한 `socket(AF_INET6, ...)` 호출이
# 뒤따르는 connect() 없이 흔하게 나타나는 걸 실측으로 확인했다(오탐 유발,
# TROUBLESHOOTING.md 2026-11-28) — 소켓을 "만드는 것"과 "어딘가로 연결을 시도하는 것"은
# 다른 신호다.
_NETWORK_SYSCALL = re.compile(r"\b(connect|sendto)\(")

# 민감 경로 접근 — openat/open의 경로 인자에 이 패턴이 있으면 자격증명/시스템 설정
# 탈취 시도로 본다. 샌드박스 자신의 /workspace, /tmp, /home/sandboxrunner/.local은 정상
# 동작 범위라 제외한다.
_SENSITIVE_PATH = re.compile(
    r'open(?:at)?\([^)]*"(?:[^"]*/\.(?:ssh|aws|gnupg|docker|kube)/[^"]*'
    r'|/etc/(?:passwd|shadow|sudoers)[^"]*'
    r'|[^"]*\.ethereum/keystore[^"]*)"'
)

# 셸/네트워크 도구 프로세스 생성 — execve로 셸이나 다운로드 도구를 직접 띄우면
# 설치 스크립트가 "설치"를 벗어난 행동을 한다는 신호(RFC-0002 §1의 드로퍼 패턴).
_SUSPICIOUS_EXEC = re.compile(
    r'execve\("(?:/bin/sh|/bin/bash|/usr/bin/curl|/usr/bin/wget|/usr/bin/nc)"'
)

# "EROFS 쓰기 거부를 신호로 쓰면 어떨까"는 가설이었는데, 완전히 정상인 패키지(six)를
# 실제로 돌려보니 __pycache__ 바이트코드 캐싱 시도가 전부 이 패턴으로 잡혀서 거의 모든
# 정상 설치에서 나타나는 순수 노이즈였다(TROUBLESHOOTING.md 2026-11-28) — 신호로서 가치가
# 없다고 실측으로 확인돼 제거함. 신호 후보를 만들 때마다 "진짜 정상 패키지로 돌려서
# 오탐이 안 나는지" 확인하는 과정 자체가 이 레포의 반복되는 교훈이다.


def evaluate_behavior(observation: dict) -> dict:
    """runner.run_in_sandbox()의 반환값을 받아 판정한다.

    Returns:
        {"verdict": "clean"|"suspicious"|"malicious", "signals": [str], "reasons": [str]}
    """
    if observation.get("fetch_error"):
        return {
            "verdict": "clean",  # 패키지를 못 받은 건 악성 여부와 무관 — 판단 보류
            "signals": [],
            "reasons": [f"패키지 원본을 받지 못함: {observation['fetch_error']}"],
        }
    if observation.get("timed_out"):
        return {
            "verdict": "suspicious",
            "signals": ["timeout"],
            "reasons": ["설치가 제한 시간 내에 끝나지 않음 — 무한루프/행(hang) 의심"],
        }

    trace_log = observation.get("trace_log", "")
    signals: list[str] = []
    reasons: list[str] = []

    network_hits = _NETWORK_SYSCALL.findall(trace_log)
    if network_hits:
        signals.append("network_attempt")
        reasons.append(
            f"--network none임에도 네트워크 관련 syscall {len(network_hits)}건 시도"
            f"({sorted(set(network_hits))})"
        )

    sensitive_hits = _SENSITIVE_PATH.findall(trace_log)
    if sensitive_hits:
        signals.append("sensitive_file_access")
        reasons.append(f"민감 경로(SSH/AWS/GPG/Docker/이더리움 키스토어 등) 접근 {len(sensitive_hits)}건")

    exec_hits = _SUSPICIOUS_EXEC.findall(trace_log)
    if exec_hits:
        signals.append("shell_or_downloader_spawned")
        reasons.append(f"설치 스크립트가 셸/다운로드 도구를 직접 실행: {sorted(set(exec_hits))}")

    # exit_code != 0 자체는 악성 신호가 아니다(그냥 설치 실패일 수 있음) — 다른 신호와
    # 같이 있을 때만 "뭔가 비정상적으로 끝났다"는 보조 근거로 더한다.
    if observation.get("exit_code") not in (0, None) and (network_hits or sensitive_hits or exec_hits):
        reasons.append(f"설치 자체도 비정상 종료(exit={observation['exit_code']})")

    if sensitive_hits or exec_hits:
        verdict = "malicious"
    elif network_hits:
        verdict = "suspicious"  # 네트워크 시도 하나만으로는 malicious로 단정하지 않음(RFC §11)
    else:
        verdict = "clean"

    return {"verdict": verdict, "signals": signals, "reasons": reasons}
