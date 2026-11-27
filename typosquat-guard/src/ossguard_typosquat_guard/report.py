"""OSSGuard 마이페이지로 스캔 결과를 보고한다 (선택 기능 — URL/토큰이 없으면 아무 일도 안 한다).

CI 환경(GitHub Actions)이면 커밋/브랜치/실행 링크를 환경변수에서 자동으로 채워 보낸다.
리포팅이 실패해도 예외를 던지지 않는다 — 머지 차단 여부(종료 코드)는 탐지 결과에만 달려 있고,
리포팅은 부가 기능이기 때문이다.
"""

from __future__ import annotations

import os
import sys


def _detect_ci_metadata() -> dict:
    """GitHub Actions 환경변수에서 커밋/브랜치/실행 링크를 뽑는다. CI가 아니면 전부 None."""
    sha = os.environ.get("GITHUB_SHA")
    branch = os.environ.get("GITHUB_REF_NAME")

    run_url = None
    server = os.environ.get("GITHUB_SERVER_URL")
    repo = os.environ.get("GITHUB_REPOSITORY")
    run_id = os.environ.get("GITHUB_RUN_ID")
    if server and repo and run_id:
        run_url = f"{server}/{repo}/actions/runs/{run_id}"

    return {"commit_sha": sha, "branch": branch, "ci_run_url": run_url}


def report_snapshot(result: dict, report_url: str | None, report_token: str | None, tool_version: str) -> None:
    if not report_url or not report_token:
        return

    try:
        import httpx

        verdict = "BLOCK" if result.get("findings") else "PASS"
        payload = {
            "check_name": "typosquatting",
            "verdict": verdict,
            # banned_count가 "의심 패키지 수"를 집계하도록 findings를 banned 자리에도 싣는다 —
            # 마이페이지 히스토리의 금지/검토 건수 표시는 체크 종류를 가리지 않는다.
            "result": {**result, "banned": result.get("findings", [])},
            "tool_version": tool_version,
            **_detect_ci_metadata(),
        }
        httpx.post(
            report_url,
            headers={"Authorization": f"Bearer {report_token}"},
            json=payload,
            timeout=10,
        )
    except Exception as e:
        print(f"[경고] 결과 보고 실패 (머지 차단 여부에는 영향 없음): {e}", file=sys.stderr)
