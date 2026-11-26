#!/usr/bin/env python3
"""GitHub OAuth 없이 마이페이지 화면을 검증하기 위한 가짜 데이터 시드 스크립트.

가짜 User 1명 + ConnectedRepo 1개 + 최근 30일치 ScanSnapshot을 만들고,
그 User로 로그인한 것처럼 쓸 수 있는 JWT를 출력한다.

사용법:
    python tools/seed_demo_data.py

출력된 토큰을 프론트엔드 devtools 콘솔에서 아래처럼 주입하면 /mypage를
로그인 없이 그대로 확인할 수 있다:
    localStorage.setItem("ossguard-auth", JSON.stringify({token: "<출력된 토큰>", user: {...}}))
"""

from __future__ import annotations

import json
import os
import random
import sys
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.db.database import SessionLocal, init_db  # noqa: E402
from app.db.models import ConnectedRepo, ScanSnapshot, User  # noqa: E402
from app.utils.auth import create_access_token, generate_ci_token, hash_ci_token, hash_password  # noqa: E402

VERDICTS = ["PASS", "PASS", "PASS", "REVIEW", "REVIEW", "BLOCK"]  # PASS가 가장 흔하게
DEMO_EMAIL = "demo@ossguard.local"


def main() -> int:
    init_db()
    db = SessionLocal()

    try:
        user = db.query(User).filter(User.email == DEMO_EMAIL).first()
        if not user:
            user = User(email=DEMO_EMAIL, password_hash=hash_password("demo-password-not-real"))
            db.add(user)
            db.commit()
            db.refresh(user)

        repo = (
            db.query(ConnectedRepo)
            .filter(ConnectedRepo.user_id == user.id, ConnectedRepo.full_name == "demo-org/demo-repo")
            .first()
        )
        if not repo:
            raw_token = generate_ci_token()
            repo = ConnectedRepo(
                user_id=user.id,
                full_name="demo-org/demo-repo",
                token_hash=hash_ci_token(raw_token),
                token_prefix=raw_token[:9],
                expires_at=datetime.utcnow() + timedelta(days=90),
            )
            db.add(repo)
            db.commit()
            db.refresh(repo)

        existing = db.query(ScanSnapshot).filter(ScanSnapshot.repo_id == repo.id).count()
        if existing == 0:
            now = datetime.utcnow()
            for days_ago in range(30):
                if random.random() < 0.3:  # 매일 돌지는 않음
                    continue
                verdict = random.choice(VERDICTS)
                ran_at = now - timedelta(days=days_ago, hours=random.randint(0, 23))
                fake_result = {
                    "result": verdict,
                    "banned": [{"license": "AGPL-3.0-only", "packages": ["fake-pkg"]}] if verdict == "BLOCK" else [],
                    "review_required": [{"license": "GPL-3.0-only", "packages": ["another-pkg"]}] if verdict == "REVIEW" else [],
                    "unassessed_license_packages": [],
                }
                fake_sha = "".join(random.choices("0123456789abcdef", k=40))
                db.add(
                    ScanSnapshot(
                        repo_id=repo.id,
                        ran_at=ran_at,
                        scan_date=ran_at.date(),
                        verdict=verdict,
                        check_name="license_policy",
                        banned_count=len(fake_result["banned"]),
                        review_count=len(fake_result["review_required"]),
                        raw_result=json.dumps(fake_result, ensure_ascii=False),
                        commit_sha=fake_sha,
                        branch="main",
                        ci_run_url=f"https://github.com/{repo.full_name}/actions/runs/{1000000 + days_ago}",
                        tool_version="0.1.0",
                    )
                )
            db.commit()

        token = create_access_token(user.id)
        print(f"User: {user.email} (id={user.id})")
        print(f"Repo: {repo.full_name} (id={repo.id})")
        print()
        print("JWT:")
        print(token)
        print()
        print("브라우저 devtools 콘솔에 붙여넣기:")
        print(
            "localStorage.setItem('ossguard-auth', JSON.stringify({token: '%s', "
            "user: {id: %d, email: '%s', totp_enabled: false, github_link: null}}))"
            % (token, user.id, user.email)
        )
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
