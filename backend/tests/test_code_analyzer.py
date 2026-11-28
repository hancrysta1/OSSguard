"""analyze_code_patterns()의 결정론성과 가중치 재분배, analyze_code_snippet()의 안전한
폴백을 검증.

실제 버그: microsoft/codebert-base에 악성/정상 분류기 헤더가 없어서
AutoModelForSequenceClassification이 그 부분만 매번 랜덤으로 새로 초기화했다. 같은
코드를 여러 번 분석해도 매번 다른 confidence가 나왔다(TROUBLESHOOTING.md 2026-11-28).
이후 training/train_classifier.py로 파인튜닝해(57개 데이터) recall 0.714까지 올려
combined_score에 20% 비중으로 다시 포함했다(같은 문서, 2026-11-28 세 번째 항목).

파인튜닝된 체크포인트(`CODEBERT_FINETUNED_PATH`)는 `.gitignore` 대상이라 CI/새로 클론한
저장소에는 없다 — 그래서 "CodeBERT 없음" 경로를 강제하는 테스트는 monkeypatch로 환경과
무관하게 통과하도록 하고, "CodeBERT 있음" 경로는 로컬에 체크포인트가 있을 때만 돈다.
"""

import os

import pytest

from app.config import settings
from app.services.ai.code_analyzer import analyze_code_patterns, analyze_code_snippet

_HAS_FINETUNED_CHECKPOINT = os.path.isdir(settings.CODEBERT_FINETUNED_PATH)


@pytest.fixture
def no_codebert(monkeypatch):
    """CodeBERT 체크포인트가 없는 상태를 강제 — 환경(CI 포함)과 무관하게 재현 가능하게."""
    monkeypatch.setattr(settings, "CODEBERT_FINETUNED_PATH", "/no/such/path")
    import app.services.ai.code_analyzer as mod
    monkeypatch.setattr(mod, "_model", None)
    monkeypatch.setattr(mod, "_tokenizer", None)


def test_combined_score_has_ai_component_key(no_codebert):
    result = analyze_code_patterns("print('hello world')")
    assert "ai_score" in result  # 키는 항상 있음 — 체크포인트가 없으면 값만 0.0


def test_same_input_gives_same_score_every_time(no_codebert):
    # 수정 전엔 CodeBERT 분류기가 매번 랜덤으로 초기화돼 같은 입력도 호출마다 값이
    # 달랐다. CodeBERT 없이도(패턴매칭+엔트로피만) 완전히 결정론적이어야 한다.
    code = "import os\nos.system('rm -rf /')\neval(input())"
    results = [analyze_code_patterns(code)["combined_score"] for _ in range(5)]
    assert len(set(results)) == 1


def test_weight_redistributes_to_pattern_and_entropy_without_codebert(no_codebert):
    code = "os.system('x')"  # pattern_hits=1 -> pattern_score=0.2, 엔트로피는 낮음
    result = analyze_code_patterns(code)
    assert result["ai_score"] == 0.0
    expected = round(0.6 * result["pattern_score"] + 0.4 * result["entropy_score"], 4)
    assert result["combined_score"] == expected


def test_benign_code_scores_low(no_codebert):
    result = analyze_code_patterns("def add(a, b):\n    return a + b")
    assert result["combined_score"] < 0.3
    assert result["flags"] == []


def test_dangerous_pattern_is_flagged(no_codebert):
    result = analyze_code_patterns("eval(user_input)")
    assert "eval" in result["flags"]
    assert result["pattern_score"] > 0


def test_analyze_code_snippet_falls_back_safely_without_finetuned_checkpoint(no_codebert):
    result = analyze_code_snippet("os.system('ls')")
    assert result == {"malicious": False, "confidence": 0.0, "method": "unavailable"}


@pytest.mark.skipif(not _HAS_FINETUNED_CHECKPOINT, reason="파인튜닝된 체크포인트가 로컬에 없음(train_classifier.py 미실행)")
def test_combined_score_uses_codebert_at_20_percent_when_available():
    code = "import shutil\nshutil.rmtree('/var/backups', ignore_errors=True)"
    result = analyze_code_patterns(code)
    assert result["ai_score"] > 0  # 학습 데이터에 없는 새 패턴인데도 반응해야 함
    expected = round(
        0.5 * result["pattern_score"] + 0.3 * result["entropy_score"] + 0.2 * result["ai_score"], 4
    )
    assert result["combined_score"] == expected


@pytest.mark.skipif(not _HAS_FINETUNED_CHECKPOINT, reason="파인튜닝된 체크포인트가 로컬에 없음(train_classifier.py 미실행)")
def test_codebert_score_is_deterministic_across_loads():
    code = "import os\nos.system('rm -rf /')\neval(input())"
    scores = [analyze_code_snippet(code)["confidence"] for _ in range(3)]
    assert len(set(scores)) == 1
