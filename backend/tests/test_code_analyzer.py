"""analyze_code_patterns()가 CodeBERT 없이 결정론적으로 동작하는지, analyze_code_snippet()이
파인튜닝된 체크포인트가 없을 때 안전하게 "unavailable"로 빠지는지 검증.

실제 버그: microsoft/codebert-base에 악성/정상 분류기 헤더가 없어서
AutoModelForSequenceClassification이 그 부분만 매번 랜덤으로 새로 초기화했다. 같은
코드를 여러 번 분석해도 매번 다른 confidence가 나왔다(TROUBLESHOOTING.md 2026-11-28).
이후 training/train_classifier.py로 실제 파인튜닝했지만, 라벨 데이터가 36개뿐이라
held-out recall이 0.5에 그쳐 combined_score에는 아직 안 넣는다(같은 문서, 2026-11-28
두 번째 항목).
"""

from app.services.ai.code_analyzer import analyze_code_patterns, analyze_code_snippet


def test_combined_score_has_no_ai_component():
    result = analyze_code_patterns("print('hello world')")
    assert "ai_score" not in result


def test_same_input_gives_same_score_every_time():
    # 수정 전엔 CodeBERT 분류기가 매번 랜덤으로 초기화돼 같은 입력도 호출마다 값이
    # 달랐다. 이제는 패턴매칭+엔트로피만 쓰므로 완전히 결정론적이어야 한다.
    code = "import os\nos.system('rm -rf /')\neval(input())"
    results = [analyze_code_patterns(code)["combined_score"] for _ in range(5)]
    assert len(set(results)) == 1


def test_combined_score_is_pattern_and_entropy_weighted_average():
    code = "os.system('x')"  # pattern_hits=1 -> pattern_score=0.2, 엔트로피는 낮음
    result = analyze_code_patterns(code)
    expected = round(0.6 * result["pattern_score"] + 0.4 * result["entropy_score"], 4)
    assert result["combined_score"] == expected


def test_benign_code_scores_low():
    result = analyze_code_patterns("def add(a, b):\n    return a + b")
    assert result["combined_score"] < 0.3
    assert result["flags"] == []


def test_dangerous_pattern_is_flagged():
    result = analyze_code_patterns("eval(user_input)")
    assert "eval" in result["flags"]
    assert result["pattern_score"] > 0


def test_analyze_code_snippet_falls_back_safely_without_finetuned_checkpoint(monkeypatch):
    # 체크포인트 디렉터리(.gitignore 대상 — 로컬에서 train_classifier.py를 돌려야 생김)가
    # 없는 환경(CI, 새로 클론한 저장소 등)에서는 randomly-initialized 헤더로 되돌아가지
    # 않고 안전하게 "unavailable"을 돌려줘야 한다.
    monkeypatch.setattr("app.config.settings.CODEBERT_FINETUNED_PATH", "/no/such/path")
    import app.services.ai.code_analyzer as mod
    monkeypatch.setattr(mod, "_model", None)
    monkeypatch.setattr(mod, "_tokenizer", None)

    result = analyze_code_snippet("os.system('ls')")
    assert result == {"malicious": False, "confidence": 0.0, "method": "unavailable"}
