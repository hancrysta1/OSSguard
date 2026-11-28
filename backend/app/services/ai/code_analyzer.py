"""Code analysis combining pattern matching, entropy analysis, and (낮은 비중의) CodeBERT.

CodeBERT(analyze_code_snippet)는 `training/train_classifier.py`로 파인튜닝됐다 — 합성
데이터셋을 36개→57개→85개로 3차에 걸쳐 늘렸다(진짜 악성코드 코퍼스는 격리 샌드박스 없이
이 머신에 내려받지 않기로 함, TROUBLESHOOTING.md 2026-11-28 참고). 85개 기준 held-out
성능은 recall 0.909/precision 0.667/F1 0.769 — recall은 크게 올랐지만 precision이
떨어져 F1은 57개 때(0.7692)와 거의 같다(표본 21개라 신뢰구간도 넓다). 보안 탐지는
놓치는 것(위양성 아닌 위음성)이 더 위험하다고 보고 recall 쪽으로 치우친 이 체크포인트를
그대로 썼다. combined_score에는 20% 비중으로만 포함 — "완전히 못 믿을 노이즈"는 아니지만
"확정적인 판단 기준"으로 삼기엔 아직 이르다는 뜻. 체크포인트가 없는 환경(CI, 새로 클론한
저장소)에서는 자동으로 가중치가 패턴+엔트로피로만 재분배된다.
"""

import math
from collections import Counter
from app.config import settings
from app.utils.logging import get_logger

log = get_logger(__name__)

_model = None
_tokenizer = None


def _load_model():
    """파인튜닝된 체크포인트(`CODEBERT_FINETUNED_PATH`)가 있을 때만 로드한다.

    그 경로가 없으면 일부러 `microsoft/codebert-base`를 `num_labels=2`로 그냥 불러오지
    않는다 — 그러면 분류기 헤더가 매번 랜덤으로 새로 초기화돼 같은 입력도 호출마다 다른
    확률이 나오는 원래 버그로 되돌아간다(TROUBLESHOOTING.md 2026-11-28).
    `app/services/ai/training/train_classifier.py`로 직접 학습시켜야 이 경로가 생긴다.
    """
    global _model, _tokenizer
    if _model is not None:
        return _model, _tokenizer

    import os
    if not os.path.isdir(settings.CODEBERT_FINETUNED_PATH):
        return None, None

    try:
        from transformers import AutoTokenizer, AutoModelForSequenceClassification

        _tokenizer = AutoTokenizer.from_pretrained(settings.CODEBERT_FINETUNED_PATH)
        _model = AutoModelForSequenceClassification.from_pretrained(settings.CODEBERT_FINETUNED_PATH)
        _model.eval()
        log.info("codebert_finetuned_model_loaded", path=settings.CODEBERT_FINETUNED_PATH)
        return _model, _tokenizer
    except Exception as e:
        log.warning("codebert_load_failed", error=str(e))
        return None, None


def analyze_code_snippet(code: str) -> dict:
    """Classify a code snippet as malicious/benign using CodeBERT."""
    model, tokenizer = _load_model()
    if model is None:
        return {"malicious": False, "confidence": 0.0, "method": "unavailable"}

    try:
        import torch

        inputs = tokenizer(code, return_tensors="pt", truncation=True, max_length=512, padding=True)
        with torch.no_grad():
            outputs = model(**inputs)

        probs = torch.softmax(outputs.logits, dim=-1)
        malicious_prob = probs[0][1].item()

        return {
            "malicious": malicious_prob >= settings.CODEBERT_CONFIDENCE_THRESHOLD,
            "confidence": round(malicious_prob, 4),
            "method": "codebert",
        }
    except Exception as e:
        log.error("codebert_analysis_failed", error=str(e))
        return {"malicious": False, "confidence": 0.0, "method": "error", "error": str(e)}


def calculate_entropy(text: str) -> float:
    """Calculate Shannon entropy of text. High entropy may indicate obfuscation."""
    if not text:
        return 0.0
    counter = Counter(text)
    length = len(text)
    entropy = -sum(
        (count / length) * math.log2(count / length)
        for count in counter.values()
    )
    return round(entropy, 4)


def analyze_code_patterns(code: str) -> dict:
    """Combined analysis: pattern matching + entropy + (파인튜닝된 경우) CodeBERT 20%.

    CodeBERT는 체크포인트(`CODEBERT_FINETUNED_PATH`)가 있을 때만 쓰인다 — 없으면(새로
    클론한 저장소, CI 등) `analyze_code_snippet()`이 `method: "unavailable"`을 돌려주고
    가중치가 패턴+엔트로피로만 재분배된다. 있을 때도 20%로 낮게 둔 이유는
    TROUBLESHOOTING.md 2026-11-28 참고 — 작은 합성 데이터셋(85개)으로 파인튜닝해
    precision이 0.667로 낮다(recall 0.909는 높지만, 둘 다 믿을 수준은 아님).
    """
    result = {
        "combined_score": 0.0,
        "pattern_score": 0.0,
        "entropy_score": 0.0,
        "ai_score": 0.0,
        "flags": [],
        "entropy": 0.0,
    }

    # 1. Pattern matching
    import re
    dangerous_patterns = {
        "exec": r"\bexec\s*\(",
        "eval": r"\beval\s*\(",
        "subprocess": r"\bsubprocess\.(Popen|call|run)\s*\(",
        "os.system": r"\bos\.system\s*\(",
        "base64_decode": r"\bbase64\.(b64decode|decodebytes)\s*\(",
        "pickle_load": r"\bpickle\.(loads?|Unpickler)\s*\(",
        "requests_post": r"\brequests\.(post|put)\s*\(",
        "socket_connect": r"\bsocket\..*connect\s*\(",
    }

    pattern_hits = 0
    for name, pattern in dangerous_patterns.items():
        if re.search(pattern, code):
            pattern_hits += 1
            result["flags"].append(name)

    result["pattern_score"] = min(1.0, pattern_hits * 0.2)

    # 2. Entropy analysis
    entropy = calculate_entropy(code)
    result["entropy"] = entropy
    # Normal code entropy is typically 4.0-5.5, obfuscated can be 6.0+
    if entropy > 6.0:
        result["entropy_score"] = 0.8
        result["flags"].append("high_entropy_obfuscation")
    elif entropy > 5.5:
        result["entropy_score"] = 0.4
    else:
        result["entropy_score"] = 0.0

    # 3. CodeBERT (파인튜닝된 체크포인트가 있을 때만)
    ai_result = analyze_code_snippet(code)
    if ai_result.get("method") == "codebert":
        result["ai_score"] = ai_result["confidence"]

    # Combined score: weighted average. CodeBERT를 못 쓰면(체크포인트 없음) 그 비중을
    # 패턴/엔트로피로 재분배 — "모델이 없어서 0점"과 "모델이 있는데 정상이라 0점"을
    # 구분해야 공정하다.
    if ai_result.get("method") == "codebert":
        weights = {"pattern": 0.5, "entropy": 0.3, "ai": 0.2}
    else:
        weights = {"pattern": 0.6, "entropy": 0.4, "ai": 0.0}

    result["combined_score"] = round(
        weights["pattern"] * result["pattern_score"]
        + weights["entropy"] * result["entropy_score"]
        + weights["ai"] * result["ai_score"],
        4,
    )

    return result


def analyze_flagged_files(malware_results: list[dict]) -> list[dict]:
    """Enhance malware detection results with AI analysis."""
    enhanced = []
    for entry in malware_results:
        result = entry.get("result", {})
        if not result or isinstance(entry.get("message"), str):
            enhanced.append(entry)
            continue

        has_flags = (
            result.get("dangerous_functions")
            or result.get("obfuscation_detected")
            or result.get("hardcoded_api_keys")
        )

        if has_flags:
            all_code = []
            for func_lines in result.get("dangerous_functions_lines", {}).values():
                for line_info in func_lines:
                    all_code.append(line_info.get("code", ""))

            if all_code:
                code_snippet = "\n".join(all_code[:10])
                entry["ai_analysis"] = analyze_code_patterns(code_snippet)

        enhanced.append(entry)
    return enhanced


async def analyze_code_security(malware_results: list[dict], repository_name: str) -> dict:
    """Comprehensive code security analysis combining all methods."""
    enhanced = analyze_flagged_files(malware_results)

    total_files = len(enhanced)
    flagged_files = [e for e in enhanced if e.get("ai_analysis", {}).get("combined_score", 0) > 0.3]
    high_risk = [e for e in enhanced if e.get("ai_analysis", {}).get("combined_score", 0) > 0.6]

    # Build summary
    all_flags = set()
    for e in enhanced:
        all_flags.update(e.get("ai_analysis", {}).get("flags", []))

    return {
        "repository": repository_name,
        "total_files_analyzed": total_files,
        "flagged_files": len(flagged_files),
        "high_risk_files": len(high_risk),
        "detected_patterns": sorted(all_flags),
        "details": [
            {
                "file": e.get("file", "unknown"),
                "combined_score": e.get("ai_analysis", {}).get("combined_score", 0),
                "flags": e.get("ai_analysis", {}).get("flags", []),
                "entropy": e.get("ai_analysis", {}).get("entropy", 0),
            }
            for e in flagged_files
        ],
    }
