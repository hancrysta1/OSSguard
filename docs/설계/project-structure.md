# 프로젝트 구조 (OSSGuard — 오픈소스 공급망 보안 분석 플랫폼)

> 대상: `ossguard` (모놀리식, `backend/` 하나의 코드베이스를 FastAPI + Celery가 공유)

## 1. 디렉토리/파일 구조

```
ossguard/
├── docker-compose.yml           # redis + backend(FastAPI) + worker(Celery) + ollama + frontend 오케스트레이션
│
├── backend/
│   ├── app/
│   │   ├── main.py              # FastAPI 앱 진입점, 라우터 등록, /health
│   │   ├── config.py            # 환경변수 설정 (Settings)
│   │   │
│   │   ├── routers/             # [Presentation]
│   │   │   ├── github.py        # POST /github/store_analysis, /g_dashboard, /updates 등
│   │   │   ├── pypi_npm.py      # POST /pypi-npm/pre-check, /install_package, /store_analysis
│   │   │   ├── ai.py            # AI 보안 리포트 (요약, 수정 제안, 챗봇) — github/pypi_npm 공통
│   │   │   └── ws.py            # WebSocket /ws/analysis/{task_id} — 실시간 진행률
│   │   │
│   │   ├── services/            # [Business logic — 순수 함수, Celery task가 호출]
│   │   │   ├── sbom.py                 # generate_sbom() — Syft 실행
│   │   │   ├── sca.py                  # analyze_sca(), get_update_recommendations() — Trivy 실행
│   │   │   ├── malware.py              # scan_directory_for_malware() — YARA + 키워드
│   │   │   ├── typosquatting.py        # detect_typosquatting() — 4종 알고리즘, CI에서도 재사용
│   │   │   ├── dependency_confusion.py # check_dependency_confusion()
│   │   │   ├── mitre.py                 # enrich_vulnerabilities_with_mitre() — cve.circl.lu
│   │   │   └── ai/                      # risk_scorer / summarizer / vulnerability_prioritizer / license_checker
│   │   │
│   │   ├── workers/              # [비동기 파이프라인]
│   │   │   ├── tasks.py          # github_analysis_task, install_package_task, package_analysis_task
│   │   │   └── celery_app.py     # Celery 설정 (브로커 = Redis)
│   │   │
│   │   ├── schemas/               # Pydantic 요청 모델 (GitHubRepo, PackageRequest)
│   │   ├── utils/                 # logging, redis_client
│   │   └── yara_rules/            # YARA 룰 파일 12개
│   │
│   └── tools/
│       └── check_dependencies.py  # services/typosquatting.py 를 그대로 호출 — CI 공급망 게이트 전용
│
├── frontend/
│   └── src/
│       ├── pages/                 # HomePage, AnalysisPage(탭 구성)
│       ├── pages/tabs/            # Vulnerabilities, MaliciousCode, Typosquatting, PackageUpdate 등
│       ├── components/            # 차트/테이블/진행률 바
│       ├── services/github.ts     # 백엔드 API 클라이언트 (axios)
│       ├── contexts/              # AnalysisContext, ThemeContext
│       └── hooks/                 # useAnalysis, useWebSocket
│
├── .github/workflows/
│   └── supply-chain.yml           # dependency-gate, detection-quality — services/typosquatting.py 재사용
│
└── before/                        # 통합 이전 프로토타입 3종 (비교·회고용, 런타임에는 쓰이지 않음)
```

## 2. 레이어드 아키텍처 (의존 방향)

```mermaid
graph TD
    FE[Frontend: AnalysisPage] -->|POST /github/store_analysis| GH[github.py]
    FE -->|POST /pypi-npm/pre-check, install_package| PN[pypi_npm.py]
    FE -->|WS /ws/analysis/task_id| WS[ws.py]
    FE -->|POST /ai_insights| AI_R[ai.py]

    GH -->|.delay| GHT[github_analysis_task]
    PN -->|.delay| INST[install_package_task]
    PN -->|.delay| PKGT[package_analysis_task]

    GHT --> SBOM[sbom.py: Syft]
    GHT --> SCA[sca.py: Trivy]
    GHT --> MITRE[mitre.py: cve.circl.lu]
    GHT --> MAL[malware.py: YARA]
    GHT -->|키워드로 플래그된 것만| OLLAMA[(Ollama LLM)]
    GHT --> TYPO[typosquatting.py]
    GHT --> DEPC[dependency_confusion.py]
    GHT --> RISK[ai/risk_scorer.py]

    GHT -->|publish progress| REDIS[(Redis: 캐시 + Pub/Sub + Celery 브로커)]
    WS -->|subscribe| REDIS
    GH -->|dashboard:repo 조회| REDIS
    PN -->|store_task:pkg 조회| REDIS

    CI[.github/workflows/supply-chain.yml] --> TYPO
```

의존성은 `router → Celery task → service`로 한 방향으로만 흐른다. `service/*`는 서로를 모르고(순수 함수) Celery task가 전부 오케스트레이션하며, router는 캐시 조회·응답 포맷 변환만 담당하고 분석 로직을 직접 갖지 않는다. CI(`supply-chain.yml`)도 `app.services.typosquatting`을 별도 구현 없이 그대로 import해서, 운영 코드와 CI 검사 코드가 분기되지 않는다.

## 3. 런타임 시퀀스

### (a) GitHub 저장소 분석 (Frontend → Celery 파이프라인)

```mermaid
sequenceDiagram
    FE->>github.py: POST /store_analysis {github_url}
    github.py->>Celery: github_analysis_task.delay(url)
    github.py-->>FE: {task_id}
    Celery->>Celery: shallow clone (--depth 1)
    Celery->>sbom.py: generate_sbom()
    Celery->>sca.py: analyze_sca() → CVE
    Celery->>mitre.py: enrich_vulnerabilities_with_mitre()
    Celery->>malware.py: scan_directory_for_malware() (YARA+키워드)
    Celery->>Ollama: 키워드로 플래그된 파일만 재판단 (ThreadPoolExecutor 4)
    Celery->>typosquatting.py: run_typosquatting_check()
    Celery->>dependency_confusion.py: check_dependency_confusion()
    Celery->>risk_scorer.py: calculate_risk_score()
    Celery->>Redis: SET dashboard:{repo} = 전체 결과(JSON)
    Celery->>Redis: PUBLISH analysis_progress:{task_id} (단계마다)
```

### (b) 실시간 진행률 (WebSocket, Redis Pub/Sub 중계)

```mermaid
sequenceDiagram
    FE->>ws.py: WS 연결 /ws/analysis/{task_id}
    ws.py->>Redis: SUBSCRIBE analysis_progress:{task_id}
    loop 1초마다 non-blocking 폴링
        Redis-->>ws.py: 메시지 있으면 전달
        ws.py-->>FE: send_json({stage, status, progress})
    end
    Note over ws.py,Redis: 5초 이상 조용하면 task_status:{task_id} 값으로 폴백 확인
    Note over ws.py,FE: 15초마다 빈 텍스트 핑 — 프록시/로드밸런서 타임아웃 방지
    Redis-->>ws.py: stage=done 또는 error
    ws.py-->>FE: 마지막 메시지 전송 후 연결 종료
```

### (c) 대시보드 조회 (캐시 전용 — 재계산 없음)

```mermaid
sequenceDiagram
    FE->>github.py: POST /g_dashboard {github_url}
    github.py->>Redis: GET dashboard:{repo}
    alt 캐시 없음
        Redis-->>github.py: null
        github.py-->>FE: 400 "Run /store_analysis first"
    else 캐시 있음
        Redis-->>github.py: 분석 결과 JSON
        github.py->>github.py: SPDX→packages, update_recommendations(dict)→updates(list) 등 응답 포맷 변환
        github.py-->>FE: 탭별로 가공된 통합 응답
    end
```

### (d) PyPI/npm 설치 전 사전 검사

```mermaid
sequenceDiagram
    FE->>pypi_npm.py: POST /pre-check {package_name}
    pypi_npm.py->>typosquatting.py: detect_typosquatting(name)
    typosquatting.py-->>pypi_npm.py: (is_typo, official_package)
    pypi_npm.py-->>FE: {typosquatting: {detected, warning}}
    Note over FE: detected=true면 설치 버튼 비활성화 — "삭제된 악성 패키지는 pip install이 실패해 2차 검사가 안 되는" 구멍을 여기서 막음
    FE->>pypi_npm.py: POST /install_package (사용자가 그래도 진행 선택 시)
    pypi_npm.py->>Celery: install_package_task.delay()
```

## 4. 핵심 설계 포인트

- **Redis 하나로 3가지 역할 통합**: Celery 브로커 + 분석 결과 캐시(`dashboard:{repo}`, `store_task:{pkg}`) + 진행률 Pub/Sub(`analysis_progress:{task_id}`). RabbitMQ를 따로 두지 않아 인프라가 단순해졌다.
- **CPU-바운드/IO-바운드 분리**: Trivy/YARA(CPU)와 git clone/LLM 호출(IO)이 섞여 있어 FastAPI에서 동기 처리하면 응답이 막힌다. 전부 Celery task 하나(`github_analysis_task`)로 몰아 백그라운드에서 순차 실행하고, API는 `task_id` 발급만 즉시 응답한다.
- **malware 탐지 2단계**: 1차(YARA+키워드)가 걸러낸 것 중에서도 `dangerous_functions`/`obfuscation_detected`/`hardcoded_api_keys` 플래그가 있는 것만 Ollama에 재판단을 맡긴다 — 전체 파일을 LLM에 보내지 않고 1차로 좁힌 후보만 보내 비용·시간을 줄인다. LLM 호출은 `ThreadPoolExecutor(4)`로 병렬화.
- **설치 전 사전 검사(`pre-check`)가 별도로 존재하는 이유**: `setup.py`가 설치 시점에 자동 실행되므로 설치 자체가 공격 벡터다. 이미 삭제된 악성 패키지는 `pip install`이 실패해 사후 분석(`install_package`)까지 못 가므로, 패키지명만으로 판단하는 가벼운 사전 검사를 분석 파이프라인과 분리해 두었다.
- **CI와 런타임이 탐지 로직을 공유**: `backend/tools/check_dependencies.py`가 `app.services.typosquatting.detect_typosquatting()`을 직접 import해서 쓴다. 탐지 알고리즘을 고치면 운영 서비스와 CI 게이트가 동시에, 같은 코드로 바뀐다 — 별도로 포크한 "CI용 복사본"이 없다.
- **`.github/workflows/supply-chain.yml`의 `github.actor` 제한**: 이 리포는 1인 private 리포라, 외부 포크나 다른 계정의 push/PR에서 이 워크플로(머지 차단용 검사)가 실행되는 걸 막아둔다. VM 자체가 안 뜨므로 비용·노이즈도 함께 줄어든다.

## 5. 설계상 한계·트레이드오프

- **상태가 전부 Redis에만 있다**: DB가 없어서, `dashboard:{repo}` 캐시가 날아가면(재시작, TTL, `reset_cache` 호출) 분석 이력이 전부 사라진다. 과거 분석 결과를 누적·비교하려면 별도 저장소가 필요하다.
- **인증이 전혀 없다**: `main.py`에 auth 미들웨어가 없고 CORS도 전부 허용(`allow_origins=["*"]`)이다. 지금은 "작업자"나 "누가 분석을 돌렸는지"를 코드 어디에서도 구분하지 못한다. 이 구분이 필요해지면 요청 스키마(`GitHubRepo`/`PackageRequest`)나 별도 인증 계층에 식별자를 추가해야 한다.
- **스케줄링이 없다**: Celery는 온디맨드 큐로만 쓰이고, Beat/크론은 설정돼 있지 않다. 같은 저장소를 주기적으로 재분석하려면 사용자가 매번 `/store_analysis`를 다시 호출해야 한다.
- **`install_package_task`는 실제로 `pip install`/`npm install`을 실행한다**: 분석을 위한 격리된 설치지만, 샌드박스가 없으므로 악성 패키지의 `setup.py`가 백엔드 컨테이너 안에서 그대로 실행될 수 있다는 전제를 깔고 있다.
