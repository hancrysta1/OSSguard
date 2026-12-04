# OSSGuard: 오픈소스 공급망 보안 분석 플랫폼

> SBOM, SCA, 악성코드 탐지(YARA + LLM 2단계), 타이포스쿼팅(4종 알고리즘), 디펜던시 컨퓨전, AI 보안 리포트
>
> 실제 보안 사고 사례(dYdX 공급망 공격, browser-cookies3 타이포스쿼팅)를 기반으로 탐지 엔진을 고도화한 프로젝트입니다.

GitHub URL이나 PyPI/npm 패키지명을 입력하면 실시간 진행률 화면을 거쳐 대시보드로 이동합니다.

<img width="970" height="814" alt="image" src="https://github.com/user-attachments/assets/e8b75b34-2a7c-42a8-a165-8c4e872e22b2" />

<br>

## 프로젝트 개요

| 항목 | 내용                                                          |
|------|-------------------------------------------------------------|
| 깃허브 | [github.com/TrustBOM](https://github.com/TrustBOM)          |
| 원본 개발 | 2025.01 ~ 2025.03 (3명, 보안/프론트/백엔드 중 백엔드 담당)              |
| 출전 | 재단법인 미래와소프트웨어 제5회 아이디어 공모전                                  |
| 리팩토링 | 2026.01 ~ 현재, 진행 중 (1인, 백엔드 아키텍처 개선 + 보안 탐지 고도화 + 프론트엔드/인프라 + CI 연동/거버넌스) |
| 리팩토링 방식 | 아키텍처 설계, 기술 선택, 결과 검증은 직접 수행. 코드 작성은 AI 도구 활용.              |



## 서비스 소개

OSSGuard는 오픈소스 패키지를 가져다 쓰기 전에 그 패키지가 안전한지 확인해주는 공급망 보안
플랫폼입니다. GitHub 레포나 PyPI/npm 패키지명을 입력하면 SBOM(소프트웨어 구성요소 목록)을
만들고, CVE, 라이선스 충돌, 타이포스쿼팅(이름을 비슷하게 베낀 악성 패키지), 악성코드를 한 번에
검사해 보여줍니다.

다른 SCA(Software Composition Analysis) 도구와 다른 점은 두 가지입니다. 첫째, 키워드 매칭만으로
끝내지 않고 로컬 LLM으로 2차 판단을 거쳐 테스트 코드의 더미 값과 진짜 하드코딩된 비밀키를
구분합니다. 코드를 분석하면서도 외부로 내보내지 않습니다. 둘째, CI/CD 연동 기능으로 다른 레포의
빌드 과정에서 검사를 돌리고 그 결과를 날짜별로 추적합니다. 한 번 스캔하고 끝나는 게 아니라, 그
문제가 조치됐는지까지 봅니다.

- 개발자는 설치 전에 위험한 패키지를 확인하고 차단합니다.
- 보안 담당자는 CVE가 아직 없는 당일 타이포스쿼팅과 악성 패키지도 설치 전에 잡아냅니다.
- CI에 연동된 레포는 발견된 문제가 다음 스캔에서 실제로 해결됐는지까지 날짜별로 추적됩니다.

## 배경

SCA 도구는 보통 "이미 신고된 취약점(CVE)"만 찾습니다. 그래서 오늘 막 올라온 타이포스쿼팅이나 신종
악성 패키지는 CVE가 없어 그대로 통과한다는 공백이 있습니다. 실제로 dYdX 공급망 공격과
`browser-cookies3` 타이포스쿼팅 같은 사고가 이 공백을 그대로 보여줍니다.

이 프로젝트는 원래 2025년 초 3인 팀이 공모전(재단법인 미래와소프트웨어 제5회 아이디어
공모전)에 출전하려고 만든 서비스였습니다. 공모전이 끝난 뒤, 이 공백을 더 깊이 채워보고 싶어서
팀원들의 동의를 받아 혼자 리팩토링을 이어갔습니다.

## 목적/목표

목적은 SBOM 생성부터 취약점/라이선스 판정, CI 게이트, 조치 추적까지 오픈소스 공급망 보안의
전 과정을 혼자 설계하고 구현하고 검증해보는 것입니다. 목표는 다음을 실제로 확인하는 것으로 잡았습니다.

- 타이포스쿼팅 탐지가 실제 악성 사례를 놓치지 않을 것
- 악성코드 탐지 오탐이 실제 운영 중인 오픈소스 프로젝트에 적용했을 때 눈에 띄게 줄어들 것
- CI 연동이 설계만이 아니라 실제 공개/비공개 레포에 끝까지 연동될 것
- 발견한 문제와 고친 과정을 전부 추적 가능하게 문서로 남길 것

## 서비스 아키텍처

> 모놀리식 아키텍처입니다. FastAPI + Celery가 하나의 코드베이스(`backend/`)를 공유합니다. Redis → Backend → Worker 순으로 서비스 간 의존성이 있어 실행 순서 보장이 필요하므로, Docker Compose로 `depends_on` + `healthcheck` 기반 순서 실행을 구성하였습니다.
>
> 아래는 실제 구조를 그대로 옮긴 것입니다. 이전에 올려둔 정적 이미지는 mypage/인증, 외부 CI 연동,
> Sandbox Worker가 추가되기 전(5개 서비스 시절)에 만든 것이라 더 이상 정확하지 않아,
> 마크다운 다이어그램으로 바꿔 코드와 항상 같이 갱신되게 했습니다.

```mermaid
graph TB
    FE["Frontend (React)"]
    BE["Backend (FastAPI)<br/>github / pypi_npm / ai / ws<br/>auth / github_repos / ingest / mypage"]
    Redis[("Redis<br/>브로커 + 캐시 + Pub/Sub")]
    W["Worker (Celery)<br/>github_analysis_task 등"]
    SW["Sandbox Worker (Celery, 별도 큐)<br/>docker.sock 접근"]
    Sandbox["격리 컨테이너<br/>(--network none, --cap-drop=ALL)"]
    Ollama["Ollama (LLM)"]
    DB[("SQLite<br/>User / ConnectedRepo / ScanSnapshot")]

    CI["외부 레포의 CI(GitHub Actions/GitLab CI/Jenkins 등)"]
    TG["ghcr.io/.../ossguard-typosquat-guard"]
    LG["ghcr.io/.../ossguard-license-gate"]

    FE <-->|REST + WebSocket| BE
    BE --> Redis
    BE --> DB
    W <--> Redis
    SW <--> Redis
    W -->|의심 신호가 있으면 에스컬레이션| SW
    SW -->|docker run 격리 실행| Sandbox
    W --> Ollama

    CI --> TG
    CI --> LG
    TG -->|POST /ingest/snapshot| BE
    LG -->|POST /ingest/snapshot| BE
    BE -->|아직 안 돌린 커밋이면 트리거| W
```


<br>

## 분석 파이프라인 상세
> [ANALYSIS_PIPELINE.md](docs/ANALYSIS_PIPELINE.md)에 각 단계의 탐지 방식, 구현 위치, 성과를 상세히 설명해두었습니다.

| 단계 | 도구 | 역할 |
|------|------|------|
| **SBOM** | Syft | 프로젝트 내 모든 패키지의 이름, 버전, 라이선스를 SPDX JSON으로 목록화 |
| **SCA** | Trivy | SBOM 기반으로 각 패키지의 알려진 CVE를 NVD/OSV에서 조회, 업데이트 권고 생성 |
| **CVE 분류 매핑** | cve.circl.lu API | CVE → CAPEC(공격 패턴) / CWE(취약점 유형) 라벨 부여로 위협 성격 식별 (ATT&CK 기법 ID는 부여하지 않음) |
| **악성코드 1차** | YARA (13룰) + 키워드 | 위험 함수(`exec`, `eval`), 난독화(`base64`), 하드코딩 시크릿, 의심 파일명 탐지 |
| **악성코드 2차** | Ollama (LLM) | 1차 플래그를 LLM이 재판단해 테스트 더미인지 실제 악성인지 분류 (FP 81.8% 제거) |
| **타이포스쿼팅** | 4종 알고리즘 | Char Insertion, Char Swap, Levenshtein, SequenceMatcher로 100+개 인기 패키지 대조 |
| **디펜던시 컨퓨전** | 내부 패키지 대조 | 내부 패키지명이 공개 레지스트리에 등록되어 외부 패키지로 대체되는 공격 탐지 |
| **위험도 점수** | 가중 점수 산출 | CVE(60점) + 타이포(15점) + 디펜던시(15점) + 악성코드(10점) = 0~100점 등급화, 모델 호출 없음 |

<br>

## What is different?

### 원본
- 깃허브 링크 : [github.com/TrustBOM](https://github.com/TrustBOM)
- GitHub 분석(:8000), PyPI/npm 분석(:8001) FastAPI 서버를 각각 uvicorn으로 실행
- Celery 워커도 2개 분리 (github_tasks/github_vhost, pypi_npm_tasks/pypi_npm_vhost)
- MITRE ATT&CK 매핑 (mitreapi 라이브러리 직접 호출)
- CI/CD: Jenkins (Docker 컨테이너) + GitHub SSH 연동
- 배포: NCP (네이버 클라우드, Ubuntu 4GB) + Nginx (SSL 리버스 프록시) + Docker Compose
- 프론트엔드 배포: Vercel (ossguard.vercel.app)
- 배포 관련 글: [Docker Compose와 Jenkins로 CI/CD하기](https://velog.io/@hansjour/Docker-Compose%EC%99%80-Jenkins%EB%A1%9C-CICD%ED%95%98%EA%B8%B0)



### 리팩토링

**기능**

| | Before (2025, 팀) | After (리팩토링, 1인) |
|---|---|---|
| 악성코드 탐지 | 키워드가 있으면 무조건 위험 판정 (오탐 20%) | 키워드 탐지 후 LLM이 "진짜 위험한가?" 재판단 (오탐 10%) |
| 타이포스쿼팅 | 비교 대상 10개, 알고리즘 1개 (절반만 탐지) | 비교 대상 100+개, 알고리즘 4개 (표본 12건 전건 탐지) |
| CVE 분류 매핑 | mitreapi 라이브러리로 직접 호출 | CVE → CAPEC/CWE 동시 매핑 (파이프라인 내장) |
| 패키지 사전 검사 | 없음 (설치한 뒤에야 검사) | 설치 전에 먼저 검사 → 위험하면 설치 차단 |
| AI 분석 | 없음 | 위험도 점수, 수정 제안, 라이선스 검증, 챗봇 |
| 프론트엔드 | 페이지 구조만 존재, 더미 데이터 | 실제 API 연동, 차트/테이블/내보내기 완성 |
| 분석 성능 | YARA 룰 파일별 반복 컴파일, LLM 없음 | YARA 1회 컴파일 + LLM 동시 처리 (실측 결과는 아래 표 참고, 추정했던 70%와는 다름) |
| 실시간 진행률 | 없음 | WebSocket으로 단계별 진행률 Push |

<br>

**아키텍처**

| | Before | After |
|---|---|---|
| 아키텍처 | 모놀리식 (서버 2개 + 워커 2개를 로컬에서 개별 실행) | 모놀리식 (1코드베이스, Docker Compose로 컨테이너 배포) |
| 서버 | FastAPI 2개 (GitHub :8000, PyPI/npm :8001) | FastAPI 1개 (라우터로 분리) |
| Celery | 워커 2개 분리 (github_queue, pypi_npm_queue) | 워커 1개 (통합 파이프라인, concurrency=4) |
| 브로커 | RabbitMQ (vhost 분리: github_vhost, pypi_npm_vhost) | Redis (브로커 + 캐시 + Pub/Sub 통합) |
| CVE 분류 매핑 | mitreapi 라이브러리 직접 호출 | CVE → CAPEC/CWE 매핑 (동시 HTTP, 파이프라인 내장) |
| API | 탭별 개별 API 따로 호출 | `/g_dashboard` 한 번에 전체 반환 |
| 진행률 | task_id 폴링 | WebSocket Push (Redis Pub/Sub) |
| 프론트 연동 | REST API | REST API + WebSocket(실시간) |
| CI/CD | Jenkins (NCP 서버에서 Docker 컨테이너로 실행) | 없음 |
| 배포 | NCP + Nginx(SSL) + Docker Compose + Vercel(프론트) | Docker Compose 전체 서비스(6개) |
| LLM | 없음 | Ollama (Celery 파이프라인 내 자동 호출) |

<br>

**기술 스택**

| 영역 | Before | After |
|---|---|---|
| Backend | ![FastAPI](https://img.shields.io/badge/FastAPI-서버_2개-009688?logo=fastapi&logoColor=white) ![Celery](https://img.shields.io/badge/Celery-RabbitMQ-37814A?logo=celery&logoColor=white) ![Redis](https://img.shields.io/badge/Redis-Cache-DC382D?logo=redis&logoColor=white) ![RabbitMQ](https://img.shields.io/badge/RabbitMQ-Broker-FF6600?logo=rabbitmq&logoColor=white) | ![FastAPI](https://img.shields.io/badge/FastAPI-2.0-009688?logo=fastapi&logoColor=white) ![Celery](https://img.shields.io/badge/Celery-5.4-37814A?logo=celery&logoColor=white) ![Redis](https://img.shields.io/badge/Redis-7-DC382D?logo=redis&logoColor=white) |
| Frontend | ![React](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black) (더미 데이터) | ![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black) ![TypeScript](https://img.shields.io/badge/TypeScript-5.7-3178C6?logo=typescript&logoColor=white) ![Vite](https://img.shields.io/badge/Vite-6-646CFF?logo=vite&logoColor=white) |
| Security | ![Syft](https://img.shields.io/badge/Syft-SBOM-4B275F) ![Trivy](https://img.shields.io/badge/Trivy-SCA-1904DA) ![YARA](https://img.shields.io/badge/YARA-Malware-EE3124) ![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK-ED1C24) | ![Syft](https://img.shields.io/badge/Syft-SBOM-4B275F) ![Trivy](https://img.shields.io/badge/Trivy-SCA-1904DA) ![YARA](https://img.shields.io/badge/YARA-Malware-EE3124) ![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK-ED1C24) ![Ollama](https://img.shields.io/badge/Ollama-LLM_SAST-000000) |
| Infra | ![NCP](https://img.shields.io/badge/NCP-Naver_Cloud-03C75A?logo=naver&logoColor=white) ![Jenkins](https://img.shields.io/badge/Jenkins-CI%2FCD-D24939?logo=jenkins&logoColor=white) ![Nginx](https://img.shields.io/badge/Nginx-Reverse_Proxy-009639?logo=nginx&logoColor=white) ![RabbitMQ](https://img.shields.io/badge/RabbitMQ-Broker-FF6600?logo=rabbitmq&logoColor=white) ![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white) | ![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white) ![WebSocket](https://img.shields.io/badge/WebSocket-Real_Time-010101) |

<br>

## 주요 성과

숫자만 나열하면 전체 범위가 안 보여서, [CIS Software Supply Chain Security
Guide](https://www.cisecurity.org/insights/white-papers/supply-chain-security-guide)의 분류
(Source Code / Build Pipelines / Dependencies / Artifacts / Deployment / Observability) 기준으로
어느 영역을 다뤘는지 먼저 정리합니다. **Dependencies**(SCA, 라이선스 판정, 타이포스쿼팅),
**Build Pipelines**(CI 게이트), **Observability**(조치 트래킹, 알림, 캘린더), **Deployment**
(Sandbox Worker 동적 분석, 격리 통제) 4개 영역은 실제로 구현하고 검증까지 했습니다. **Artifacts**
(SBOM)는 생성까지만 하고 서명, 프로버넌스는 구현하지 않았고, **Source Code**(정적 코드 리뷰)는
LLM 기반 악성코드 탐지로 일부만 다룹니다. 전 영역을 다 커버한다고 주장하진 않습니다.

| 영역 | 지표 | Before | After |
|------|------|--------|-------|
| 타이포스쿼팅 | Recall | 50.0% | **100%** |
| 타이포스쿼팅 | F1 Score | 66.7% | **100%** |
| 악성코드 탐지 (벤치마크) | FP Rate | 20.0% | **10.0%** |
| 악성코드 탐지 (벤치마크) | Precision | 83.3% | **90.9%** |
| 악성코드 탐지 (Flask 실적용) | 오탐 | 11건 | **2건 (81.8% 제거)** |
| 분석 성능 (Flask) | 총 소요시간 | 11분 42초 (실측) | **실측 19.4% 단축. 최초 추정(70%)과는 다름, 아래 각주 참고** |
| AI 코드 리뷰 CodeBERT (재학습) | Recall / Precision / F1 | 0.5 / 1.0 / 0.667 (36개 표본) | **0.714 / 0.833 / 0.769 (57개 표본, 계산상)** |
| 라이선스 판정 정확도 | REVIEW 판정 시 `review_count` | 0건(판정과 불일치) | **실제 사유 건수와 일치** |
| 라이선스 예외(waiver) 거버넌스 | 만료일 없는 예외 | 영구 적용 | **사유/만료일 필수 + 90일 상한 + 14일 사전 경고** |
| Sandbox Worker 격리 통제 | `--cap-drop=ALL` 미적용 시 raw socket 생성 | 성공 | **차단(`PermissionError`)** |
| GitHub CI 연동 | 외부 레포 자동 연동(공개/비공개 레포 실제 검증) | 기능 없음 | **버튼 한 번으로 CI 설정 커밋 + 리포트 수신 + 재실행** |
| 조치 트래킹 | 발견된 문제의 신규/해결/진행 중 분류 | 기능 없음(스캔 결과만 나열) | **연속 스캔 비교로 분류 + 미해결 경과일 계산** |
| CI 연동 ↔ AI 분석 파이프라인 | 연결된 레포가 받는 분석 깊이 | 라이선스/타이포스쿼팅 판정만(얕음) | **"직접 검색"과 같은 SBOM/악성코드 LLM/취약점 우선순위 전체 분석 자동 트리거** |
| 캘린더 날짜 정확도 | KST 환경에서 스캔 시각 표시 | 최대 9시간(날짜 경계 시 하루) 오차 | **naive UTC 문자열 명시적 파싱으로 정확히 일치** |

> **분석 성능 각주**: "70% 단축" 추정치는 실측으로 4.0~19.4%로 정정됐습니다. 자세한 원인은 아래 펼치기 참고.

<details>
<summary>왜 70%가 아니라 19.4%인가</summary>

`_llm_filter_malware()`를 직접 호출해 순차 처리 대비 4-thread 동시 처리를 비교 측정했습니다. 운영 설정(`docker-compose.yml`에 반영된 Ollama `OLLAMA_NUM_PARALLEL=4`) 기준 실측 단축률은 **19.4%**(128.17초 → 103.25초)입니다. 기본값(`OLLAMA_NUM_PARALLEL=1`)에서는 4.0%(186.42초 → 178.97초)에 그칩니다.

"70%"는 호출 간격 평균값으로 계산한 추정치였고, Ollama가 요청을 직렬 처리하는 데다 Mac의 CPU 8코어를 4개 요청이 나눠 쓰는 구조(`NumThreads:8, Parallel:4`)라 "독립된 워커 4개가 동시에 돈다"는 전제가 성립하지 않아 실측치가 그보다 낮습니다. 추가 개선은 코드가 아니라 더 많은 코어나 GPU(현재 compose는 GPU 미요청)가 있어야 가능합니다. 자세한 내용은 [docs/malware-detection-optimization.md](docs/malware-detection-optimization.md) 참고.

</details>

<br>

## 시연

| 시연 항목 | 설명 |
|-----------|------|
| GitHub 분석 | GitHub URL 입력 → 실시간 진행률 → 대시보드 (SBOM, 취약점, 악성코드, 타이포스쿼팅) |
| PyPI/npm 분석 | 패키지명 입력 → 사전 타이포스쿼팅 검사 → 설치 → 분석 결과 |
| LLM 오탐 필터링 | 악성코드 탭에서 AI 판단 결과 표시 (safe/malicious 라벨) |
| AI 보안 리포트 | AI Insights 탭에서 위험도 점수, 우선순위, 수정 제안 확인 |

(위 상단 데모 화면과 같은 흐름입니다.)

### PyPI, npm 패키지 분석 <br>

PyPI 패키지 `requests 2.26.0`을 입력하면, 설치 전에 먼저 타이포스쿼팅 사전 검사를 통과시킨 뒤
실제로 설치해 SBOM과 취약점을 분석한 결과가 나옵니다.

![Image](https://github.com/user-attachments/assets/3760888a-f1e3-4bd2-b2a6-2b5c758149f5)

npm 패키지 `axios 0.21.0`도 같은 흐름(사전 검사 → 설치 → 분석)으로 결과를 보여줍니다.

![Image](https://github.com/user-attachments/assets/91c4c144-e2e3-4762-ac9a-d6cf681d0cf0)

GitHub 레포 분석 화면(SBOM, 취약점, 악성코드, AI Insights 탭 포함)은 아래 "마이페이지" 데모의
"직접 검색" 분석 결과 스크린샷에서 같은 화면을 실제 데이터와 함께 확인할 수 있습니다.

<br>
<br>

### 마이페이지: CI 연동 & 조치 트래킹 (실제 화면) <br>

위 "직접 검색" 데모들은 그 자리에서 한 번 분석하고 끝나는 화면입니다. 마이페이지는 그 분석이
날짜별로 쌓이고, 외부 CI가 자동으로 보고하고, 조치됐는지까지 추적되는 화면입니다.

**캘린더: 날짜별 스캔 기록** (연속 스캔이 카드 하나로 묶이고, "더보기"로 전체 분석까지 연결됩니다)

![마이페이지 캘린더](docs/screenshots/mypage-calendar.png)

> 화면의 "검토 1257건"은 금지나 위반이 아니라, 라이선스 필드가 비어 있거나(옛날 패키지) `SEE
> LICENSE IN LICENSE.txt`처럼 SPDX 형식이 아니라서 **자동으로 판정을 못 내려 사람 확인이
> 필요한 패키지 수**입니다. 그래서 조치 트래킹(신규/해결/진행 중) 집계에서도 일부러 제외합니다.
> 원인은 확인했지만 지금 당장 고치지는 않았습니다. Syft의 npm 카탈로거가 `package.json`의
> `license` 필드만 보고, 그게 없거나 SPDX 형식이 아니면 실제 LICENSE 파일 텍스트를 읽어
> 추정하는 폴백 없이 바로 "미판별" 처리하기 때문입니다. 고치려면 라이선스 텍스트 분류기
> (license-classifier/askalono류)를 별도로 붙여야 해서, 이번엔 우선순위가 낮은 추후
> 과제로 남겨두었습니다.

**CI/CD 연동 설정**: 연결된 레포, 토큰, GitHub 계정 연동

![CI 연동 설정](docs/screenshots/mypage-ci-settings.png)

**"직접 검색" 분석 결과**: SBOM, 취약점, 악성코드, AI Insights, 라이선스 컴플라이언스 탭

![분석 결과 대시보드](docs/screenshots/analysis-result.png)

<br>
<br>
<br>


## 기술적 의사결정 & 트러블슈팅

아래 13개 항목에 [보안]/[개발] 태그를 붙여뒀습니다. 보안은 탐지 로직, 격리, 거버넌스처럼 "무엇을 어떻게 잡아내는가"를, 개발은 아키텍처, 연동, 성능처럼 "그걸 어떻게 안정적으로 돌아가게 만드는가"를 다룹니다.

- **보안**: 타이포스쿼팅 탐지 고도화, 설치 전 사전 검사, Sandbox Worker 동적 분석, SBOM 품질/라이선스 거버넌스, 악성코드 LLM 필터링과 CodeBERT(개발과 겹침)
- **개발**: Celery/Redis 아키텍처, 프론트엔드 정합성, LLM 파이프라인 전환, PyPI/npm AI 연동, 패키지 독립화, GitHub CI/CD 연동, 배포 계획

### [개발] 아키텍처 의사결정 (Celery, Redis, Docker Compose)
> [ARCHITECTURE_DECISIONS.md](docs/ARCHITECTURE_DECISIONS.md)

- 보안 분석은 CPU 바운드(Trivy/YARA)와 I/O 바운드(git clone/패키지 설치/LLM 호출)가 혼재되어 있어, FastAPI에서 동기 처리하면 응답 지연과 GIL 병목이 발생하였습니다.
- Celery 워커를 별도 프로세스로 분리하여 분석을 백그라운드에서 수행하고, FastAPI는 task_id 즉시 반환에 집중하도록 구조를 설계하였습니다.
- RabbitMQ를 제거하고 Redis 1개로 브로커 + 캐시 + Pub/Sub 3가지 역할을 통합하여 인프라를 단순화하였습니다.
- 6개 서비스 간 의존성(Redis → Backend/Worker/Sandbox-Worker → Frontend)을 Docker Compose의 `depends_on` + `healthcheck`로 실행 순서를 보장하였습니다.

### [보안] 타이포스쿼팅 탐지 고도화
> [SECURITY_ENHANCEMENT.md](docs/SECURITY_ENHANCEMENT.md)

- 실제 악성 패키지 `browser-cookies3` (196회 다운로드, 비밀번호와 Discord 토큰 탈취)를 기존 탐지 로직이 놓치는 것을 확인하였습니다.
- SequenceMatcher 1개 + 패키지 10개 → 4종 알고리즘(Levenshtein, Char Swap, Char Insertion, SequenceMatcher) + 100+개 패키지로 확장하였습니다.
- Recall 50% → 100%, F1 Score 66.7% → 100%로 개선되었습니다 (표본 28개, 악성 12 / 정상 16).
- 실제 외부 오픈소스(PyScada)를 검사해보다가, 편집거리 규칙이 길이와 무관하게 거리 2까지 허용해 정상 패키지 `h5py`를 `mypy`로 오탐하는 것을 발견하였습니다. 이름이 6자 미만이면 거리 1, 그 이상이면 거리 2로 길이별 기준을 좁혀 해결하고, `h5py`를 정밀도 회귀 표본에 추가하였습니다.

### [보안/개발] 악성코드 LLM 2단계 필터링 & 성능 최적화
> [SECURITY_ENHANCEMENT.md](docs/SECURITY_ENHANCEMENT.md), [malware-detection-optimization.md](docs/malware-detection-optimization.md)

- 키워드 매칭만으로는 테스트 코드의 `SECRET_KEY="test"`를 하드코딩 키로 오탐하는 문제가 있었습니다 (FP Rate 20%, Precision 83.3%).
- LLM(Ollama) 2차 판단을 추가하여 "테스트 코드인지 실제 악성인지" 판별하도록 하였습니다 → FP Rate 10%, Precision 90.9%로 개선.
- Flask 실적용 시 11건 오탐 중 9건을 제거하였습니다.
- YARA 룰 컴파일을 파일별 200회 → 1회로 최적화하고, LLM 호출을 `ThreadPoolExecutor(4)`로 동시에 보내도록 수정하였습니다(멀티코어 병렬이나 asyncio가 아니라 I/O 대기 중 GIL이 풀리는 동시성). 분석 시간은 실측 기준 19.4% 단축됐습니다. "70%"로 추정했다가 실측으로 정정한 과정은 위 "주요 성과" 표의 각주 참고.
- LLM을 쓰는 지점 9곳을 전수 점검하다가, 응답 파싱이 `"safe" in answer`를 먼저 검사해 모델이 `"unsafe"`라고 답해도 그 안에 `"safe"`가 부분 문자열로 들어있어 **정반대로 기록되는 버그**를 발견하였습니다. `"malicious"/"unsafe"` 검사를 `"safe"`보다 먼저 하도록 순서를 바꿔 수정하였습니다(참고용 필드라 최종 판정을 뒤집은 적은 없으나, 노출되면 거짓 안심을 줄 수 있었습니다).

<details>
<summary>왜 LLM을 썼고, 왜 "일부만"인가</summary>

키워드 매칭만으로는 코드의 "의도"를 구분할 수 없습니다. `base64.b64encode(image)`(이미지 인코딩)와 `base64.b64encode(password)`(비밀번호 탈취)는 키워드가 완전히 같아서, 키워드를 늘릴수록 오탐만 같이 늘어나는 구조였습니다(FP Rate 20%). 그래서 키워드로 1차 필터링한 코드만 LLM(Ollama)에 보내 "이 코드가 왜 이 키워드를 쓰는지" 판단하게 하는 2차 검증을 추가했습니다(`llm_sast.py`).

다만 이 구조는 두 가지로 범위가 제한됩니다.

- **LLM이 전체 코드를 스캔하지 않습니다.** 키워드 1차 필터가 이미 의심 표시한 파일만 LLM이 받아 재판단하므로, 1차 필터가 아예 못 잡은 코드는 LLM도 보지 못합니다. 오탐(FP) 제거엔 효과가 있었지만(81.8% 제거), 탐지 범위(Recall)를 넓히는 역할은 아닙니다.
- **다루는 범주가 "악성코드 패턴"(데이터 탈취, 원격 코드 실행, 난독화된 페이로드 복호화 등)뿐입니다.** SQL injection·XSS 같은 일반 SAST 취약점 클래스나 비즈니스 로직 결함은 범위 밖입니다.
- **판단 자체도 경량 모델(1B)이라 불안정합니다.** 운영 설정(`docker-compose.yml`)은 `llama3.2:1b`를 쓰는데, `subprocess.run(["git", "clone", ..., url, dest])`처럼 명령어가 고정 리스트고 `shell=True`도 아닌 안전한 코드(벤치마크의 `subprocess_legit.py`)조차 여전히 `"malicious"`로 오판합니다. 입력이 외부에서 오는지, 그 입력이 셸로 그대로 실행되는지 같은 데이터플로를 추론하는 능력이 1B 모델에는 부족해서, 원래 없애려던 "표면적 키워드만 보고 위험 판정"과 비슷한 패턴으로 되돌아갑니다. 더 큰 모델(8B+)이면 개선될 것으로 보이나, 실제로 바꿔서 검증한 벤치마크는 아직 없습니다(`docs/SECURITY_ENHANCEMENT.md` 2-8).

</details>

### [보안/개발] CodeBERT 분류 헤더 미학습 버그 수정 및 파인튜닝

- AI 코드 리뷰(`/ai/code-review`, 아직 프론트엔드 미노출)의 종합 점수는 패턴매칭 60% + 엔트로피 40%에 CodeBERT 분류기 점수를 가중 평균하는 구조였습니다. `AutoModelForSequenceClassification.from_pretrained("microsoft/codebert-base", num_labels=2)`로 모델을 불러오기만 하고 분류 헤더(`num_labels=2`로 새로 붙는 레이어)를 학습시킨 적이 없어서, 추론마다 그 레이어가 랜덤 초기화된 상태로 쓰이고 있었습니다. 같은 입력을 3회 반복 추론해 점수가 매번 달라지는 것으로 확인했습니다(0.4846 / 0.4094 / 0.4722).
- 해당 가중치를 종합 점수에서 제외하고(패턴 60% + 엔트로피 40%로 재조정) 안전하게 운영하는 한편, 라벨 데이터셋(악성/정상 코드 36개 → 57개)을 구축해 AdamW 옵티마이저로 12 epoch 파인튜닝했습니다. train/val을 클래스 비율 유지한 채 분리하고, epoch마다 val F1을 기록해 최고 시점의 체크포인트만 저장하는 방식으로 과적합을 억제했습니다. recall 0.5 → 0.714, precision 1.0 → 0.833(트레이드오프), F1 0.667 → 0.769로 개선해 20% 비중만 다시 반영했고(기존 40%보다 낮춤), 체크포인트가 없는 환경(CI 등)에서는 패턴+엔트로피로 자동 폴백합니다.

<details>
<summary>구현 세부: `train_classifier.py`</summary>

학습 스크립트는 `backend/app/services/ai/training/train_classifier.py`입니다. 데이터셋은 이 레포에 기록된 실제 공급망 공격 패턴(dYdX 탈취, browser-cookies3류, 다단계 난독화, 역쉘 등)에서 가져온 악성/정상 코드 예시이고, 클래스별로 따로 섞어 train/val 비율을 맞추는 stratified split을 씁니다. 매 epoch 끝에 val 세트로 precision/recall/F1을 재계산하고, 지금까지의 최고 val F1 시점의 가중치만 `copy.deepcopy`로 보관합니다(마지막 epoch를 그냥 저장하면 과적합된 상태를 쓰게 되기 때문입니다). `weight_decay=0.01`로 약한 L2 정규화도 겁니다. 매번 같은 입력에 같은 점수가 나오는 결정론성도 확인했습니다.

</details>

**다만 이게 "믿을 만하다"는 뜻은 아닙니다.** recall 0.714는 보안 탐지기 기준으로는 여전히 낮고,
57개짜리 데이터셋으로는 과적합 위험도 큽니다. 실제로 쓸 만해지려면 수백~수천 건의 실제 악성/정상
코드 라벨이 필요하다고 판단해 그 상태를 솔직하게 남겨뒀습니다. 이번 작업의 성과는 "학습 파이프라인
자체를 만들어 돌려봤다"는 것이고, 데이터만 더 모으면 재학습해서 비중을 다시 올릴 수 있는 상태로
남겨둔 것입니다.

### [보안] 설치 전 타이포스쿼팅 사전 검사
> [SECURITY_ENHANCEMENT.md](docs/SECURITY_ENHANCEMENT.md)

- PyPI 패키지의 `setup.py`는 설치 시점에 자동 실행되므로 **설치 자체가 공격 벡터**입니다.
- 삭제된 악성 패키지(`browser-cookies3`)는 `pip install` 실패 → 검사 자체가 수행되지 않는 문제가 있었습니다.
- 설치 전 사전 검사 API(`/pypi-npm/pre-check`)를 추가하여 패키지명만으로 타이포스쿼팅 여부를 판단하고, 의심 시 설치를 차단하도록 하였습니다.

### [개발] 프론트엔드-백엔드 데이터 정합성
> [SECURITY_ENHANCEMENT.md](docs/SECURITY_ENHANCEMENT.md)

- 백엔드 응답 키(`typosquatting_analysis`)와 프론트엔드 기대 키(`typosquatting_results`)가 불일치하여 대시보드 탭이 전부 0건으로 표시되는 문제를 해결하였습니다.
- `g_dashboard` 엔드포인트를 집계 API로 리팩토링하여 한 번의 호출로 모든 탭 데이터를 반환하도록 수정하였습니다.

### [개발] LLM 파이프라인 아키텍처 전환
> [SECURITY_ENHANCEMENT.md](docs/SECURITY_ENHANCEMENT.md)

- LLM 판단을 API 응답 시점에서 호출하면 대시보드 로딩에 5분 이상 소요되고, 매번 결과가 달라지는 문제가 있었습니다.
- LLM 호출을 Celery 백그라운드 파이프라인으로 이동하여 분석 시 한 번만 실행하고 Redis에 캐시하도록 전환하였습니다.

### [개발] PyPI/npm 분석 결과의 AI 기능 연동
> [SECURITY_ENHANCEMENT.md](docs/SECURITY_ENHANCEMENT.md)

- AI 엔드포인트 5개가 GitHub 분석 캐시(`dashboard:{name}`)만 조회하여, PyPI/npm으로 분석한 패키지는 AI 인사이트 탭이 전부 404로 비어 있었습니다.
- 캐시 조회를 `_get_analysis_data()` 한 곳으로 모으고, PyPI/npm 캐시(`store_task:{name}`)를 함께 조회하도록 확장하였습니다.
- AI 서비스 3개(`risk_scorer`, `summarizer`, `vulnerability_prioritizer`)를 수정하는 대신, 경계에서 한 번 변환하는 `_normalize_pypi_data()`로 Trivy와 SBOM 원본을 GitHub 분석 구조에 맞추었습니다.
- 프론트엔드는 `/analysis?package=` 로 들어온 대상을 읽지 못하고 있어, `url`이 없으면 `package` 파라미터를 사용하도록 수정하였습니다.

### [개발] 핵심 탐지 로직의 독립 패키지화 (typosquat-guard, license-gate)
> [typosquat-guard/README.md](typosquat-guard/README.md)

- 타이포스쿼팅 탐지(PyPI/npm/Maven/NuGet 4개 생태계)와 라이선스 반입 정책 판정을 OSSGuard 백엔드 코드베이스에서 독립 Python 패키지(`ossguard-typosquat-guard`, `ossguard-license-gate`)로 분리하였습니다. 그 덕분에 OSSGuard를 쓰지 않는 다른 프로젝트의 CI에도 `pip install`이나 `docker pull` 한 줄로 그대로 가져다 쓸 수 있습니다.
- 백엔드는 이 패키지를 의존성으로 가져와 재노출(re-export)하는 얇은 래퍼로 바뀌어, 알고리즘을 고치면 운영 서비스와 CI 게이트가 동시에 같은 코드로 바뀝니다.
- 각 패키지에 Dockerfile + GitHub Actions composite action(`action.yml`)을 추가하고 GHCR에 이미지를 퍼블리시해, GitHub Actions가 아닌 CI(GitLab CI/Jenkins)에서도 쓸 수 있게 하였습니다.

### [개발] 외부 레포 CI/CD 연동: GitHub 레포 자동/수동 연동
> [docs/security/github-repo-auto-connect-explained.md](docs/security/github-repo-auto-connect-explained.md)

쉽게 설명하면 이렇습니다. 다른 레포의 CI에서 `ossguard-license-gate`/`ossguard-typosquat-guard`를 돌리면, 그 결과가 OSSGuard 마이페이지로 올라와서 날짜별로 조회할 수 있습니다. "외부 레포 CI 연동"과 "웹에서 기록 보기"는 하나로 이어진 같은 기능인 셈입니다. CI가 검사하고 보고하면, 웹이 그 보고를 쌓아서 날짜/레포별로 보여줍니다.

CI 종류에 따라 연동 방식이 다릅니다.

| CI 종류 | 연동 방식 | 자동 CI 게이트 | 마이페이지 리포팅 |
|---------|-----------|----------------|-------------------|
| GitHub Actions | 마이페이지에서 버튼 한 번 → 워크플로 + Secrets 자동 커밋 | O | O |
| GitLab CI, Jenkins 등 | `pip install`/`docker pull`로 CLI 직접 설치 + 환경변수 2개(`OSSGUARD_REPORT_URL`, `OSSGUARD_REPORT_TOKEN`) 추가 | O (CLI가 직접 종료 코드로 막음) | O (동일) |

```mermaid
flowchart LR
    subgraph ext["외부 레포"]
        GHA["GitHub Actions"]
        GL["GitLab CI / Jenkins"]
    end

    subgraph auto["GitHub 전용: 버튼 한 번"]
        OAuth["마이페이지에서<br/>레포 연동 버튼 클릭"]
        Commit["워크플로 + Secrets<br/>자동 커밋"]
    end

    subgraph manual["GitHub 외 CI: 수동 설정"]
        Manual["pip install 또는<br/>docker pull로 CLI 직접 설치"]
        EnvVar["OSSGUARD_REPORT_URL,<br/>OSSGUARD_REPORT_TOKEN 환경변수만 추가"]
    end

    CLI["typosquat-guard / license-gate CLI 실행"]
    Verdict{"반입 금지 항목<br/>발견?"}
    Pass["exit 0<br/>CI 스텝 성공"]
    Fail["exit 1<br/>CI 스텝 실패<br/>→ 워크플로 전체 '실패' 표시"]
    Branch["레포 브랜치 보호 규칙에<br/>이 스텝을 '필수 상태 검사'로<br/>지정해야 머지 자체가 막힘"]
    Report["POST /ingest/snapshot"]
    BE["OSSGuard Backend"]
    MyPage["마이페이지: 날짜별 기록, 조치 트래킹"]

    GHA --> OAuth --> Commit --> CLI
    GL --> Manual --> EnvVar --> CLI
    CLI --> Verdict
    Verdict -- No --> Pass
    Verdict -- Yes --> Fail --> Branch
    CLI --> Report --> BE --> MyPage
```

이 흐름은 두 단계로 나뉩니다.

- **1단계, CI가 실제로 막는가**: `license-gate`/`typosquat-guard` CLI는 반입 금지 항목을 찾으면 종료 코드 `1`을 내고, GitHub Actions는 그 스텝이 실패하면 워크플로 전체를 "실패"로 표시합니다. 여기까지는 자동입니다. 다만 "실패 표시"와 "머지 차단"은 다른 일입니다 — 실제로 머지를 막으려면 레포 설정에서 이 체크를 브랜치 보호 규칙의 필수 상태 검사(required status check)로 지정해야 하고, 지정하지 않으면 CI가 빨갛게 실패해도 머지는 그냥 됩니다(private 레포의 브랜치 보호는 GitHub Pro 필요).
- **2단계, 웹에서 결과를 보는가**: 같은 CLI 호출이 `OSSGUARD_REPORT_URL`/`OSSGUARD_REPORT_TOKEN`으로 `/ingest/snapshot`에도 결과를 보냅니다(리포팅은 부가 기능이라 실패해도 CI 결과엔 영향 없음). 마이페이지에서 날짜를 클릭하면 그날 스캔 기록이, 레포를 고르면 "조치 트래킹" 패널이 신규/해결/진행 중을 보여줍니다.

<details>
<summary>자동 연동이 실제로 커밋하는 워크플로 (전체 소스)</summary>

마이페이지의 안내문과 자동 커밋이 같은 템플릿(`build_workflow_yaml()`, `backend/app/services/github_repo_sync.py`)을 써서, "안내대로 했는데 자동 연동이랑 다르다"는 혼란이 없습니다. GHCR에 퍼블리시해둔 Docker 이미지를 `docker run`으로 직접 돌리는 방식이라(이 레포 자신을 `uses: hancrysta1/OSSguard@main`처럼 참조하지 않음 — OSSguard 레포가 private이라 외부 레포가 그 액션을 못 가져다 씀), Grype/Trivy/Gitleaks의 공식 Action처럼 `uses:` 한 줄로 끝내지 못하고 `run: docker run ...`을 직접 씁니다.

```yaml
name: OSSGuard Check

on:
  push:
    branches: [main]
  pull_request:

jobs:
  ossguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: License Gate
        run: |
          docker run --rm -v "${{ github.workspace }}:/workspace" \
            -e OSSGUARD_REPORT_URL="https://<ossguard-api>/ingest/snapshot" \
            -e OSSGUARD_REPORT_TOKEN="${{ secrets.OSSGUARD_CI_TOKEN }}" \
            -e GITHUB_SHA -e GITHUB_REF_NAME -e GITHUB_SERVER_URL \
            -e GITHUB_REPOSITORY -e GITHUB_RUN_ID \
            ghcr.io/hancrysta1/ossguard-license-gate:latest

      - name: Typosquat Guard
        run: |
          docker run --rm -v "${{ github.workspace }}:/workspace" \
            -e OSSGUARD_REPORT_URL="https://<ossguard-api>/ingest/snapshot" \
            -e OSSGUARD_REPORT_TOKEN="${{ secrets.OSSGUARD_CI_TOKEN }}" \
            -e GITHUB_SHA -e GITHUB_REF_NAME -e GITHUB_SERVER_URL \
            -e GITHUB_REPOSITORY -e GITHUB_RUN_ID \
            ghcr.io/hancrysta1/ossguard-typosquat-guard:latest
```

게이트는 코드 어디에도 명시적으로 안 적혀 있습니다 — `docker run`이 컨테이너의 종료 코드를 그대로 돌려주고, `run:` 스텝이 비정상 종료되면 GitHub Actions가 그 스텝과 워크플로를 자동으로 "실패"로 표시하는, 셸 스크립트의 기본 동작 그 자체를 씁니다(`license-gate/src/ossguard_license_gate/cli.py`가 위반 시 `return 1`).

</details>

- 레포 목록 조회, 공개/비공개 레포 자동 연동(버튼 한 번으로 CI 워크플로 커밋 + GitHub Actions Secrets 등록, PyNaCl sealed box 암호화 + 워크플로 재실행), 원하면 수동 안내(토큰 + YAML)도 제공합니다. GitHub access token은 저장하지 않습니다. 매 호출마다 새로 교환하고 함수 호출 범위를 벗어나면 버립니다.
- 자동 커밋되는 워크플로 파일은 모든 레포에 똑같습니다. Java/Python/Node/C# 중 어떤 언어인지 미리 판별해서 다른 설정을 넣지 않고, license-gate/typosquat-guard Docker 이미지 2개를 그대로 실행합니다. 어떤 의존성 파일이 있는지는 그 컨테이너 안에서 실행 시점에 자동으로 찾습니다.

<details>
<summary>어떻게 언어별 분기 없이 동작하는가</summary>

핵심은 "언어가 뭔지 판단하는 시점"을 CI 설정을 커밋할 때가 아니라, 컨테이너가 레포를 열어보는 실행 시점으로 미룬 것입니다. 그래서 커밋하는 워크플로 YAML 자체는 모든 레포에 한 글자도 다르지 않습니다.

```mermaid
flowchart LR
    Repo["레포<br/>(언어 무관)"] --> WF["커밋되는 워크플로<br/>(모든 레포 동일 YAML)"]
    WF --> LG["license-gate 컨테이너<br/>Syft가 디렉터리를 보고<br/>생태계를 스스로 인식"]
    WF --> TG["typosquat-guard 컨테이너<br/>실행 시점에 requirements*.txt /<br/>pyproject.toml / package.json /<br/>pom.xml / build.gradle[.kts] /<br/>*.csproj / packages.config 탐색"]
    LG --> Result["판정 + /ingest/snapshot 리포팅"]
    TG --> Result
```

- **license-gate**는 Syft에 의존하는데, Syft 자체가 지원하는 생태계가 수십 개라 거의 모든 언어의 SBOM/라이선스를 뽑아냅니다.
- **typosquat-guard**는 자체적으로 7종 의존성 파일 패턴을 봅니다 — Python(`requirements*.txt`, `pyproject.toml`), Node(`package.json`), Java(`pom.xml`, `build.gradle[.kts]`), .NET(`*.csproj`, `packages.config`). 이 4개 생태계 밖(Go, Rust, Ruby 등)은 아직 지원하지 않으므로, "모든 프로젝트"보다는 "주요 생태계는 사전 분기 없이 전부"가 정확한 표현입니다.
- 참고로 이 범용성은 **CI 연동 경로**(이 CLI/Docker 이미지 2개) 한정입니다. 웹에서 직접 분석을 돌리는 "직접 검색" 백엔드 파이프라인의 타이포스쿼팅 검사는 `requirements.txt` 하나만 보기 때문에 같은 범용성이 없습니다(`docs/SECURITY_ENHANCEMENT.md` 2-8의 "pyproject.toml 미지원" 참고).

</details>

- 신원 연결(스코프 없음)과 레포 자동 연동(`repo`+`workflow` 스코프)의 OAuth 동의 범위를 점진적으로 분리하되, 콜백 URL은 GitHub OAuth App 설정에 1개만 등록하면 되도록 통합하였습니다. 처음엔 `public_repo`로 공개 레포만 지원했다가, 비공개 레포까지 지원하기로 하면서 `repo`로 넓혔습니다(사용자의 모든 비공개 코드 접근을 요구하는 트레이드오프를 명확히 인지하고 선택).
- 실제 공개 레포 + 실제 GitHub 계정으로 끝까지 연동을 시도하며 발견한 버그 4건(OAuth 콜백 URL 분산, `workflow` 스코프 누락으로 커밋 404 실패, DB 유니크 제약으로 연결 해제 후 재연결 불가, Java/Maven/Gradle 레포 CI 100% 실패 위험)을 전부 수정하였습니다. 설계 문서나 단위 테스트로는 드러나지 않고 실제 연동을 끝까지 돌려야만 보이는 문제들이었습니다.
- OAuth 자동 연동, GitHub Actions Secrets/워크플로 커밋은 위 표처럼 GitHub 전용입니다. CI 시스템과 무관하게 동작하도록 CLI와 리포팅을 분리해 설계했기 때문에, GitHub 외 CI에서도 리포팅과 조회는 그대로 동작합니다(typosquat-guard/README.md의 "CI 시스템별 연동", license-gate/README.md의 "Docker 이미지로 쓰기" 참고).

### [개발] CI 연동 레포에도 "직접 검색"과 같은 전체 AI 분석 파이프라인 적용

- license-gate/typosquat-guard는 Ollama 없이 돌아가는 가벼운 CI 게이트라, 연결된 레포는 라이선스/타이포스쿼팅 판정만 받고 "직접 검색"의 SBOM, 악성코드 LLM 판단, AI 요약은 못 받았습니다. 결과가 눈에 띄게 얕았습니다.
- 커밋마다 가벼운 체크를 보고받을 때, 아직 안 돌린 커밋이면 "직접 검색"과 같은 백엔드 분석을 백그라운드에서 트리거하게 했습니다. 같은 코드를 타므로 결과도 똑같이 풍부해집니다.
- 버그 2건도 같이 고쳤습니다. 같은 커밋인데 라이선스/타이포스쿼팅 카드가 둘로 나뉘어 보이던 것, 그리고 브라우저가 서버 UTC 시각을 한국시간으로 잘못 읽어 캘린더 날짜가 하루 밀려 보이던 것.

<details>
<summary>검증 과정, 그리고 덤으로 발견한 빌드 실패</summary>

마이페이지 캘린더 카드에는 회색 "더보기" 버튼을 달아 전체 분석 결과 페이지로 바로 가게 했고(사용자가 직접 검색한 게 아니므로 홈페이지 "최근 분석 기록"에는 안 섞입니다), 알림 벨도 진행 중인 분석을 폴링해서 보여주도록 확장했습니다.

검증은 실제로 Celery 워커를 띄워 끝까지 돌려보는 방식으로 했습니다. Ollama가 꺼져 있어도 악성코드 탐지의 LLM 단계만 조용히 건너뛰고 크래시 없이 완료되는 것, 완료 즉시 알림이 사라지는 것, "더보기" 버튼이 실제 결과(패키지 1257개, 취약점 210건)를 보여주는 것까지 확인했습니다.

시간대 버그는 당일 오전엔 실제 스캔 기록이 없는 계정으로 테스트해서 못 봤다가, 데이터가 쌓인 뒤에야 드러났습니다. 그리고 이 작업 도중 `docker compose build`를 처음 돌려보고서야, typosquat-guard를 독립 패키지로 뗀 뒤로 아무도 backend 이미지를 그 상태로 빌드해본 적이 없어서 빌드 자체가 실패하고 있었다는 것도 발견해 같이 고쳤습니다.

</details>

### [보안] 동적 분석: Sandbox Worker (RFC-0002)
> [docs/security/sandbox-worker-explained.md](docs/security/sandbox-worker-explained.md), [docs/RFC-0002-sandbox-worker.md](docs/RFC-0002-sandbox-worker.md)

- SCA(CVE 대조)는 "이미 신고된 취약점"만 찾아, 오늘 올라온 타이포스쿼팅/악성 패키지는 그대로 통과합니다. 그래서 패키지를 Docker 격리 환경에서 실제로 설치해보고 설치 스크립트의 행동(네트워크 시도, 민감 경로 접근, 셸 실행)을 관찰하는 동적 분석을 추가했습니다.
- `--network none` + `--cap-drop=ALL` + 리소스 제한으로 격리하고, 실제 공격(연결 시도, 로그 삭제, 포크/메모리 폭탄, raw socket 생성)으로 침투 테스트해 전부 차단을 확인했습니다.
- 정적 분석(YARA/LLM)이 의심 신호를 준 패키지만 동적 분석으로 올리는 계층적 에스컬레이션 구조로, 모든 패키지에 매번 돌리지 않습니다.
- `docker.sock`에 접근하는 이 분석만 Celery 워커와 큐를 분리했습니다(`worker` vs `sandbox-worker`). 격리가 뚫려도 블라스트 레이디어스를 그 프로세스 하나로 한정하기 위해서입니다.
- 실제 PyPI 패키지(`six`)로 끝까지 돌려보면서 실행 버그 3건(의존성 교체, `--tmpfs` 권한 문제, 타임아웃 30초→60초)과 배선 버그 1건(`celery_app.py`의 `include` 목록 누락)을 발견해 배포 전에 고쳤습니다. 설계 리뷰만으론 안 보이던 문제들이었습니다.

<details>
<summary>행동 판정 로직(behavior_rules.py)을 어떻게 설계했는지</summary>

strace 원시 로그를 clean/suspicious/malicious로 판정하는 로직은 참고할 범용 오픈소스 도구가 없어 직접 설계했습니다. 가설로 추가한 신호(읽기전용 파일시스템 쓰기 거부)는 정상 패키지(`six`)로 실제 설치해보니 `__pycache__` 캐싱 시도가 전부 걸리는 순수 노이즈로 드러나 제거했고, `socket()` 생성 자체도 IPv6 지원 확인용 호출이 흔해 오탐을 일으켜 `connect`/`sendto`(실제 연결 시도)로 범위를 좁혔습니다. 설계 문서가 아니라 정상 패키지 실측으로 신호를 가려냈습니다. RFC-0002 §10은 운영 배치 시 이 워커를 아예 다른 호스트로 분리하라고 규정합니다.

</details>

### [보안] 오픈소스 반입 거버넌스: SBOM 품질 점수 & 라이선스 예외 규율
> [docs/security/sbom-vex-insights.md](docs/security/sbom-vex-insights.md), [docs/security/cicd-sca-insights.md](docs/security/cicd-sca-insights.md)

- "SBOM이 있다/없다"가 아니라 "그 SBOM이 얼마나 믿을 만한가"를 보도록, 패키지 단위 필드 충족률(버전/라이선스/PURL/체크섬/공급자)과 2026 CISA 최소 요소 문서 메타데이터(포맷, 도구, 생성 맥락)를 집계하는 SBOM 품질 점수를 추가하였습니다. 미구현인 서명(author signature)은 거짓으로 채우지 않고 `null`로 명시합니다.
- 라이선스 예외(waiver)에 사유와 만료일을 필수로 강제하고, 만료일은 오늘로부터 90일 상한, 14일 안쪽으로 다가오면 사전 경고를 띄우도록 하였습니다. 기존에는 만료일이 없으면 영구히 적용되는 상태였습니다.
- 외부 SBOM/VEX, CI-CD SCA 리서치를 반영하기 전에 핵심 날짜와 수치(CISA 발표일, EU CRA 규제 일정)를 공식 소스로 독립 재검증하였고, 이 저장소의 실제 기록으로 확인 안 되는 구체적 수치는 반영하지 않았습니다.
- SCA는 보통 "스캔"에서 끝나고 "그 발견이 조치됐는지"는 별도 트래킹이 필요하다는 공백을 메우기 위해, 연결된 레포의 같은 체크 종류(라이선스/타이포스쿼팅) 연속 스캔을 비교해 신규/해결/진행 중(+미해결 경과일)으로 분류하는 조치 트래킹(`/mypage/remediation`)을 추가하였습니다. 표시용으로 20개까지 잘리는 라이선스 미판별 목록처럼 신뢰할 수 없는 신호는 일부러 트래킹 대상에서 제외하였습니다.

### [개발] 배포는 아직 안 했다: 다음 단계로 생각 중인 것
> [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)에 실제 작업 순서(계정 생성부터 검증까지)를 정리해두었습니다.

지금까지는 전부 로컬 개발 환경에서 돌리고, 외부 CI가 결과를 보고받을 수 있게 할 때만 임시 터널(cloudflared)을 썼습니다. 실제 서버에 올라가 있는 상태는 아닙니다.

다음 단계로는 서버리스보다 **백엔드 전체(backend, worker, redis, ollama)를 Oracle Cloud 영구 무료 티어(Ampere A1, 최대 4코어/24GB RAM) VM 하나에, 프런트엔드는 Vercel에** 올리는 하이브리드로 가기로 했습니다. 완전 서버리스로 가려면 Ollama를 외부 LLM API로 바꿔야 하는데, 그건 "코드를 외부로 안 보낸다"는 지금까지의 설계 원칙과 어긋납니다.

다만 이 프로젝트는 실사용자가 있는 서비스가 아니라 포트폴리오/데모용이라, VM을 24시간 상시 켜둘 필요는 없다고 판단했습니다. Oracle Always Free는 꺼놔도 과금이 0원이라 "비용 낭비"는 아니지만, 아무도 안 쓰는 동안 인터넷에 노출된 서버를 계속 관리해야 하는 운영 부담은 실제로 듭니다. 그래서 **VM은 평소엔 꺼두고 데모나 면접처럼 보여줄 일이 있을 때만 켜는 방식**으로 운영할 계획입니다(단, 상시 연동 중인 외부 레포의 CI는 VM이 꺼진 동안엔 결과를 못 보낸다는 트레이드오프가 있다).

<br>

## 산출물

- OSSGuard 백엔드/프런트엔드 전체(이 저장소).
- 독립 공개 패키지 2개: `ossguard-typosquat-guard`, `ossguard-license-gate`. PyPI/Docker
  이미지(GHCR)로 배포해, OSSGuard를 쓰지 않는 다른 프로젝트의 CI에도 그대로 가져다 쓸 수 있습니다.
- 설계 문서: [RFC-0001](docs/RFC-0001-oss-intake-governance.md)(오픈소스 반입 거버넌스),
  [RFC-0002](docs/RFC-0002-sandbox-worker.md)(Sandbox Worker 동적 분석),
  [RFC-0003](docs/RFC-0003-scada-ics-extension.md)(PyPI/npm/Maven/NuGet 4개 생태계 지원은
  이미 완료, 이 RFC는 아직 없는 SCADA 시뮬레이터 테스트 환경에 대한 제안),
  [ARCHITECTURE_DECISIONS.md](docs/ARCHITECTURE_DECISIONS.md)(Celery, Redis, Docker Compose를
  왜 선택했는지).
- 배포 가이드: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)(Oracle Cloud + Vercel 하이브리드
  배포 작업 순서).
- 벤치마크 스크립트: 타이포스쿼팅, 악성코드(YARA/LLM) Before/After를 재현하는 스크립트
  (아래 "벤치마크" 참고).

<br>

## 실행 방법

```bash
# 1. 환경변수 준비 (최초 1회). JWT_SECRET이 없으면 docker-compose가 거부한다
cp .env.example .env
# .env에서 OSSGUARD_JWT_SECRET을 `openssl rand -hex 32` 결과로 채운다
# (마이페이지/GitHub 연동을 쓰려면 OSSGUARD_GITHUB_CLIENT_ID/SECRET도 채운다. .env.example 주석 참고)

# 2. 전체 서비스 실행
docker-compose up -d --build

# 3. LLM 모델 다운로드 (최초 1회)
docker exec ossguard-ollama-1 ollama pull llama3.2:1b
```

| 서비스 | 포트 | 설명 |
|--------|------|------|
| Frontend | http://localhost:3000 | React 대시보드 |
| Backend | http://localhost:8000 | FastAPI 서버 |
| Ollama | http://localhost:11434 | LLM 서비스 |

### 환경변수

전체 목록과 설명은 [.env.example](.env.example)이 기준입니다. 그중 동작에 필수인 것만 추리면:

| 변수 | 기본값 | 설명 |
|------|--------|------|
| `OSSGUARD_JWT_SECRET` | 없음 (필수) | 마이페이지 로그인 세션 서명 키. 비어 있으면 docker-compose가 기동을 거부한다 |
| `OSSGUARD_REDIS_HOST` | redis | Redis 호스트 |
| `OSSGUARD_OLLAMA_HOST` | http://ollama:11434 | Ollama 호스트 |
| `OSSGUARD_OLLAMA_MODEL` | llama3.2:1b | 사용할 LLM 모델 |
| `OSSGUARD_GITHUB_CLIENT_ID` / `_SECRET` | 없음 | GitHub 로그인, 레포 CI 자동 연동용 OAuth App (없으면 그 기능만 비활성) |
| `OSSGUARD_PUBLIC_API_URL` | http://localhost:8000 | 외부 CI/브라우저가 이 백엔드에 닿을 주소. 로컬 전용이면 기본값으로 충분 |

### 벤치마크

```bash
cd backend

# 타이포스쿼팅 Before/After
python3 tests/benchmark/run_typo_benchmark.py

# SAST Before/After
python3 tests/benchmark/run_benchmark.py

# LLM SAST Before/After (Ollama 필요)
bash tests/benchmark/run_llm_final.sh
```

<br>

## 프로젝트 구조

```
OSSguard/
├── backend/
│   ├── app/
│   │   ├── main.py                       # FastAPI 앱
│   │   ├── config.py                     # 환경변수 설정
│   │   ├── routers/
│   │   │   ├── github.py                 # GitHub 저장소 분석 API
│   │   │   ├── pypi_npm.py               # PyPI/npm 패키지 분석 + 사전검사
│   │   │   ├── ai.py                     # AI 보안 분석 (요약, 수정 제안, 챗봇)
│   │   │   ├── ws.py                     # WebSocket 실시간 진행률
│   │   │   ├── auth.py                   # GitHub OAuth 로그인/콜백
│   │   │   ├── github_repos.py           # 외부 레포 자동/수동 CI 연동
│   │   │   ├── ingest.py                 # CI로부터 스캔 결과 수신 (/ingest/snapshot)
│   │   │   ├── repos.py / mypage.py      # 연결된 레포 관리, 마이페이지 API(조치 트래킹 등)
│   │   ├── services/
│   │   │   ├── sbom.py / sbom_quality.py # SBOM 생성(Syft) + 품질 점수
│   │   │   ├── sca.py                    # CVE 스캔 (Trivy)
│   │   │   ├── malware.py                # 악성코드 탐지 (키워드 + YARA + LLM)
│   │   │   ├── typosquatting.py          # 타이포스쿼팅 (4종 알고리즘)
│   │   │   ├── dependency_confusion.py   # 디펜던시 컨퓨전
│   │   │   ├── mitre.py                  # CVE → CAPEC/CWE 라벨 매핑
│   │   │   ├── github_repo_sync.py       # CI 워크플로 생성, GitHub Actions API 연동
│   │   │   ├── remediation_tracking.py   # 연속 스캔 비교 → 신규/해결/진행 중 분류
│   │   │   ├── sandbox/                  # 동적 분석(Sandbox Worker) 격리 실행, 행동 규칙
│   │   │   └── ai/                       # AI 서비스 (llm_sast, risk_scorer 등)
│   │   └── workers/
│   │       ├── tasks.py                  # Celery 분석 파이프라인 (worker 큐)
│   │       ├── sandbox_tasks.py          # 동적 분석 작업 (sandbox-worker 전용 큐)
│   │       └── celery_app.py             # Celery 설정
│   ├── yara_rules/                       # YARA 룰 파일
│   └── tests/benchmark/                  # 벤치마크 스크립트
├── typosquat-guard/                      # 타이포스쿼팅 탐지, 독립 PyPI/Docker 패키지
├── license-gate/                         # 라이선스 반입 정책 판정, 독립 PyPI/Docker 패키지
├── frontend/
│   └── src/
│       ├── pages/                        # HomePage, AnalysisPage, mypage-tabs/
│       ├── components/                   # 차트, 테이블, 진행률, mypage/ 등
│       ├── services/                     # API 클라이언트
│       ├── contexts/                     # Analysis, Theme, WebSocket
│       └── hooks/                        # useAnalysis, useWebSocket 등
├── before/                               # 통합 이전 프로토타입 3종 (비교, 회고용)
├── docs/                                 # 기술 문서 (RFC, 트러블슈팅, 배포 가이드 등)
├── docker-compose.yml                    # 6개 서비스 오케스트레이션
└── README.md
```

<br>

## 배운 점

보안 도메인 전문성이 부족하더라도, AI를 활용해 실제 사고 사례에서 보완점을 찾고 벤치마크로 검증하며 탐지 품질을 개선할 수 있었습니다. 다만 검증 대상은 탐지 로직만이 아니었습니다. 벤치마크 Recall이 91.7%로 나왔을 때 놓친 1건을 의심 없이 "탐지기의 한계"로 적었다면, 사실은 표본 자체가 정상 라이브러리(`colorizr`)를 악성으로 잘못 라벨한 것이었다는 걸 놓쳤을 것입니다. 원문(Checkmarx 보고서)을 다시 확인해 표본을 고치고 나서야 Recall 50.0%→100%라는 정확한 수치가 나왔습니다. 외부 리서치는 같은 캠페인의 접미사형 사칭 패키지(`coloramapkgs` 등)도 언급했지만, 이 저장소의 실제 벤치마크에는 그 유형의 테스트 케이스 자체가 없어서 "0/6 탐지"라는 수치를 확인할 수 없었습니다. 검증 안 된 수치를 근거로 코드를 바꾸지 않기로 했고, 이 사실을 [docs/security/sbom-vex-insights.md](docs/security/sbom-vex-insights.md)에 그대로 남겨두었습니다.

혼자 기획부터 운영까지 다 해보면서, 평소엔 당연하게 여기던 환경(CI 권한 설계, Docker 빌드 컨텍스트, 타임존 처리 같은 것들)이 전부 누군가 직접 결정하고 쌓아야 하는 일이라는 것도 체감했습니다. 설계 문서와 단위 테스트를 아무리 꼼꼼히 써도, 실제 외부 환경에서 끝까지 돌려보기 전까지는 "진짜 동작한다"고 말할 수 없다는 걸 이 프로젝트 내내 반복해서 배웠습니다.

<br>

## AI 활용 현황

**파인튜닝(로컬 모델, Ollama 아님)**: `backend/app/services/ai/code_analyzer.py`의 악성코드 판정. `microsoft/codebert-base`에 분류 헤더를 붙여 `train_classifier.py`로 직접 학습시켰습니다(위 "CodeBERT 분류 헤더 미학습 버그 수정 및 파인튜닝" 참고).

**LLM(Ollama) 호출, 전부 폴백 로직 있음**:

| 기능 | 파일 | 역할 | 실패 시 |
|---|---|---|---|
| 악성코드 2차 판단 | `llm_sast.py` | 키워드로 1차 탐지된 코드를 LLM이 "진짜 위험한가" 재판단, 오탐 제거 | 1차 키워드 판정 그대로 사용 |
| 보안 요약 생성 | `summarizer.py` | 분석 결과를 한국어 자연어 요약으로 생성 | 템플릿 기반 요약 |
| 챗봇 Q&A | `chatbot.py` | 분석 결과에 대한 자연어 질의응답 | 정해진 안내 문구 |
| 수정 제안 | `fix_advisor.py` | CVE별 수정 커맨드, 코드 diff 제안 | 결정론적 규칙 기반 제안 |
| 취약점 우선순위화 | `vulnerability_prioritizer.py` | 취약점에 priority_score(1~10)와 사유 부여 | 심각도 기반 휴리스틱 점수 |
| 업그레이드 영향 분석 | `upgrade_analyzer.py` | 버전 업그레이드 시 breaking change, 마이그레이션 조언 생성 | CVE 수정 여부만 기계적으로 판정 |
| 패키지 건강도 평가 | `package_health.py` | 버전 신선도, 라이선스 명확성 등 종합 평가 | 규칙 기반 점수만 산출 |
| 라이선스 판정 보조 | `license_checker.py` | 애매한 라이선스 조건에 대한 보조 판단 | 정책 파일 기준 기계적 판정 |

**모델을 호출하지 않는 것**: `risk_scorer.py`의 위험도 점수는 CVE/타이포스쿼팅/디펜던시 컨퓨전/악성코드 건수에 고정 가중치를 곱해 더하는 계산식입니다.
