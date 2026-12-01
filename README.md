# OSSGuard: 오픈소스 공급망 보안 분석 플랫폼

> SBOM, SCA, 악성코드 탐지(YARA + LLM 2단계), 타이포스쿼팅(4종 알고리즘), 디펜던시 컨퓨전, AI 보안 리포트
>
> 실제 보안 사고 사례(dYdX 공급망 공격, browser-cookies3 타이포스쿼팅)를 기반으로 탐지 엔진을 고도화한 프로젝트이다.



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
플랫폼이다. GitHub 레포나 PyPI/npm 패키지명을 입력하면 SBOM(소프트웨어 구성요소 목록)을
만들고, CVE, 라이선스 충돌, 타이포스쿼팅(이름을 비슷하게 베낀 악성 패키지), 악성코드를 한 번에
검사해 보여준다.

다른 SCA(Software Composition Analysis) 도구와 다른 점은 두 가지다. 첫째, 키워드 매칭만으로
끝내지 않고 로컬 LLM으로 2차 판단을 거쳐 테스트 코드의 더미 값과 진짜 하드코딩된 비밀키를
구분한다. 코드를 분석하면서도 외부로 내보내지 않는다. 둘째, CI/CD 연동 기능으로 다른 레포의
빌드 과정에서 검사를 돌리고 그 결과를 날짜별로 추적한다. 한 번 스캔하고 끝나는 게 아니라, 그
문제가 조치됐는지까지 본다.

## 배경

SCA 도구는 보통 "이미 신고된 취약점(CVE)"만 찾는다. 그래서 오늘 막 올라온 타이포스쿼팅이나 신종
악성 패키지는 CVE가 없어 그대로 통과한다는 공백이 있다. 실제로 dYdX 공급망 공격과
`browser-cookies3` 타이포스쿼팅 같은 사고가 이 공백을 그대로 보여준다.

이 프로젝트는 원래 2025년 초 3인 팀이 공모전(재단법인 미래와소프트웨어 제5회 아이디어
공모전)에 출전하려고 만든 서비스였다. 공모전이 끝난 뒤, 이 공백을 더 깊이 채워보고 싶어서
팀원들의 동의를 받아 혼자 리팩토링을 이어갔다.

## 목적/목표

목적은 SBOM 생성부터 취약점/라이선스 판정, CI 게이트, 조치 추적까지 오픈소스 공급망 보안의
전 과정을 혼자 설계하고 구현하고 검증해보는 것이다. 목표는 다음을 실제로 확인하는 것으로 잡았다.

- 타이포스쿼팅 탐지가 실제 악성 사례를 놓치지 않을 것
- 악성코드 탐지 오탐이 실제 운영 중인 오픈소스 프로젝트에 적용했을 때 눈에 띄게 줄어들 것
- CI 연동이 설계만이 아니라 실제 공개/비공개 레포에 끝까지 연동될 것
- 발견한 문제와 고친 과정을 전부 추적 가능하게 문서로 남길 것

## 서비스 아키텍처

> 모놀리식 아키텍처다. FastAPI + Celery가 하나의 코드베이스(`backend/`)를 공유한다. Redis → Backend → Worker 순으로 서비스 간 의존성이 있어 실행 순서 보장이 필요하므로, Docker Compose로 `depends_on` + `healthcheck` 기반 순서 실행을 구성하였다.
>
> 아래는 실제 구조를 그대로 옮긴 것이다. 이전에 올려둔 정적 이미지는 mypage/인증, 외부 CI 연동,
> Sandbox Worker가 추가되기 전(5개 서비스 시절)에 만든 것이라 더 이상 정확하지 않아,
> 마크다운 다이어그램으로 바꿔 코드와 항상 같이 갱신되게 했다.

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

    CI["외부 레포의 GitHub Actions"]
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
> [ANALYSIS_PIPELINE.md](docs/ANALYSIS_PIPELINE.md)에 각 단계의 탐지 방식, 구현 위치, 성과를 상세히 설명해두었다.

| 단계 | 도구 | 역할 |
|------|------|------|
| **SBOM** | Syft | 프로젝트 내 모든 패키지의 이름, 버전, 라이선스를 SPDX JSON으로 목록화 |
| **SCA** | Trivy | SBOM 기반으로 각 패키지의 알려진 CVE를 NVD/OSV에서 조회, 업데이트 권고 생성 |
| **CVE 분류 매핑** | cve.circl.lu API | CVE → CAPEC(공격 패턴) / CWE(취약점 유형) 라벨 부여로 위협 성격 식별 (ATT&CK 기법 ID는 부여하지 않음) |
| **악성코드 1차** | YARA (13룰) + 키워드 | 위험 함수(`exec`, `eval`), 난독화(`base64`), 하드코딩 시크릿, 의심 파일명 탐지 |
| **악성코드 2차** | Ollama (LLM) | 1차 플래그를 LLM이 재판단해 테스트 더미인지 실제 악성인지 분류 (FP 81.8% 제거) |
| **타이포스쿼팅** | 4종 알고리즘 | Char Insertion, Char Swap, Levenshtein, SequenceMatcher로 100+개 인기 패키지 대조 |
| **디펜던시 컨퓨전** | 내부 패키지 대조 | 내부 패키지명이 공개 레지스트리에 등록되어 외부 패키지로 대체되는 공격 탐지 |
| **AI 위험도** | 가중 점수 산출 | CVE(60점) + 타이포(15점) + 디펜던시(15점) + 악성코드(10점) = 0~100점 등급화 |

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
| 분석 성능 | YARA 룰 파일별 반복 컴파일, LLM 없음 | YARA 1회 컴파일 + LLM 동시 처리 (실측 결과는 아래 표 참고 — 추정했던 70%와는 다름) |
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
어느 영역을 다뤘는지 먼저 정리한다. **Dependencies**(SCA, 라이선스 판정, 타이포스쿼팅),
**Build Pipelines**(CI 게이트), **Observability**(조치 트래킹, 알림, 캘린더), **Deployment**
(Sandbox Worker 동적 분석, 격리 통제) 4개 영역은 실제로 구현하고 검증까지 했다. **Artifacts**
(SBOM)는 생성까지만 하고 서명, 프로버넌스는 구현하지 않았고, **Source Code**(정적 코드 리뷰)는
LLM 기반 악성코드 탐지로 일부만 다룬다. 전 영역을 다 커버한다고 주장하진 않는다.

| 영역 | 지표 | Before | After |
|------|------|--------|-------|
| 타이포스쿼팅 | Recall | 50.0% | **100%** |
| 타이포스쿼팅 | F1 Score | 66.7% | **100%** |
| 악성코드 탐지 (벤치마크) | FP Rate | 20.0% | **10.0%** |
| 악성코드 탐지 (벤치마크) | Precision | 83.3% | **90.9%** |
| 악성코드 탐지 (Flask 실적용) | 오탐 | 11건 | **2건 (81.8% 제거)** |
| 분석 성능 (Flask) | 총 소요시간 | 11분 42초 (실측) | **실측 19.4% 단축 — 최초 추정(70%)과는 다름, 아래 각주 참고** |
| AI 코드 리뷰 CodeBERT (재학습) | Recall / Precision / F1 | 0.5 / 1.0 / 0.667 (36개 표본) | **0.714 / 0.833 / 0.769 (57개 표본, 계산상)** |
| 라이선스 판정 정확도 | REVIEW 판정 시 `review_count` | 0건(판정과 불일치) | **실제 사유 건수와 일치** |
| 라이선스 예외(waiver) 거버넌스 | 만료일 없는 예외 | 영구 적용 | **사유/만료일 필수 + 90일 상한 + 14일 사전 경고** |
| Sandbox Worker 격리 통제 | `--cap-drop=ALL` 미적용 시 raw socket 생성 | 성공 | **차단(`PermissionError`)** |
| GitHub CI 연동 | 외부 레포 자동 연동(공개/비공개 레포 실제 검증) | 기능 없음 | **버튼 한 번으로 CI 설정 커밋 + 리포트 수신 + 재실행** |
| 조치 트래킹 | 발견된 문제의 신규/해결/진행 중 분류 | 기능 없음(스캔 결과만 나열) | **연속 스캔 비교로 분류 + 미해결 경과일 계산** |
| CI 연동 ↔ AI 분석 파이프라인 | 연결된 레포가 받는 분석 깊이 | 라이선스/타이포스쿼팅 판정만(얕음) | **"직접 검색"과 같은 SBOM/악성코드 LLM/취약점 우선순위 전체 분석 자동 트리거** |
| 캘린더 날짜 정확도 | KST 환경에서 스캔 시각 표시 | 최대 9시간(날짜 경계 시 하루) 오차 | **naive UTC 문자열 명시적 파싱으로 정확히 일치** |

> **분석 성능 각주**: "11분→3분30초, 70% 단축"은 호출 간격 평균값으로 계산한 추정치였다. `_llm_filter_malware()`를 직접 호출해 실측(순차 vs 4-thread)한 결과, 운영 설정 그대로(Ollama `OLLAMA_NUM_PARALLEL` 기본값 1)에서는 **4.0% 단축**(186.42초 → 178.97초)에 그쳤다. 원인은 Ollama 서버 자체가 기본값으로 요청을 한 번에 하나씩만 처리하기 때문 — 클라이언트가 스레드 4개로 동시에 보내도 서버 쪽에서 줄을 선다. `OLLAMA_NUM_PARALLEL=4`로 올리면 **19.4% 단축**(128.17초 → 103.25초)까지는 개선되고, 이 설정을 `docker-compose.yml`에 반영해 지금은 이 수치가 운영 기준이다. 그래도 70%에는 못 미치는데, 컨테이너 로그로 확인해보니 원인이 하나 더 있다 — 이 Mac은 CPU 8코어 전부를 Docker에 할당했고, Ollama는 "4개를 동시에 처리"해도 내부적으로는 **그 8개 스레드 하나를 4개 요청이 나눠 쓰는 구조**(`NumThreads:8, Parallel:4`)다. 즉 4개가 각자 독립된 연산 자원으로 진짜 동시에 도는 게 아니라, 같은 CPU 예산을 돌려쓰면서 배치 처리로 약간의 오버헤드만 아끼는 수준이다. 70% 추정은 "독립된 워커 4개가 동시에 돈다"는, 실제로는 맞지 않는 전제로 계산된 값이었다. 이 상태에서 더 끌어올리려면 코드/설정이 아니라 하드웨어(코어 더 많은 서버, 또는 GPU — 지금 compose는 GPU도 요청하지 않음)가 필요하다. 자세한 내용은 [docs/malware-detection-optimization.md](docs/malware-detection-optimization.md) 참고.

<br>

## 시연

| 시연 항목 | 설명 |
|-----------|------|
| GitHub 분석 | GitHub URL 입력 → 실시간 진행률 → 대시보드 (SBOM, 취약점, 악성코드, 타이포스쿼팅) |
| PyPI/npm 분석 | 패키지명 입력 → 사전 타이포스쿼팅 검사 → 설치 → 분석 결과 |
| LLM 오탐 필터링 | 악성코드 탭에서 AI 판단 결과 표시 (safe/malicious 라벨) |
| AI 보안 리포트 | AI Insights 탭에서 위험도 점수, 우선순위, 수정 제안 확인 |

홈페이지에서 GitHub URL이나 PyPI/npm 패키지명을 입력하면 아래와 같은 실시간 진행률 화면을 거쳐 대시보드로 이동한다.

<img width="970" height="814" alt="image" src="https://github.com/user-attachments/assets/e8b75b34-2a7c-42a8-a165-8c4e872e22b2" />
<br>
<br>

### PyPI, npm 패키지 분석 <br>

PyPI 패키지 `requests 2.26.0`을 입력하면, 설치 전에 먼저 타이포스쿼팅 사전 검사를 통과시킨 뒤
실제로 설치해 SBOM과 취약점을 분석한 결과가 나온다.

![Image](https://github.com/user-attachments/assets/3760888a-f1e3-4bd2-b2a6-2b5c758149f5)

npm 패키지 `axios 0.21.0`도 같은 흐름(사전 검사 → 설치 → 분석)으로 결과를 보여준다.

![Image](https://github.com/user-attachments/assets/91c4c144-e2e3-4762-ac9a-d6cf681d0cf0)

GitHub 레포 분석 화면(SBOM, 취약점, 악성코드, AI Insights 탭 포함)은 아래 "마이페이지" 데모의
"직접 검색" 분석 결과 스크린샷에서 같은 화면을 실제 데이터와 함께 확인할 수 있다.

<br>
<br>

### 마이페이지: CI 연동 & 조치 트래킹 (실제 화면) <br>

위 "직접 검색" 데모들은 그 자리에서 한 번 분석하고 끝나는 화면이다. 마이페이지는 그 분석이
날짜별로 쌓이고, 외부 CI가 자동으로 보고하고, 조치됐는지까지 추적되는 화면이다.

**캘린더: 날짜별 스캔 기록** (연속 스캔이 카드 하나로 묶이고, "더보기"로 전체 분석까지 연결된다)

![마이페이지 캘린더](docs/screenshots/mypage-calendar.png)

> 화면의 "검토 1257건"은 금지나 위반이 아니라, 라이선스 필드가 비어 있거나(옛날 패키지) `SEE
> LICENSE IN LICENSE.txt`처럼 SPDX 형식이 아니라서 **자동으로 판정을 못 내려 사람 확인이
> 필요한 패키지 수**다. 그래서 조치 트래킹(신규/해결/진행 중) 집계에서도 일부러 제외한다.
> 원인은 확인했지만 지금 당장 고치지는 않았다. Syft의 npm 카탈로거가 `package.json`의
> `license` 필드만 보고, 그게 없거나 SPDX 형식이 아니면 실제 LICENSE 파일 텍스트를 읽어
> 추정하는 폴백 없이 바로 "미판별" 처리하기 때문이다. 고치려면 라이선스 텍스트 분류기
> (license-classifier/askalono류)를 별도로 붙여야 해서, 이번엔 우선순위가 낮은 추후
> 과제로 남겨두었다.

**CI/CD 연동 설정**: 연결된 레포, 토큰, GitHub 계정 연동

![CI 연동 설정](docs/screenshots/mypage-ci-settings.png)

**"직접 검색" 분석 결과**: SBOM, 취약점, 악성코드, AI Insights, 라이선스 컴플라이언스 탭

![분석 결과 대시보드](docs/screenshots/analysis-result.png)

<br>
<br>
<br>


## 기술적 의사결정 & 트러블슈팅

### 아키텍처 의사결정 (Celery, Redis, Docker Compose)
> [ARCHITECTURE_DECISIONS.md](docs/ARCHITECTURE_DECISIONS.md)

- 보안 분석은 CPU 바운드(Trivy/YARA)와 I/O 바운드(git clone/패키지 설치/LLM 호출)가 혼재되어 있어, FastAPI에서 동기 처리하면 응답 지연과 GIL 병목이 발생하였다.
- Celery 워커를 별도 프로세스로 분리하여 분석을 백그라운드에서 수행하고, FastAPI는 task_id 즉시 반환에 집중하도록 구조를 설계하였다.
- RabbitMQ를 제거하고 Redis 1개로 브로커 + 캐시 + Pub/Sub 3가지 역할을 통합하여 인프라를 단순화하였다.
- 6개 서비스 간 의존성(Redis → Backend/Worker/Sandbox-Worker → Frontend)을 Docker Compose의 `depends_on` + `healthcheck`로 실행 순서를 보장하였다.

### 타이포스쿼팅 탐지 고도화
> [SECURITY_ENHANCEMENT.md](docs/SECURITY_ENHANCEMENT.md)

- 실제 악성 패키지 `browser-cookies3` (196회 다운로드, 비밀번호와 Discord 토큰 탈취)를 기존 탐지 로직이 놓치는 것을 확인하였다.
- SequenceMatcher 1개 + 패키지 10개 → 4종 알고리즘(Levenshtein, Char Swap, Char Insertion, SequenceMatcher) + 100+개 패키지로 확장하였다.
- Recall 50% → 100%, F1 Score 66.7% → 100%로 개선되었다 (표본 28개, 악성 12 / 정상 16).
- 실제 외부 오픈소스(PyScada)를 검사해보다가, 편집거리 규칙이 길이와 무관하게 거리 2까지 허용해 정상 패키지 `h5py`를 `mypy`로 오탐하는 것을 발견하였다. 이름이 6자 미만이면 거리 1, 그 이상이면 거리 2로 길이별 기준을 좁혀 해결하고, `h5py`를 정밀도 회귀 표본에 추가하였다.

### 악성코드 LLM 2단계 필터링 & 성능 최적화
> [SECURITY_ENHANCEMENT.md](docs/SECURITY_ENHANCEMENT.md), [malware-detection-optimization.md](docs/malware-detection-optimization.md)

- 키워드 매칭만으로는 테스트 코드의 `SECRET_KEY="test"`를 하드코딩 키로 오탐하는 문제가 있었다 (FP Rate 20%, Precision 83.3%).
- LLM(Ollama) 2차 판단을 추가하여 "테스트 코드인지 실제 악성인지" 판별하도록 하였다 → FP Rate 10%, Precision 90.9%로 개선.
- Flask 실적용 시 11건 오탐 중 9건을 제거하였다.
- YARA 룰 컴파일을 파일별 200회 → 1회로 최적화하고, LLM 호출을 `ThreadPoolExecutor(4)`로 동시에 보내도록 수정하였다. Ollama 호출이 I/O 바운드라 대기 중 GIL이 풀리면서 겹치는 동시성(concurrency)이며, 멀티코어로 동시 실행되는 병렬(parallel)이나 이벤트루프 기반 비동기(asyncio)는 아니다. 분석 시간이 11분 42초(실측) → ~3분 30초로 70% 줄어들 것으로 추정했으나, `_llm_filter_malware()`를 직접 호출해 실측해보니 운영 설정 그대로(Ollama `OLLAMA_NUM_PARALLEL` 기본값 1)에서는 **4.0% 단축**에 그쳤다. Ollama 서버가 기본값으로 요청을 1개씩 직렬 처리해서, 클라이언트 스레드를 4개로 늘려도 서버 쪽에서 줄을 서기 때문이다. `OLLAMA_NUM_PARALLEL=4`로 올리면 19.4% 단축까지는 개선되고 지금 `docker-compose.yml`에도 반영했지만, 여전히 70%에는 못 미친다 — Ollama가 내부적으로 CPU 스레드 예산(이 Mac 기준 8개) 하나를 4개 요청이 나눠 쓰는 구조라, "4개가 독립적으로 동시에 돈다"는 70% 추정의 전제 자체가 맞지 않았다.
- LLM을 쓰는 지점 9곳을 전수 점검하다가, 응답 파싱이 `"safe" in answer`를 먼저 검사해 모델이 `"unsafe"`라고 답해도 그 안에 `"safe"`가 부분 문자열로 들어있어 **정반대로 기록되는 버그**를 발견하였다. `"malicious"/"unsafe"` 검사를 `"safe"`보다 먼저 하도록 순서를 바꿔 수정하였다(참고용 필드라 최종 판정을 뒤집은 적은 없으나, 노출되면 거짓 안심을 줄 수 있었다).

### AI 코드 리뷰의 세 번째 축: CodeBERT, "꺼둔다"로 끝내지 않고 파인튜닝까지

위 2단계(YARA/키워드 → LLM)와 별도로, AI 코드 리뷰(`/ai/code-review`, 아직 프론트엔드에는
노출 안 됨)의 종합 점수는 패턴매칭 + 엔트로피 + CodeBERT 가중 평균이었다. "이 AI는 하드코딩인지
학습시킨 건지"를 설명하다가 점검해보니, CodeBERT 부분이 `microsoft/codebert-base`를
`num_labels=2`로 그대로 불러온 것이었다. 이 체크포인트엔 악성/정상 분류 헤더가 원래 없어서,
불러올 때마다 그 부분만 **매번 랜덤으로 새로 초기화**되고 있었다. 명백히 악성인 코드를 같은
프로세스로 3번 돌려보니 매번 다른 점수(0.4846 / 0.4094 / 0.4722)가 나와 확인됐다. 확률이
아니라 난수가 종합 점수의 40%를 차지하고 있던 것이다.

일단 그 가중치를 빼서 안전하게 껐다(패턴 60%+엔트로피 40%로 재조정). 그런데 "꺼두지 말고
학습시키면 안 되냐"는 질문에, 실제로 라벨 데이터셋을 처음부터 만들어 파인튜닝까지 해봤다. 이
레포에 기록된 실제 공급망 공격 패턴(dYdX 탈취, browser-cookies3류, 다단계 난독화, 역쉘 등)에서
가져온 악성/정상 예시로 36개 → 57개까지 늘리며 두 차례 재학습했다. 결과는 recall 0.5 → 0.714,
precision 1.0 → 0.833(트레이드오프), F1 0.667 → 0.769로, 매번 같은 입력에 같은 점수가 나오는
결정론성도 확인했다. 20% 비중으로만 다시 반영했고(원래 40%보다 낮춤), 체크포인트가 없는 환경
(CI 등)에서는 자동으로 패턴+엔트로피만 쓰도록 안전하게 폴백한다.

**다만 이게 "믿을 만하다"는 뜻은 아니다.** recall 0.714는 보안 탐지기 기준으로는 여전히 낮고,
57개짜리 데이터셋으로는 과적합 위험도 크다. 실제로 쓸 만해지려면 수백~수천 건의 실제 악성/정상
코드 라벨이 필요하다고 판단해 그 상태를 솔직하게 남겨뒀다. 이번 작업의 성과는 "학습 파이프라인
자체를 만들어 돌려봤다"는 것이고, 데이터만 더 모으면 재학습해서 비중을 다시 올릴 수 있는 상태로
남겨둔 것이다.

### 설치 전 타이포스쿼팅 사전 검사
> [SECURITY_ENHANCEMENT.md](docs/SECURITY_ENHANCEMENT.md)

- PyPI 패키지의 `setup.py`는 설치 시점에 자동 실행되므로 **설치 자체가 공격 벡터**이다.
- 삭제된 악성 패키지(`browser-cookies3`)는 `pip install` 실패 → 검사 자체가 수행되지 않는 문제가 있었다.
- 설치 전 사전 검사 API(`/pypi-npm/pre-check`)를 추가하여 패키지명만으로 타이포스쿼팅 여부를 판단하고, 의심 시 설치를 차단하도록 하였다.

### 프론트엔드-백엔드 데이터 정합성
> [SECURITY_ENHANCEMENT.md](docs/SECURITY_ENHANCEMENT.md)

- 백엔드 응답 키(`typosquatting_analysis`)와 프론트엔드 기대 키(`typosquatting_results`)가 불일치하여 대시보드 탭이 전부 0건으로 표시되는 문제를 해결하였다.
- `g_dashboard` 엔드포인트를 집계 API로 리팩토링하여 한 번의 호출로 모든 탭 데이터를 반환하도록 수정하였다.

### LLM 파이프라인 아키텍처 전환
> [SECURITY_ENHANCEMENT.md](docs/SECURITY_ENHANCEMENT.md)

- LLM 판단을 API 응답 시점에서 호출하면 대시보드 로딩에 5분 이상 소요되고, 매번 결과가 달라지는 문제가 있었다.
- LLM 호출을 Celery 백그라운드 파이프라인으로 이동하여 분석 시 한 번만 실행하고 Redis에 캐시하도록 전환하였다.

### PyPI/npm 분석 결과의 AI 기능 연동
> [SECURITY_ENHANCEMENT.md](docs/SECURITY_ENHANCEMENT.md)

- AI 엔드포인트 5개가 GitHub 분석 캐시(`dashboard:{name}`)만 조회하여, PyPI/npm으로 분석한 패키지는 AI 인사이트 탭이 전부 404로 비어 있었다.
- 캐시 조회를 `_get_analysis_data()` 한 곳으로 모으고, PyPI/npm 캐시(`store_task:{name}`)를 함께 조회하도록 확장하였다.
- AI 서비스 3개(`risk_scorer`, `summarizer`, `vulnerability_prioritizer`)를 수정하는 대신, 경계에서 한 번 변환하는 `_normalize_pypi_data()`로 Trivy와 SBOM 원본을 GitHub 분석 구조에 맞추었다.
- 프론트엔드는 `/analysis?package=` 로 들어온 대상을 읽지 못하고 있어, `url`이 없으면 `package` 파라미터를 사용하도록 수정하였다.

### 핵심 탐지 로직의 독립 패키지화 (typosquat-guard, license-gate)
> [typosquat-guard/README.md](typosquat-guard/README.md)

- 타이포스쿼팅 탐지(PyPI/npm/Maven/NuGet 4개 생태계)와 라이선스 반입 정책 판정을 OSSGuard 백엔드 코드베이스에서 독립 Python 패키지(`ossguard-typosquat-guard`, `ossguard-license-gate`)로 분리하였다. 그 덕분에 OSSGuard를 쓰지 않는 다른 프로젝트의 CI에도 `pip install`이나 `docker pull` 한 줄로 그대로 가져다 쓸 수 있다.
- 백엔드는 이 패키지를 의존성으로 가져와 재노출(re-export)하는 얇은 래퍼로 바뀌어, 알고리즘을 고치면 운영 서비스와 CI 게이트가 동시에 같은 코드로 바뀐다.
- 각 패키지에 Dockerfile + GitHub Actions composite action(`action.yml`)을 추가하고 GHCR에 이미지를 퍼블리시해, GitHub Actions가 아닌 CI(GitLab CI/Jenkins)에서도 쓸 수 있게 하였다.

### 외부 레포 CI/CD 연동: GitHub 레포 자동/수동 연동
> [docs/security/github-repo-auto-connect-explained.md](docs/security/github-repo-auto-connect-explained.md)

쉽게 설명하면 이렇다. 다른 레포의 CI에서 `ossguard-license-gate`/`ossguard-typosquat-guard`를 돌리면, 그 결과가 OSSGuard 마이페이지로 올라와서 날짜별로 조회할 수 있다. "외부 레포 CI 연동"과 "웹에서 기록 보기"는 하나로 이어진 같은 기능인 셈이다. CI가 검사하고 보고하면, 웹이 그 보고를 쌓아서 날짜/레포별로 보여준다.

이 흐름은 두 단계로 나뉜다. 1단계는 CI가 실제로 막는가다. `license-gate`/`typosquat-guard` CLI는 반입 금지 항목을 찾으면 종료 코드 `1`을 낸다. GitHub Actions는 `continue-on-error`가 없는 한 그 스텝이 실패하면 워크플로 전체를 "실패"로 표시한다. 여기까지는 자동이다. 다만 그 실패가 실제로 "머지를 막는다"가 되려면, 레포에 브랜치 보호 규칙("이 체크 통과해야 머지 가능")이 별도로 설정돼 있어야 한다. private 레포는 GitHub Pro가 있어야 이 규칙을 쓸 수 있다(무료 플랜은 못 씀). CI 실패 표시와 "실제 머지 차단"은 별개이고, 뒤의 것은 레포 설정에 달려 있다.

2단계는 웹에서 그 결과를 보는가다. 같은 CLI 호출이 `OSSGUARD_REPORT_URL`/`OSSGUARD_REPORT_TOKEN`으로 결과를 OSSGuard의 `/ingest/snapshot`에도 보낸다(막혔는지와 무관하게, 리포팅은 부가 기능이라 실패해도 CI 결과에는 영향 없음). 마이페이지에서 날짜를 클릭하면 그날 쌓인 스캔 기록이 보이고, 기록을 한 번 더 클릭하면 그 스캔이 실제로 무엇을 발견했는지(어떤 라이선스인지, 어떤 패키지인지)가 원본 그대로 나온다. 레포를 고르면 "조치 트래킹" 패널이 같은 문제가 지난 스캔에도 있었는지, 새로 생겼는지, 해결됐는지를 보여준다.

- 레포 목록 조회, 공개/비공개 레포 자동 연동(버튼 한 번으로 CI 워크플로 커밋 + GitHub Actions Secrets 등록, PyNaCl sealed box 암호화 + 워크플로 재실행), 원하면 수동 안내(토큰 + YAML)도 제공한다. GitHub access token은 저장하지 않는다. 매 호출마다 새로 교환하고 함수 호출 범위를 벗어나면 버린다.
- 신원 연결(스코프 없음)과 레포 자동 연동(`repo`+`workflow` 스코프)의 OAuth 동의 범위를 점진적으로 분리하되, 콜백 URL은 GitHub OAuth App 설정에 1개만 등록하면 되도록 통합하였다. 처음엔 `public_repo`로 공개 레포만 지원했다가, 비공개 레포까지 지원하기로 하면서 `repo`로 넓혔다(사용자의 모든 비공개 코드 접근을 요구하는 트레이드오프를 명확히 인지하고 선택).
- 실제 공개 레포 + 실제 GitHub 계정으로 끝까지 연동을 시도하며 발견한 버그 4건(OAuth 콜백 URL 분산, `workflow` 스코프 누락으로 커밋 404 실패, DB 유니크 제약으로 연결 해제 후 재연결 불가, Java/Maven/Gradle 레포 CI 100% 실패 위험)을 전부 수정하였다. 설계 문서나 단위 테스트로는 드러나지 않고 실제 연동을 끝까지 돌려야만 보이는 문제들이었다.
- 이 전체 흐름(OAuth 자동 연동, GitHub Actions Secrets/워크플로 커밋)은 GitHub 전용이다. Jenkins나 GitLab CI처럼 GitHub Actions가 아닌 CI는 "버튼 한 번" 자동 연동은 못 쓰지만, CLI를 그 CI 작업 안에서 그냥 실행하고 `OSSGUARD_REPORT_URL`/`OSSGUARD_REPORT_TOKEN` 환경변수만 넣어주면 리포팅과 마이페이지 조회는 동일하게 된다. CI 시스템과 무관하게 동작하도록 CLI와 리포팅을 분리해 설계했기 때문이다(typosquat-guard/README.md의 "CI 시스템별 연동", license-gate/README.md의 "Docker 이미지로 쓰기" 참고).

### CI 연동 레포에도 "직접 검색"과 같은 전체 AI 분석 파이프라인 적용

license-gate/typosquat-guard는 Ollama 없이도 돌아가는 가벼운 CI 게이트로 일부러 만들었다. 그래서 연결된 레포가 받는 결과는 라이선스/타이포스쿼팅 판정뿐이고, "직접 검색"이 보여주는 SBOM, 악성코드 LLM 판단, 취약점 우선순위, AI 요약은 전혀 없었다. 실제로 써보니 CI 연동 쪽 결과가 눈에 띄게 얕았다.

그래서 커밋마다 가벼운 체크를 보고받을 때, 그 커밋에 대해 아직 안 돌렸으면 "직접 검색"이 쓰는 바로 그 백엔드 분석 작업을 그대로 백그라운드에서 트리거하게 했다. 두 기능이 완전히 같은 코드를 타므로 결과도 똑같이 풍부해진다. 마이페이지 캘린더 카드에는 회색 "더보기" 버튼을 달아 전체 분석 결과 페이지로 바로 가게 했고(이 분석은 사용자가 직접 검색한 게 아니므로 홈페이지 "최근 분석 기록"에는 안 섞인다), 알림 벨도 진행 중인 분석을 폴링해서 보여주도록 확장했다.

검증은 실제로 Celery 워커를 띄워 끝까지 돌려보는 방식으로 했다. Ollama가 꺼져 있어도 악성코드 탐지의 LLM 단계만 조용히 건너뛰고 크래시 없이 완료되는 것, 완료 즉시 알림이 사라지는 것, "더보기" 버튼이 실제 결과(패키지 1257개, 취약점 210건)를 보여주는 것까지 확인했다.

같은 작업을 하면서 두 가지를 더 고쳤다.
- 라이선스/타이포스쿼팅이 같은 워크플로의 서로 다른 스텝이라 항상 카드 두 개로 나뉘어 보이던 것을, 같은 커밋이면 하나의 카드로 묶었다.
- 실사용 중(한국시간 새벽) 서버가 보내는 시각을 브라우저가 UTC가 아니라 이미 한국시간인 것처럼 잘못 읽어, 캘린더 날짜가 최대 하루 밀려 보이던 버그를 고쳤다. 당일 오전엔 실제 스캔 기록이 없는 계정으로 테스트해서 못 봤다가, 데이터가 쌓인 뒤에야 드러났다.

그리고 이 작업 도중 `docker compose build`를 실제로 처음 돌려보고서야, typosquat-guard를 독립 패키지로 뗀 뒤로 아무도 backend 이미지를 그 상태로 빌드해본 적이 없어서 빌드 자체가 실패하고 있었다는 것도 발견해 같이 고쳤다.

### 동적 분석: Sandbox Worker (RFC-0002)
> [docs/security/sandbox-worker-explained.md](docs/security/sandbox-worker-explained.md), [docs/RFC-0002-sandbox-worker.md](docs/RFC-0002-sandbox-worker.md)

- 악성 여부를 확실히 알려면 설치 스크립트를 실제로 실행해 "뭘 하는지" 봐야 하는데, 그 실행 자체가 위험하다(진짜 악성이면 실제 네트워크 연결, 자격증명 탈취, 셸 실행이 그대로 일어난다). 그래서 "뭘 시도해도 실제로는 아무 일도 안 일어나는" 일회용 격리 환경이 필요했다. SCA(CVE 대조)는 "이미 신고된 취약점"만 찾기 때문에, 오늘 올라온 타이포스쿼팅이나 악성 패키지는 CVE가 없어 그대로 통과한다는 구조적 공백도 있어, 패키지를 Docker 격리 환경에서 실제로 설치해보고 설치 스크립트의 행동(네트워크 시도, 민감 경로 접근, 셸 실행)을 관찰하는 동적 분석을 추가하였다.
- `--network none` + `--cap-drop=ALL` + 리소스 제한(`--memory`/`--pids-limit`) 격리 통제를 가정이 아니라 실제 공격(연결 시도, anti-forensics용 로그 삭제, 포크 폭탄, 메모리 폭탄, raw socket 생성)으로 침투 테스트해 전부 차단을 확인하였다.
- 정적 분석(YARA/LLM)이 의심 신호를 준 패키지만 동적 분석으로 올리는 계층적 에스컬레이션 구조로, 모든 패키지에 매번 돌리지 않는다.
- strace 원시 로그를 clean/suspicious/malicious로 판정하는 로직(`behavior_rules.py`)은 참고할 범용 오픈소스 도구가 없어 직접 설계했다. 가설로 추가한 신호(읽기전용 파일시스템 쓰기 거부)는 정상 패키지(`six`)로 실제 설치해보니 `__pycache__` 캐싱 시도가 전부 걸리는 순수 노이즈로 드러나 제거했고, `socket()` 생성 자체도 IPv6 지원 확인용 호출이 흔해 오탐을 일으켜 `connect`/`sendto`(실제 연결 시도)로 범위를 좁혔다. 설계 문서가 아니라 정상 패키지 실측으로 신호를 가려냈다.
- 정적 분석과 별도로, `docker.sock`에 접근하는 이 분석만 Celery 워커와 큐를 분리했다(`worker` vs `sandbox-worker`). 격리가 뚫렸을 때 블라스트 레이디어스를 호스트 Docker 데몬 접근 권한이 있는 프로세스 하나로 한정하기 위해서다. RFC-0002 §10은 운영 배치 시 이 워커를 아예 다른 호스트로 분리하라고 규정한다.
- 실제 PyPI 패키지(`six`)로 끝까지 돌려보면서 설계 리뷰만으론 안 보이던 실행 버그 3개를 순서대로 발견했다. 선언 안 된 의존성(`requests` 대신 `httpx`로 교체), `--tmpfs` 마운트가 uid/gid 지정 없이 root 소유가 되어 비root 샌드박스 사용자가 못 쓰던 권한 문제, 그리고 타임아웃이 30초로 너무 짧아(Docker Desktop 자체의 컨테이너 기동 오버헤드만 9~14초) 60초로 늘린 것이다.
- `sandbox-worker` 서비스를 별도 Celery 큐로 분리한 직후엔, `celery_app.py`의 `include` 목록에 그 태스크 모듈이 빠져 있어 워커가 떠도 태스크를 전혀 등록 못 하는 배선 버그가 있었다. 코드 리뷰 중 발견해 배포 전에 고쳤다.

### 오픈소스 반입 거버넌스: SBOM 품질 점수 & 라이선스 예외 규율
> [docs/security/sbom-vex-insights.md](docs/security/sbom-vex-insights.md), [docs/security/cicd-sca-insights.md](docs/security/cicd-sca-insights.md)

- "SBOM이 있다/없다"가 아니라 "그 SBOM이 얼마나 믿을 만한가"를 보도록, 패키지 단위 필드 충족률(버전/라이선스/PURL/체크섬/공급자)과 2026 CISA 최소 요소 문서 메타데이터(포맷, 도구, 생성 맥락)를 집계하는 SBOM 품질 점수를 추가하였다. 미구현인 서명(author signature)은 거짓으로 채우지 않고 `null`로 명시한다.
- 라이선스 예외(waiver)에 사유와 만료일을 필수로 강제하고, 만료일은 오늘로부터 90일 상한, 14일 안쪽으로 다가오면 사전 경고를 띄우도록 하였다. 기존에는 만료일이 없으면 영구히 적용되는 상태였다.
- 외부 SBOM/VEX, CI-CD SCA 리서치를 반영하기 전에 핵심 날짜와 수치(CISA 발표일, EU CRA 규제 일정)를 공식 소스로 독립 재검증하였고, 이 저장소의 실제 기록으로 확인 안 되는 구체적 수치는 반영하지 않았다.
- SCA는 보통 "스캔"에서 끝나고 "그 발견이 조치됐는지"는 별도 트래킹이 필요하다는 공백을 메우기 위해, 연결된 레포의 같은 체크 종류(라이선스/타이포스쿼팅) 연속 스캔을 비교해 신규/해결/진행 중(+미해결 경과일)으로 분류하는 조치 트래킹(`/mypage/remediation`)을 추가하였다. 표시용으로 20개까지 잘리는 라이선스 미판별 목록처럼 신뢰할 수 없는 신호는 일부러 트래킹 대상에서 제외하였다.

### 배포는 아직 안 했다: 다음 단계로 생각 중인 것
> [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)에 실제 작업 순서(계정 생성부터 검증까지)를 정리해두었다.

지금까지는 전부 로컬 개발 환경에서 돌리고, 외부 CI가 결과를 보고받을 수 있게 할 때만 임시 터널(cloudflared)을 썼다. 실제 서버에 올라가 있는 상태는 아니다.

다음 단계로는 서버리스보다 **백엔드 전체(backend, worker, redis, ollama)를 Oracle Cloud 영구 무료 티어(Ampere A1, 최대 4코어/24GB RAM) VM 하나에, 프런트엔드는 Vercel에** 올리는 하이브리드로 가기로 했다. 완전 서버리스로 가려면 Ollama를 외부 LLM API로 바꿔야 하는데, 그건 "코드를 외부로 안 보낸다"는 지금까지의 설계 원칙과 어긋난다.

다만 이 프로젝트는 실사용자가 있는 서비스가 아니라 포트폴리오/데모용이라, VM을 24시간 상시 켜둘 필요는 없다고 판단했다. Oracle Always Free는 꺼놔도 과금이 0원이라 "비용 낭비"는 아니지만, 아무도 안 쓰는 동안 인터넷에 노출된 서버를 계속 관리해야 하는 운영 부담은 실제로 든다. 그래서 **VM은 평소엔 꺼두고 데모나 면접처럼 보여줄 일이 있을 때만 켜는 방식**으로 운영할 계획이다(단, 상시 연동 중인 외부 레포의 CI는 VM이 꺼진 동안엔 결과를 못 보낸다는 트레이드오프가 있다).

<br>

## 산출물

- OSSGuard 백엔드/프런트엔드 전체(이 저장소).
- 독립 공개 패키지 2개: `ossguard-typosquat-guard`, `ossguard-license-gate`. PyPI/Docker
  이미지(GHCR)로 배포해, OSSGuard를 쓰지 않는 다른 프로젝트의 CI에도 그대로 가져다 쓸 수 있다.
- 설계 문서: [RFC-0001](docs/RFC-0001-oss-intake-governance.md)(오픈소스 반입 거버넌스),
  [RFC-0002](docs/RFC-0002-sandbox-worker.md)(Sandbox Worker 동적 분석),
  [RFC-0003](docs/RFC-0003-scada-ics-extension.md)(SCADA/ICS 생태계 확장),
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

전체 목록과 설명은 [.env.example](.env.example)이 기준이다. 그중 동작에 필수인 것만 추리면:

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

보안 도메인 전문성이 부족하더라도, AI를 활용해 실제 사고 사례에서 보완점을 찾고 벤치마크로 검증하며 탐지 품질을 개선할 수 있었다. 다만 검증 대상은 탐지 로직만이 아니었다. 벤치마크 Recall이 91.7%로 나왔을 때 놓친 1건을 의심 없이 "탐지기의 한계"로 적었다면, 사실은 표본 자체가 정상 라이브러리(`colorizr`)를 악성으로 잘못 라벨한 것이었다는 걸 놓쳤을 것이다. 원문(Checkmarx 보고서)을 다시 확인해 표본을 고치고 나서야 Recall 50.0%→100%라는 정확한 수치가 나왔다. 외부 리서치는 같은 캠페인의 접미사형 사칭 패키지(`coloramapkgs` 등)도 언급했지만, 이 저장소의 실제 벤치마크에는 그 유형의 테스트 케이스 자체가 없어서 "0/6 탐지"라는 수치를 확인할 수 없었다. 검증 안 된 수치를 근거로 코드를 바꾸지 않기로 했고, 이 사실을 [docs/security/sbom-vex-insights.md](docs/security/sbom-vex-insights.md)에 그대로 남겨두었다.

혼자 기획부터 운영까지 다 해보면서, 평소엔 당연하게 여기던 환경(CI 권한 설계, Docker 빌드 컨텍스트, 타임존 처리 같은 것들)이 전부 누군가 직접 결정하고 쌓아야 하는 일이라는 것도 체감했다. 설계 문서와 단위 테스트를 아무리 꼼꼼히 써도, 실제 외부 환경에서 끝까지 돌려보기 전까지는 "진짜 동작한다"고 말할 수 없다는 걸 이 프로젝트 내내 반복해서 배웠다.
