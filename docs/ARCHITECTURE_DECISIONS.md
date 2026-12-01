# 아키텍처 의사결정

> 각 기술을 **왜 선택했고, 어떤 문제를 해결하는지** 설명한다.

---

## 1. 왜 Celery인가: FastAPI와 분석 워커의 분리

### 문제

보안 분석 파이프라인은 CPU 바운드와 I/O 바운드 작업이 혼재되어 있다.

| 작업 | 유형 | 예시 |
|------|------|------|
| 패키지 다운로드/설치, git clone | I/O 바운드 | 디스크 접근, 네트워크 대기 |
| Trivy 취약점 스캔, YARA 시그니처 매칭 | CPU 바운드 | 정규식 비교, 패턴 매칭 반복 |
| Ollama LLM 호출 | I/O 바운드 (외부 서비스 대기) | HTTP 요청 후 응답 대기 |

이 작업들을 FastAPI 프로세스 안에서 동기적으로 처리하면:
- 분석 도중 다른 요청을 받을 수 없다 (응답 지연)
- Python GIL 제약으로 CPU 바운드 작업의 멀티스레드 병렬화가 불가능하다

### 결정

FastAPI는 **요청 수신 → task_id 즉시 반환**만 담당하고, 실제 분석은 Celery 워커가 백그라운드에서 처리하도록 분리하였다.

```
Browser → FastAPI (task_id 즉시 반환) → Redis (브로커) → Celery Worker (분석 수행)
```

### 효과

- 웹 서버는 가벼운 요청 처리에 집중, 워커가 병렬로 분석 수행
- GIL 제약을 프로세스 수준 분리로 극복 (Celery 워커는 별도 프로세스)
- 워커 수를 조절하여 수평 확장 가능

---

## 2. concurrency=4의 근거

### 문제

Celery `--concurrency` 값은 하나의 워커 프로세스가 동시에 처리할 수 있는 작업 수를 결정한다. 너무 높으면 Ollama(단일 인스턴스)가 병목이 되고, 너무 낮으면 I/O 대기 시간이 낭비된다.

### 결정

`--concurrency=4`로 설정하였다.

- 원본 프로젝트에서 `os.cpu_count() or 4`로 CPU 코어 수 기반 기본값을 사용
- LLM 오탐 필터링에서 `ThreadPoolExecutor(max_workers=4)`로 Ollama 동시 호출 (I/O 대기 중 GIL이 풀려서 겹치는 동시성이며, 진짜 멀티코어 병렬도 아니고 `asyncio` 기반 비동기도 아니다 — OS 스레드를 쓰는 세 번째 메커니즘)
- Ollama 단일 인스턴스의 동시 처리 한계를 고려한 실용적 상한 — 실측해보니 이 한계가 생각보다 커서, 지금 운영 설정(Ollama `OLLAMA_NUM_PARALLEL` 기본값 1)에서는 클라이언트 스레드를 4개로 늘려도 체감 단축이 4.0%에 그친다. 서버가 요청을 1개씩 직렬 처리하기 때문이며, 자세한 내용은 [docs/malware-detection-optimization.md](malware-detection-optimization.md#6-실측-재검증--추정치는-과장되어-있었다) 참고.

### 왜 "스레드"인가 — asyncio도, multiprocessing도 아니고

**동시성(concurrency)과 병렬(parallelism)은 다른 개념이다.** Rob Pike(Go 공동 설계자)의 정의를 빌리면, 병렬은 "여러 작업을 실제로 동시에 수행하는 것"(실행의 문제)이고 동시성은 "여러 작업을 동시에 다루도록 프로그램을 구성하는 것"(구조의 문제)이다 — 동시성 있는 설계가 반드시 병렬로 실행되는 건 아니다. [(Concurrency is not Parallelism, Rob Pike, Go Blog)](https://go.dev/blog/waza-talk)

**Python 코드에서 특히 이 구분이 중요한 이유는 CPython의 GIL(Global Interpreter Lock)이다.** GIL은 "한 시점에 Python 바이트코드를 실행할 수 있는 스레드를 1개로 제한"하는 CPython 인터프리터 내부 락이다. 멀티코어 머신에서 스레드를 여러 개 띄워도, **CPU 연산(Python 코드 실행) 자체는 한 번에 한 스레드만** 진행된다. 다만 소켓 I/O, 파일 읽기, `time.sleep()`처럼 C 레벨에서 블로킹되는 호출을 할 때는 GIL을 자동으로 풀어준다 — 그래서 "네트워크 응답을 기다리는 동안"만큼은 다른 스레드가 진행될 수 있다. `ThreadPoolExecutor(max_workers=4)`로 Ollama를 호출하는 게 효과를 보는 지점이 정확히 여기다: 각 스레드가 하는 일은 거의 전부 "요청 보내고 응답 기다리기"이므로 GIL이 대부분 풀려 있다. ([Python Parallel & Concurrent, Datanovia](https://www.datanovia.com/learn/programming/python/advanced/parallel-processing/index.html); [Python Threadpool vs Multiprocessing, The New Stack](https://thenewstack.io/python-threadpool-vs-multiprocessing/))

**`asyncio`를 안 쓴 이유**: 이 코드베이스는 Celery 태스크, `ollama` 클라이언트 호출 등 전부 동기(블로킹) 구조다. `asyncio`로 가려면 호출 체인 전체를 `async def`/`await`로 다시 짜야 하는데(이벤트 루프, 비동기 클라이언트로 교체 등), `ThreadPoolExecutor`는 기존 동기 함수를 그대로 스레드에 넘기기만 하면 돼서 변경 범위가 훨씬 작다.

**`multiprocessing`을 안 쓴 이유**: 별도 프로세스는 GIL을 피해 CPU 바운드 작업까지 진짜 병렬 실행할 수 있지만, 프로세스 생성·IPC 비용이 스레드보다 훨씬 크다. 이 작업은 CPU 바운드가 아니라 I/O 바운드(네트워크 대기)라서 그 비용을 들일 이유가 없고, 프로세스 단위 병렬은 이미 Celery 워커(`concurrency=4`)가 담당하고 있다 — 그 안에서 또 프로세스를 쪼개는 건 이중 분리라 과하다.

**그럼 Java였다면?** Java 스레드는 GIL 같은 인터프리터 전역 락이 없어서, 스레드만으로도 CPU 바운드 작업을 여러 코어에서 진짜 병렬로 돌릴 수 있다(Python이라면 그러려면 `multiprocessing`/Celery 워커처럼 프로세스를 나눠야 한다). 하지만 **이 지점(Ollama 호출)에는 그 차이가 거의 영향을 안 준다** — 클라이언트가 하는 일이 "요청 보내고 기다리기"뿐이라 Python도 I/O 대기 중엔 GIL이 풀려 있고, 실측에서 확인한 19.4% 상한의 원인은 클라이언트 언어가 아니라 **Ollama 서버(Go/C++ 기반 llama.cpp) 자체가 CPU 스레드 예산을 "4개 슬롯"이 나눠 쓰는 구조**였기 때문이다. 즉 OSSGuard를 Java로 다시 써도 이 19.4% 상한은 그대로였을 것이다. GIL이 실제로 발목을 잡는 경우는 "같은 프로세스 안에서 Python 코드로 직접 CPU 연산을 여러 스레드에 나눠 돌리려 할 때"(예: YARA 스캔을 스레드로 병렬화하려는 경우)이고, 이 프로젝트에서는 그런 경우를 Celery 워커(프로세스 분리)로 이미 피해가고 있다.

### 구조

```
Celery Worker (concurrency=4)
  ├── Task 1: Flask 분석 중 (YARA 스캔, CPU)
  ├── Task 2: Django 분석 중 (git clone 대기, I/O)
  ├── Task 3: requests 분석 중 (LLM 판단 대기, I/O)
  └── Task 4: numpy 분석 중 (Trivy 스캔, CPU)
```

CPU 바운드 작업과 I/O 바운드 작업이 동시에 실행되므로, CPU가 유휴 상태인 I/O 대기 시간을 다른 작업이 활용할 수 있다.

---

## 3. 왜 Redis 1개로 3가지 역할을 통합했는가

### 원본 구조

| 역할 | 기술 |
|------|------|
| 메시지 브로커 | RabbitMQ (vhost 분리) |
| 결과 캐시 | Redis |

### 문제

- RabbitMQ + Redis 두 서비스를 운영해야 하는 관리 부담
- 원본에서 RabbitMQ는 Celery 브로커 역할만 수행했다. 고급 기능(라우팅, 우선순위 큐 등)은 사용하지 않았다
- 리팩토링에서 WebSocket 실시간 진행률을 위한 Pub/Sub이 추가로 필요

### 결정

Redis 1개로 3가지 역할을 통합하였다.

| 역할 | 용도 | 사용 방식 |
|------|------|----------|
| **브로커** | Celery 태스크 큐 | `celery_broker_url = redis://...` |
| **캐시** | 분석 결과 저장, 상태 조회 시 즉시 응답 | `redis_client.set(f"dashboard:{name}", ...)` |
| **Pub/Sub** | 분석 진행률 실시간 전달 | `redis_client.publish(f"analysis_progress:{task_id}", ...)` |

### 효과

- 인프라 단순화: 서비스 1개 감소 (RabbitMQ 제거)
- 상태 조회 시 DB/파일 접근 없이 메모리에서 즉시 응답 (레이턴시 최소화)
- Pub/Sub으로 WebSocket 실시간 진행률을 구현해, 별도 메시지 브로커가 필요 없다

### 트레이드오프

- Redis는 메시지 지속성(durability)이 RabbitMQ보다 약하다. 서버 재시작 시 미처리 태스크가 유실될 수 있다.
- 현재 규모(단일 서버, 분석 요청 수 제한적)에서는 Redis로 충분하며, 대규모 트래픽 시 브로커를 RabbitMQ로 분리하는 것을 검토할 수 있다.

---

## 4. 왜 Docker Compose인가: 서비스 의존성과 실행 순서

### 문제

리팩토링 후 6개 프로세스가 필요하다(동적 분석용 `sandbox-worker`를 나중에 추가하며 5개에서 늘었다):

| 프로세스 | 역할 | 의존성 |
|----------|------|--------|
| Redis | 브로커 + 캐시 + Pub/Sub | 없음 (가장 먼저 기동) |
| Backend (FastAPI) | HTTP 서버 | Redis 필요 |
| Worker (Celery) | 비동기 분석 | Redis 필요 |
| Sandbox Worker (Celery, 별도 큐) | 동적 분석(패키지 격리 설치, 행동 관찰) | Redis 필요, 호스트 `docker.sock` 접근 |
| Ollama | LLM 서비스 | 없음 |
| Frontend (Nginx) | 정적 파일 + 리버스 프록시 | Backend 필요 |

Redis가 준비되기 전에 Backend/Worker가 시작되면 연결 실패로 크래시한다.
원본처럼 각 터미널에서 수동 실행하면 순서를 직접 관리해야 하고, 환경 변수도 일일이 설정해야 한다.

### 결정

Docker Compose의 `depends_on` + `healthcheck`로 실행 순서를 보장하였다.

```yaml
redis:
  healthcheck:
    test: ["CMD", "redis-cli", "ping"]  # Redis가 응답할 때까지 대기

backend:
  depends_on:
    redis:
      condition: service_healthy  # Redis healthcheck 통과 후 시작
```

### 효과

- `docker-compose up -d` 한 줄로 6개 서비스 순서대로 기동
- 환경 변수, 네트워크, 볼륨을 `docker-compose.yml` 하나로 관리
- 모놀리식 구조는 유지했다. Backend와 Worker는 동일한 `backend/` 코드베이스를 공유하며, 컨테이너 분리는 프로세스 역할(HTTP 서빙 vs 비동기 작업)을 나누기 위한 것이다

---

## 5. 서브태스크 타임아웃과 재시도: 운영 안정성

### 문제

분석 파이프라인 중 일부 작업이 외부 의존성(GitHub clone, Ollama 응답)으로 인해 장시간 블로킹될 수 있다. 하나의 태스크가 멈추면 워커 슬롯을 점유하여 전체 처리량이 저하된다.

### 결정

- `subprocess.run(timeout=300)`: git clone, Trivy 등 외부 프로세스에 5분 타임아웃
- `options={"num_predict": 10}`: LLM 응답 길이를 제한하여 무한 생성 방지
- Celery 설정: `task_acks_late=True` (작업 완료 후 ACK), `worker_prefetch_multiplier=1` (한 번에 하나씩 가져옴)
- LLM 호출 실패 시 `llm_verdict = None`으로 설정하고 1차 결과만 반환 (graceful degradation)

### 효과

- 특정 태스크가 지연되어도 다른 분석 요청에 영향 없음
- Ollama 서비스 장애 시에도 LLM 단계를 건너뛰고 나머지 파이프라인은 정상 수행
