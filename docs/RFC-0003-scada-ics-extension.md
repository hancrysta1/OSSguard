# RFC-0003: SCADA/ICS 공급망 보안 확장

> OSSGuard는 지금까지 일반 GitHub 저장소/PyPI/npm 패키지를 분석 대상으로 가정했다. 이 문서는
> 같은 파이프라인을 SCADA/ICS(산업 제어 시스템) 도메인에 적용하는 방향을 설계한다. 계기는
> "가동 중 원자력시설의 SBOM 구현방안 연구"(전남대 엄익채)가 지적한 "테스트할 환경이 똑같지
> 않아 정확히 검증하지 못한다"는 문제였고, 이번 세션에서 실제 오픈소스 SCADA 3종(PyScada,
> SCADA-LTS, RapidSCADA)의 의존성 파일을 가져와 typosquat-guard로 직접 돌려보면서 그 문제를
> 코드로 재현·검증했다.
>
> **이 문서는 설계(RFC)다.** §3은 이미 구현·검증된 부분, §5~6은 아직 안 한 것(특히 SCADA
> 테스트 환경 자체 구축)을 구분해서 적는다.

## 1. 배경

산업 제어 시스템(SCADA/PLC/IIoT) 소프트웨어의 공급망 보안 연구는 "검증 가능한 테스트 환경이
없다"는 공통된 문제를 겪는다 — 참고한 논문도, 유사 연구들도 반복적으로 이 한계를 언급한다.
실제 운영 중인 원자력/제조 시설에서 직접 실험할 수 없으니, 오픈소스 SCADA/PLC/IIoT
시뮬레이터로 비슷한 환경을 구성해 대신 쓰는 방법밖에 없다.

이번 세션에서 이 문제가 실제로 "구현 공백"인지 "이미 있는 도구로 되는 일"인지 확인하기 위해,
링크로 전달받은 오픈소스 SCADA 프로젝트 중 실제로 활발히 유지보수되는 3개를 골라 의존성
파일을 가져와 typosquat-guard로 직접 돌려봤다(§3). 그 결과 두 가지가 드러났다: (1) OSSGuard의
기존 설계(Syft 기반 SBOM + Trivy 기반 SCA)가 논문이 구상한 파이프라인과 이미 거의 같은
구조라는 것, (2) 텍스트 기반 의존성 파싱만으로는 SCADA-LTS처럼 바이너리 JAR을 그대로 커밋해
쓰는 레거시 산업 소프트웨어의 SBOM을 완성할 수 없다는 것 — 논문이 말한 "테스트 환경 문제"의
구체적인 실체 중 하나를 코드로 재현한 것이다.

## 2. 범위

| | 다루는 것 | 다루지 않는 것 |
|---|---|---|
| 이 문서 | typosquat-guard의 생태계 확장 결과, OSSGuard 기존 파이프라인과 사용자가 구상한 SBOM/SCA 아키텍처의 매핑, 남은 격차, 다음 단계 제안 | 실제 SCADA 테스트 환경(Eclipse 4diac/OpenPLC/ThingsBoard) 구축 코드, PLC/OT 프로토콜(Modbus, OPC-UA) 트래픽 분석 |
| typosquat-guard | 의존성 **선언 파일**에서 패키지명/좌표를 읽어 이름 유사도로 공급망 공격을 탐지 | 바이너리(JAR/DLL) 자체의 메타데이터 추출 — 이건 Syft의 역할 |
| OSSGuard 본체(`services/sbom.py`+`services/sca.py`) | 실제 레포를 클론해 Syft로 SBOM 생성, Trivy로 CVE 매칭 | SCADA 테스트 환경을 직접 올리는 것(§6에서 별도 과제로 제안) |

## 3. 지금까지 확인·구현한 것

**typosquat-guard가 지원하는 생태계를 4개로 확장**(이번 세션, PyPI/npm/Maven에 이어 NuGet
추가)하고, 실제 SCADA 프로젝트 3종으로 전부 검증했다:

| 프로젝트 | 생태계 | 상태(활발/star) | 검증 결과 |
|---|---|---|---|
| [PyScada](https://github.com/pyscada/PyScada) | Python(`pyproject.toml`) | 활발, 651 star | 통과 — 과정에서 정상 패키지 `h5py`가 `mypy`로 오탐되는 버그 발견·수정(편집거리 2를 짧은 이름까지 허용한 게 원인) |
| [SCADA-LTS](https://github.com/SCADA-LTS/Scada-LTS) | Java(`build.gradle`) | 활발, 1023 star | 처음엔 0건 검출 — 버전을 변수로 이어붙이는 Gradle 패턴(`'org.apache.tomcat:tomcat-catalina:' + tomcatVersion`)을 못 잡던 걸 수정 후 통과 |
| [RapidSCADA](https://github.com/JurasskPark/RapidScada_v6) | C#/.NET(`*.csproj`) | 활발 | 통과 — `*.csproj`의 `PackageReference` 파서를 새로 만들어 검증(이전엔 지원 자체가 없었음) |

세 프로젝트 모두 **의존성 선언 파일이 실제로 존재**하고, typosquat-guard가 그 자리에서 바로
동작한다는 걸 확인했다 — "SCADA는 특수해서 범용 공급망 보안 도구가 안 맞을 것"이라는 가정이
적어도 이름 기반 탐지 단계에서는 틀렸다.

## 4. 설계: 사용자가 구상한 파이프라인 ↔ OSSGuard 기존 컴포넌트 매핑

사용자가 구상한 아키텍처(SCADA 테스트 환경 구축 → SBOM 생성 → 취약점 비교 → 보고서)는
OSSGuard가 이미 가진 파이프라인과 설계 수준에서 거의 동일하다:

| 사용자가 구상한 단계 | OSSGuard의 기존 구현 |
|---|---|
| 테스트 환경 구축(Eclipse 4diac/OpenPLC/ThingsBoard/Siemens S7 시뮬레이터, Docker Compose) | *(없음 — §6에서 별도 과제로 제안)* |
| 종속성 수집(`requirements.txt`/`package.json`/`pom.xml`) + API(`/api/dependencies`) | `backend/app/services/sbom.py`(Syft로 디렉터리 전체 스캔) — 사용자가 수동으로 어떤 파일을 읽을지 고를 필요가 없다 |
| Syft로 SBOM 생성 | 동일 — `generate_sbom()`이 이미 Syft를 씀 |
| Grype로 취약점 분석 | `services/sca.py`가 Trivy를 쓴다(Grype 대신) — 역할은 동일(SBOM 기반 CVE 매칭), NVD/OSV 조회까지 동일 |
| CVE 비교 및 보고서 출력 | `services/mitre.py`(CAPEC/CWE 매핑) + `ai/risk_scorer.py`(0~100점 위험도) + 대시보드 |
| CI/CD 파이프라인에서 자동 검출 | `.github/workflows/supply-chain.yml` + typosquat-guard/license-gate action — 이미 있음 |

즉 "2단계(보안)"를 새로 만들 필요는 없다 — **OSSGuard의 `generate_sbom()`/`analyze_sca()`를
SCADA 테스트 환경의 소스 디렉터리에 대해 그대로 실행**하면, 사용자가 구상한 파이프라인의
핵심이 이미 동작한다. 남은 일은 "1단계(테스트 환경 자체를 실제로 띄우는 것)"뿐이다.

## 5. 남은 격차

- **SCADA 테스트 환경 자체가 아직 없다.** Eclipse 4diac(SCADA)/OpenPLC(PLC 시뮬레이터)/
  ThingsBoard(IIoT)/Siemens S7 시뮬레이터를 Docker Compose로 띄우는 작업은 이 RFC가 설계만
  하고, 실제 구축은 안 했다 — 네트워크 프로토콜(Modbus 등)로 서로 연결하는 부분까지 포함하면
  순수 소프트웨어 공급망 분석(OSSGuard의 영역)보다 훨씬 큰 인프라 작업이다.
- **바이너리 의존성(JAR/DLL을 소스에 직접 커밋)의 SBOM 완성도.** SCADA-LTS처럼 `lib/`에
  JAR을 그대로 넣어 쓰는 경우, typosquat-guard(텍스트 파싱)는 원천적으로 못 보지만 Syft는
  JAR/DLL 내부 메타데이터를 읽어 탐지할 수 있다 — OSSGuard가 클론한 레포의 `lib/`류
  디렉터리까지 Syft 스캔 범위에 포함하는지는 별도로 확인이 필요하다(이 RFC 범위 밖, 확인 과제로
  남김).
- **PLC/OT 프로토콜(Modbus, OPC-UA 등) 트래픽 분석은 OSSGuard의 영역이 아니다.** OSSGuard는
  "소프트웨어 공급망"(의존성·SBOM)을 본다 — 런타임 네트워크 트래픽 분석은 완전히 다른 도구
  영역이라 이 RFC에서 의도적으로 범위 밖에 둔다.

## 6. 다음 단계(제안)

1. Eclipse 4diac + OpenPLC + ThingsBoard를 Docker Compose로 띄워 SCADA 테스트 환경 구성
   (사용자가 이미 구상한 그대로) — 이게 선행돼야 나머지 단계가 "실제 환경" 검증이 된다.
2. 그 환경의 소스에 OSSGuard의 `generate_sbom()`/`analyze_sca()`를 돌려 실제 SBOM/SCA 결과를
   받아보고, §5의 "바이너리 의존성 커버리지" 질문에 답한다.
3. typosquat-guard를 그 환경의 CI(또는 테스트 환경 빌드 스크립트)에 연결한다 — PyPI/npm/
   Maven/NuGet 중 해당 구성요소에 맞는 걸 그대로 쓰면 된다(새 코드 불필요).
4. 결과를 참고 논문(엄익채, 전남대)이 요구한 SBOM 속성값과 대조해 누락된 필드가 있는지
   확인한다.

## 7. 상태

**설계 단계.** §3(typosquat-guard 4개 생태계 지원 + 실제 SCADA 프로젝트 3종 검증)은 이미
구현·검증 완료. §6의 1번(테스트 환경 구축)이 아직 없어서, 그 이후 단계는 전부 이 RFC가
제안하는 수준에 머물러 있다.
